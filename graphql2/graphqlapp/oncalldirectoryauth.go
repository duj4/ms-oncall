package graphqlapp

import (
	"context"
	"database/sql"
	"errors"
	"mime"
	"net/http"

	"github.com/99designs/gqlgen/graphql"
	"github.com/google/uuid"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/validation"
)

type directoryHTTPPostKey struct{}

// AdmitDirectoryHTTPPost marks the application's finite JSON GraphQL endpoint.
func AdmitDirectoryHTTPPost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err == nil && mediaType == "application/json" && r.Method == http.MethodPost && r.Header.Get("Upgrade") == "" {
			r = r.WithContext(context.WithValue(r.Context(), directoryHTTPPostKey{}, true))
		}
		next.ServeHTTP(w, r)
	})
}

var directoryUnavailable = validation.NewGenericError("on-call directory unavailable")
var errDirectoryOrganizationUnavailable = errors.New("published organization is unavailable")

func isDirectoryRoot(name string) bool {
	switch name {
	case "onCallDirectoryAccess", "onCallDirectoryOrganizations", "onCallDirectory",
		"onCallDirectoryPlatformSettings", "onCallDirectoryOrganizationSettings", "myContactDirectoryPublications",
		"setOnCallDirectoryPlatformSettings", "setOnCallDirectoryOrganizationEnabled",
		"setOnCallDirectorySchedules", "setMyContactDirectoryPublication":
		return true
	}
	return false
}

func directoryOperation(ctx context.Context) (directory, overBudget bool) {
	if !graphql.HasOperationContext(ctx) {
		return false, false
	}
	op := graphql.GetOperationContext(ctx)
	if op.Operation == nil {
		return false, false
	}
	var directoryRoots, projectionRoots int
	remaining := 160
	for _, field := range graphql.CollectFields(op, op.Operation.SelectionSet, []string{"Query", "Mutation", "Subscription"}) {
		if isDirectoryRoot(field.Name) {
			directoryRoots++
			remaining -= directorySelectedFields(op, field, remaining)
		}
		if field.Name == "onCallDirectory" || field.Name == "onCallDirectoryOrganizations" {
			projectionRoots++
		}
	}
	return directoryRoots != 0, projectionRoots > 1 || directoryRoots > 3 || remaining <= 0
}

func directorySelectedFields(op *graphql.OperationContext, field graphql.CollectedField, limit int) int {
	if limit <= 1 || len(field.Selections) == 0 || field.Definition == nil {
		return 1
	}
	count := 1
	for _, selected := range graphql.CollectFields(op, field.Selections, []string{field.Definition.Type.Name()}) {
		count += directorySelectedFields(op, selected, limit-count)
		if count >= limit {
			break
		}
	}
	return count
}

func directoryActor(ctx context.Context, tx *sql.Tx, lock bool) (*organization.CurrentHumanOrganization, error) {
	deny := permission.NewAccessDenied("current Directory authority is required")
	if ok, _ := ctx.Value(directoryHTTPPostKey{}).(bool); !ok {
		return nil, deny
	}
	ec, err := executioncontext.CheckHumanAuthority(ctx)
	if err != nil {
		return nil, deny
	}
	id := uuid.MustParse(ec.ActualActorID())
	if lock {
		var locked uuid.UUID
		// The assignment-version trigger also writes this row on effective
		// Home changes. Re-read the canonical authority after obtaining it.
		err = tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id=$1 FOR SHARE`, id).Scan(&locked)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, deny
		}
		if err != nil {
			return nil, directoryUnavailable
		}
	}
	actor, err := organization.FindCurrentHumanOrganizationTx(ctx, tx, id)
	if errors.Is(err, organization.ErrNotFound) {
		return nil, deny
	}
	if err != nil {
		return nil, directoryUnavailable
	}
	home, _ := ec.HomeOrganizationID()
	if actor.OrganizationID != home || actor.Role != ec.Privileges().OrganizationRole() ||
		(actor.UserRole == permission.RoleAdmin) != ec.Privileges().PlatformAdmin() {
		return nil, deny
	}
	return actor, nil
}

func requireDirectoryHomeAdmin(actor *organization.CurrentHumanOrganization) error {
	if actor.Classification != organization.ClassificationNormal || actor.Role != organization.OrganizationRoleAdmin {
		return permission.NewAccessDenied("current Home OrgAdmin authority is required")
	}
	return nil
}

func directoryReadTx(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, directoryUnavailable
	}
	return tx, nil
}
