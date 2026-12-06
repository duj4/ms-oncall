package executioncontext

import (
	"context"
	"database/sql"
	"errors"
	"github.com/target/goalert/devtools/pgtest"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
)

func TestPostgresHumanExecutionContextSingleStatementLinearization(t *testing.T) {
	db := newHumanExecutionContextPostgresDatabase(t)
	db.SetMaxOpenConns(4)
	store := organization.NewStore(db)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	organizationA, err := store.CreateNormal(ctx, organization.CreateNormalOrganizationInput{
		DisplayName:         "Admission Organization A",
		CanonicalName:       "admission.organization-a",
		CorporateMappingKey: "admission:organization-a",
		TimeZone:            "Asia/Shanghai",
	})
	if err != nil {
		t.Fatal(err)
	}
	organizationB, err := store.CreateNormal(ctx, organization.CreateNormalOrganizationInput{
		DisplayName:         "Admission Organization B",
		CanonicalName:       "admission.organization-b",
		CorporateMappingKey: "admission:organization-b",
		TimeZone:            "Asia/Shanghai",
	})
	if err != nil {
		t.Fatal(err)
	}

	userID := uuid.New()
	if _, err := db.ExecContext(ctx, `
		INSERT INTO public.users (id, name, email, role)
		VALUES ($1, 'Admission User', '', 'user')
	`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUserOrganizationAssignment(ctx, organization.CreateUserOrganizationAssignmentInput{
		UserID: userID,
		UserOrganizationAssignmentValues: organization.UserOrganizationAssignmentValues{
			EffectiveOrganizationID:             organizationA.ID,
			EffectiveOrganizationClassification: organization.ClassificationNormal,
			Role:                                organization.OrganizationRoleMember,
			MappingOutcome:                      organization.MappingOutcomeExactlyOne,
			Evaluation: organization.AssignmentEvaluation{
				AuthoritativeEvaluatedAt: time.Date(2026, time.September, 8, 8, 0, 0, 0, time.UTC),
				SourceConfigVersion:      "admission-linearization-v1",
				MatchedCount:             1,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	sessionID := uuid.New()
	requestContext := permission.UserSourceContext(ctx, userID.String(), permission.RoleUser, &permission.SourceInfo{
		Type: permission.SourceTypeAuthProvider,
		ID:   sessionID.String(),
	})
	requester, err := auth.NewRequester(userID.String(), sessionID.String())
	if err != nil {
		t.Fatal(err)
	}
	requestContext = auth.WithRequester(requestContext, requester)
	constructor, err := NewHumanExecutionContextConstructor(store)
	if err != nil {
		t.Fatal(err)
	}

	admittedA := mustConstructHumanExecutionContext(t, constructor, requestContext, organizationA.ID)

	// B commits before the next authority statement begins, so the statement
	// must return B and cannot successfully return stale A.
	updateAdmissionAssignment(t, ctx, db, userID, organizationB.ID, organization.OrganizationRoleAdmin)
	admittedB := mustConstructHumanOrganization(t, constructor, requestContext, organizationB.ID)
	if admittedB == organizationA.ID {
		t.Fatal("admission returned stale Organization A after B committed")
	}

	updateAdmissionAssignment(t, ctx, db, userID, organizationA.ID, organization.OrganizationRoleMember)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE public.user_organization_assignments
		SET effective_organization_id = $2,
			effective_organization_classification = 'NORMAL',
			effective_normal_organization_id = $2,
			organization_role = 'ORG_ADMIN'
		WHERE user_id = $1
	`, userID, organizationB.ID); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}

	// B is deliberately uncommitted while the one admission statement observes
	// A. Once that statement returns, its finite request-bound value is stable.
	observedA := mustConstructHumanExecutionContext(t, constructor, requestContext, organizationA.ID)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, present := observedA.EffectiveOrganizationID(); !present || got != organizationA.ID {
		t.Fatalf("admitted A changed after B committed: (%s, %t)", got, present)
	}

	// Neither an inherited request-bound value nor the identity-only Requester
	// supplies Organization state to the next admission observation.
	staleContext := WithExecutionContext(requestContext, observedA)
	mustConstructHumanOrganization(t, constructor, staleContext, organizationB.ID)

	// The first admitted value also remains an immutable A observation.
	if got, present := admittedA.EffectiveOrganizationID(); !present || got != organizationA.ID {
		t.Fatalf("earlier admitted A changed after later observations: (%s, %t)", got, present)
	}

	defaultID := uuid.MustParse(organization.DefaultOrganizationID)
	if _, err := db.ExecContext(ctx, `
		UPDATE public.user_organization_assignments
		SET effective_organization_id = $2,
			effective_organization_classification = 'DEFAULT',
			effective_normal_organization_id = NULL,
			organization_role = 'NONE',
			mapping_outcome = 'ZERO',
			matched_count = 0
		WHERE user_id = $1
	`, userID, defaultID); err != nil {
		t.Fatal(err)
	}
	value, err := constructor.Construct(WithExecutionContext(requestContext, observedA))
	if err != nil || !value.Valid() || value.AuthorityMode() != AuthorityModeDefaultRestricted {
		t.Fatalf("persisted Default identity = (%#v, %v)", value, err)
	}
	if _, present := value.EffectiveOrganizationID(); present {
		t.Fatal("Default retained old Normal affiliation")
	}
	if _, err := store.FindCurrentUserOrganization(ctx, userID); !errors.Is(err, organization.ErrNotFound) {
		t.Fatalf("Default operational affiliation lookup = %v", err)
	}
}

func mustConstructHumanOrganization(t *testing.T, constructor *HumanExecutionContextConstructor, ctx context.Context, want uuid.UUID) uuid.UUID {
	t.Helper()
	value := mustConstructHumanExecutionContext(t, constructor, ctx, want)
	got, _ := value.EffectiveOrganizationID()
	return got
}

func mustConstructHumanExecutionContext(t *testing.T, constructor *HumanExecutionContextConstructor, ctx context.Context, want uuid.UUID) ExecutionContext {
	t.Helper()
	value, err := constructor.Construct(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, present := value.EffectiveOrganizationID()
	if !value.Valid() || !present || got != want {
		t.Fatalf("Construct effective Organization = (%s, %t), want %s", got, present, want)
	}
	return value
}

func updateAdmissionAssignment(t *testing.T, ctx context.Context, db *sql.DB, userID, organizationID uuid.UUID, role organization.OrganizationRole) {
	t.Helper()
	if _, err := db.ExecContext(ctx, `
		UPDATE public.user_organization_assignments
		SET effective_organization_id = $2,
			effective_organization_classification = 'NORMAL',
			effective_normal_organization_id = $2,
			organization_role = $3
		WHERE user_id = $1
	`, userID, organizationID, role); err != nil {
		t.Fatal(err)
	}
}

func newHumanExecutionContextPostgresDatabase(t *testing.T) *sql.DB {
	t.Helper()
	database := pgtest.Require(t).NewDatabase(t, "msoc_execution_context_")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := migrate.Connector(database.Connect).Up(ctx, ""); err != nil {
		t.Fatal(err)
	}
	db, err := database.OpenDB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := db.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	return db
}
