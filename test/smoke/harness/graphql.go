package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/errors"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/limit"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/user"
)

// DefaultGraphQLAdminUserID is the UserID created & used for GraphQL calls by default.
const DefaultGraphQLAdminUserID = "00000000-0000-0000-0000-000000000002"

func (h *Harness) createGraphQLUser(userID string) {
	h.t.Helper()
	permission.SudoContext(context.Background(), func(ctx context.Context) {
		h.t.Helper()
		_, err := h.backend.UserStore.Insert(ctx, &user.User{
			Name: "GraphQL User",
			ID:   userID,
			Role: permission.RoleAdmin,
		})
		requireDBNoError(h.t, err, "create GraphQL user")
		_, err = h.backend.OrganizationStore.CreateUserOrganizationAssignment(ctx, organization.CreateUserOrganizationAssignmentInput{
			UserID: uuid.MustParse(userID),
			UserOrganizationAssignmentValues: organization.UserOrganizationAssignmentValues{
				EffectiveOrganizationID:             uuid.MustParse(SmokeOrganizationID),
				EffectiveOrganizationClassification: organization.ClassificationNormal,
				Role:                                organization.OrganizationRoleAdmin,
				MappingOutcome:                      organization.MappingOutcomeExactlyOne,
				Evaluation: organization.AssignmentEvaluation{
					AuthoritativeEvaluatedAt: h.Now(),
					SourceConfigVersion:      "smoke-harness-v1",
					MatchedCount:             1,
				},
			},
		})
		requireDBNoError(h.t, err, "create GraphQL user Organization assignment")
	})
}

func (h *Harness) createGraphQLSession(ctx context.Context, userID string) string {
	h.t.Helper()
	tok, err := h.backend.AuthHandler.CreateSession(ctx, "goalert-smoketest", userID)
	requireDBNoError(h.t, err, "create auth session")
	signed, err := tok.Encode(h.backend.SessionKeyring.Sign)
	h.gqlSessions[userID] = signedGraphQLSession(h.t, signed, err)
	return h.gqlSessions[userID]
}

func signedGraphQLSession(t *testing.T, token string, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal("sign auth session failed (details withheld)")
	}
	return token
}

func requireGraphQLSuccess(t *testing.T, response *QLResponse) {
	t.Helper()
	if count := len(response.Errors); count != 0 {
		t.Fatalf("errors returned from GraphQL: %d", count)
	}
}

// GraphQLQuery2 will perform a GraphQL2 query against the backend, internally
// handling authentication. Queries are performed with Admin role.
func (h *Harness) GraphQLQuery2(query string) *QLResponse {
	h.t.Helper()
	return h.GraphQLQueryT(h.t, query)
}

// SetConfigValue will update the config value id (e.g. `General.PublicURL`) to the provided value.
func (h *Harness) SetConfigValue(id, value string) {
	h.t.Helper()
	res := h.GraphQLQuery2(fmt.Sprintf(`mutation{setConfig(input:[{id: %s, value: %s}])}`, strconv.Quote(id), strconv.Quote(value)))
	requireGraphQLSuccess(h.t, res)

	// wait for engine cycle to complete to ensure next action
	// uses new config only
	h.Trigger()
}

// SetSystemLimit will update the value of a system limit given an id (e.g. `RulesPerSchedule`).
// TODO repalce SetSystemLimit with new mutation (work anticipated to be done with Admin Config view)
func (h *Harness) SetSystemLimit(id limit.ID, value int) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.workContext(), 15*time.Second)
	defer cancel()
	h.execQuery(ctx, fmt.Sprintf(`
		UPDATE config_limits
		SET max = %d
		WHERE id='%s'; 
	`, value, id), nil)
}

// GraphQLQueryT will perform a GraphQL query against the backend, internally
// handling authentication. Queries are performed with Admin role.
func (h *Harness) GraphQLQueryT(t *testing.T, query string) *QLResponse {
	t.Helper()
	return h.GraphQLQueryUserT(t, DefaultGraphQLAdminUserID, query)
}

func (h *Harness) GraphQLToken(userID string) string {
	h.t.Helper()
	h.sessionMu.Lock()
	defer h.sessionMu.Unlock()
	tok := h.gqlSessions[userID]
	if tok == "" {
		ctx, cancel := context.WithTimeout(h.workContext(), 15*time.Second)
		defer cancel()
		if userID == DefaultGraphQLAdminUserID {
			h.createGraphQLUser(userID)
		}
		tok = h.createGraphQLSession(ctx, userID)
	}
	return tok
}

// GraphQLQueryUserT will perform a GraphQL query against the backend, internally
// handling authentication. Queries are performed with the provided UserID.
func (h *Harness) GraphQLQueryUserT(t *testing.T, userID, query string) *QLResponse {
	t.Helper()
	return h.GraphQLQueryUserVarsT(t, userID, query, "", nil)
}

// GraphQLQueryUserT will perform a GraphQL query against the backend, internally
// handling authentication. Queries are performed with the provided UserID.
func (h *Harness) GraphQLQueryUserVarsT(t *testing.T, userID, query, opName string, vars any) *QLResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(h.workContext(), 15*time.Second)
	defer cancel()
	return queryGraphQL(t, ctx, h.URL()+"/api/graphql", h.GraphQLToken(userID), query, opName, vars, func() string {
		h.sessionMu.Lock()
		defer h.sessionMu.Unlock()
		return h.createGraphQLSession(ctx, userID)
	})
}

func queryGraphQL(t *testing.T, ctx context.Context, url, token, query, opName string, vars any, refreshSession func() string) *QLResponse {
	t.Helper()
	q := struct {
		Query         string
		Variables     any    `json:"variables,omitempty"`
		OperationName string `json:"operationName,omitempty"`
	}{Query: strings.ReplaceAll(query, "\t", ""), Variables: vars, OperationName: opName}

	data, err := json.Marshal(q)
	if err != nil {
		t.Fatal("failed to marshal GraphQL query")
	}
	for retry := 1; ; retry-- {
		t.Log("send GraphQL request")
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
		if err != nil {
			t.Fatal("failed to construct GraphQL request")
		}
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: token})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("send GraphQL request: %s", safeRequestError(err))
		}
		if resp.StatusCode == http.StatusUnauthorized && retry > 0 {
			resp.Body.Close()
			t.Log("GraphQL request returned HTTP 401; attempting session renewal")
			token = refreshSession()
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GraphQL request failed: HTTP %d", resp.StatusCode)
		}

		var response QLResponse
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read GraphQL response: %s", safeRequestError(err))
		}
		if err := json.Unmarshal(raw, &response); err != nil {
			t.Fatal("failed to parse GraphQL response")
		}
		return &response
	}
}

// QLResponse is a generic GraphQL response.
type QLResponse struct {
	Data   json.RawMessage
	Errors []struct {
		Message    string
		Path       QLPath
		Extensions struct {
			Code    string
			Key     string
			FieldID string
		}
	}
}

type QLPath string

func (p *QLPath) UnmarshalJSON(data []byte) error {
	var parts []any
	err := json.Unmarshal(data, &parts)
	if err != nil {
		return err
	}

	var strParts []string
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			strParts = append(strParts, v)
		case float64:
			strParts = append(strParts, strconv.Itoa(int(v)))
		default:
			return errors.Errorf("unexpected path part type: %T", p)
		}
	}

	*p = QLPath(strings.Join(strParts, "."))
	return nil
}
