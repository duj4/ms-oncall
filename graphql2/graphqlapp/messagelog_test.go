package graphqlapp

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
)

func TestMessageDiagnosticsRejectInvalidAuthorityBeforeStore(t *testing.T) {
	valid, _, fixture := ikAuthorityContext(t, organization.OrganizationRoleMember, true)
	other, _, _ := ikAuthorityContext(t, organization.OrganizationRoleMember, true)
	require.NoError(t, authorizeMessageDiagnostics(valid))
	require.NoError(t, authorizeMessageDiagnostics(permission.SystemContext(t.Context(), "Test")))

	requester := *auth.RequesterFromContext(valid)
	legacy := permission.UserSourceContext(t.Context(), fixture.user.String(), permission.RoleAdmin, permission.Source(valid))
	missing := auth.WithRequester(legacy, requester)
	mismatched := permission.SourceContext(valid, &permission.SourceInfo{Type: permission.SourceTypeAuthProvider, ID: uuid.NewString()})
	machine := permission.UserSourceContext(t.Context(), fixture.user.String(), permission.RoleAdmin,
		&permission.SourceInfo{Type: permission.SourceTypeGQLAPIKey, ID: uuid.NewString()})
	integration := permission.ServiceSourceContext(t.Context(), uuid.NewString(),
		&permission.SourceInfo{Type: permission.SourceTypeIntegrationKey, ID: uuid.NewString()})
	for name, ctx := range map[string]context.Context{
		"missing Human authority":       missing,
		"another principal's authority": executioncontext.WithExecutionContext(missing, *executioncontext.ExecutionContextFromContext(other)),
		"mismatched signed Session":     mismatched,
		"System over Human identity":    permission.SystemContext(valid, "Test"),
		"unverified Admin":              permission.UserContext(t.Context(), fixture.user.String(), permission.RoleAdmin),
		"Machine":                       machine,
		"Integration Key":               integration,
	} {
		t.Run(name, func(t *testing.T) {
			app := new(App) // There is no Store available at this boundary.
			_, err := app.Query().MessageLogs(ctx, nil)
			require.True(t, permission.IsPermissionError(err))
			_, err = app.Query().DebugMessages(ctx, nil)
			require.True(t, permission.IsPermissionError(err))
			_, err = app.MessageLogConnectionStats().TimeSeries(ctx, nil, graphql2.TimeSeriesOptions{})
			require.True(t, permission.IsPermissionError(err))
		})
	}
}
