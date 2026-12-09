package integrationkey

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/search"
)

func TestIntegrationKeySearchAuthorityIsNotCursorState(t *testing.T) {
	home := uuid.New()
	opts := InKeySearchOptions{Search: "prefix", AfterID: uuid.NewString(), Omit: []string{uuid.NewString()}}
	data, err := (intKeyRenderData{InKeySearchOptions: opts, OrganizationID: uuid.NullUUID{UUID: home, Valid: true}}).Normalize()
	require.NoError(t, err)
	query, _, err := search.RenderQuery(context.Background(), intKeySearchTemplate, data)
	require.NoError(t, err)
	require.Contains(t, query, "s.organization_id =")
	require.NotContains(t, query, "key.type IN")
	require.NotRegexp(t, `[^:]:[a-zA-Z]`, query)
	require.Contains(t, query, "WHERE (lower(key.name), key.audit_resource_id) >")
	require.Contains(t, query, "key.audit_resource_id = ANY")
	require.NotContains(t, query, "key.id::text")
	require.Contains(t, query, "ORDER BY lower(key.name), key.audit_resource_id")
}

func TestIntegrationKeySearchPlatformTargetsBeforeLimit(t *testing.T) {
	for _, afterID := range []string{"", uuid.NewString()} {
		data, err := (intKeyRenderData{InKeySearchOptions: InKeySearchOptions{AfterID: afterID, Limit: 2}, PlatformAdminHome: uuid.NullUUID{UUID: uuid.New(), Valid: true}}).Normalize()
		require.NoError(t, err)
		query, _, err := search.RenderQuery(context.Background(), intKeySearchTemplate, data)
		require.NoError(t, err)
		require.Contains(t, query, "JOIN normal_organizations")
		require.Contains(t, query, "o.classification = 'NORMAL'")

		require.NotRegexp(t, `[^:]:[a-zA-Z]`, query)
		if afterID != "" {
			require.Contains(t, query, "JOIN eligible anchor")
		}
	}
}
