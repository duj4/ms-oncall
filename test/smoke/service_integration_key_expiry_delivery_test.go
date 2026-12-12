package smoke

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/config"
	"github.com/target/goalert/engine/integrationkeyexpiry"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/graphql2/graphqlapp"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/test/smoke/harness"
)

func TestServiceIntegrationKeyExpiryDelivery(t *testing.T) {
	if !harness.Isolated() {
		t.Skip("requires the private pgtest runner")
	}
	f := newKeyLifecycleFixture(t)
	a := f.h.App()
	ctx := permission.SystemContext(t.Context(), "ExpiryTest")
	db := a.DB()
	update := func(fn func(config.Config) config.Config, reload bool) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback() })
		if !reload {
			// Keep the running cache stale in this fixture even if its database
			// listener is active. Restore notifications in the same transaction.
			_, err = tx.ExecContext(ctx, `ALTER TABLE config DISABLE TRIGGER trg_config_update`)
			require.NoError(t, err)
		}
		_, err = a.ConfigStore.UpdateConfigTx(ctx, tx, func(c config.Config) (config.Config, error) { return fn(c), nil })
		require.NoError(t, err)
		if !reload {
			_, err = tx.ExecContext(ctx, `ALTER TABLE config ENABLE TRIGGER trg_config_update`)
			require.NoError(t, err)
		}
		require.NoError(t, tx.Commit())
		if reload {
			require.NoError(t, a.ConfigStore.Reload(ctx))
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, query, args...)
		require.NoError(t, err)
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		require.NoError(t, db.QueryRowContext(ctx, query, args...).Scan(&n))
		return n
	}
	target := func(scope, id string) string { return fmt.Sprintf("{scope:%s,id:%q}", scope, id) }
	set := func(target string, revision int, addresses string) *stepOrganizationResponse {
		return f.query(t, fmt.Sprintf(`mutation {setIntegrationKeyExpiryRecipients(target:%s,revision:%d,addresses:[%s]) {
			revision recipients {address allowed}
		}}`, target, revision, addresses))
	}
	service := target("service", f.h.UUID("service-a"))
	org := target("organization", harness.SmokeOrganizationID)
	foreign := target("service", f.h.UUID("service-b"))
	update(func(c config.Config) config.Config {
		c.IntegrationKeyExpiry.AllowedEmailDomains = []string{"example.test"}
		c.IntegrationKeyExpiry.PlatformRecipients = []string{"platform@example.test", "shared@example.test"}
		c.General.PublicURL = "https://goalert.example.test/portal?unused=strip#strip"
		return c
	}, true)

	require.Empty(t, set(service, 0, `"service@EXAMPLE.TEST","shared@example.test"`).Errors)
	require.Empty(t, set(org, 0, `"org@example.test","shared@example.test"`).Errors)
	require.NotEmpty(t, set(service, 0, `"stale@example.test"`).Errors)
	require.NotEmpty(t, set(service, 1, `"unapproved@unapproved.test"`).Errors)
	require.NotEmpty(t, set(service, 1, `"team@example.test\r\nBcc: other@example.test"`).Errors)
	require.NotEmpty(t, set(foreign, 0, `"foreign@example.test"`).Errors)
	require.NotEmpty(t, f.query(t, fmt.Sprintf(`{integrationKeyExpiryRecipients(target:%s){revision}}`, foreign)).Errors)
	ikSetAuthority(t, f.h, "ORG_MEMBER", false)
	require.NotEmpty(t, set(service, 1, `"member@example.test"`).Errors)
	require.NotEmpty(t, f.query(t, fmt.Sprintf(`{integrationKeyExpiryRecipients(target:%s){revision}}`, org)).Errors)
	ikSetAuthority(t, f.h, "ORG_ADMIN", false)

	direct := &graphqlapp.App{DB: db, ConfigStore: a.ConfigStore}
	serviceTarget := graphql2.IntegrationKeyExpiryRecipientTarget{ID: f.h.UUID("service-a"), Scope: graphql2.IntegrationKeyExpiryRecipientScopeService}
	keyContext := permission.UserSourceContext(t.Context(), f.h.UUID("user-a"), permission.RoleAdmin,
		&permission.SourceInfo{Type: permission.SourceTypeGQLAPIKey, ID: f.h.UUID("synthetic-personal-key")})
	ingressContext := permission.SourceContext(permission.ServiceContext(t.Context(), f.h.UUID("service-a")),
		&permission.SourceInfo{Type: permission.SourceTypeIntegrationKey, ID: f.h.UUID("synthetic-integration")})
	for _, nonHuman := range []context.Context{keyContext, ingressContext} {
		_, err := direct.Query().IntegrationKeyExpiryRecipients(nonHuman, serviceTarget)
		require.True(t, permission.IsPermissionError(err))
		_, err = direct.Mutation().SetIntegrationKeyExpiryRecipients(nonHuman, serviceTarget, 1, []string{"denied@example.test"})
		require.True(t, permission.IsPermissionError(err))
	}

	foreignAdmin := f.h.UUID("foreign-pa")
	exec("INSERT INTO users (id,name,email,role) VALUES ($1,'Foreign Platform Admin','','admin')", foreignAdmin)
	exec(`INSERT INTO user_organization_assignments (user_id,effective_organization_id,
		effective_organization_classification,effective_normal_organization_id,organization_role,
		mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count)
		VALUES ($1,$2,'NORMAL',$2,'ORG_MEMBER','EXACTLY_ONE',now(),'expiry-synthetic',1)`, foreignAdmin, f.h.UUID("org-b"))
	// A foreign PlatformAdmin can manage traditional-key recipients. Adding
	// their own address through either direct tier does not alter the direct recipient scope.
	foreignToken := f.h.GraphQLToken(foreignAdmin)
	for _, setting := range []struct{ target, addresses string }{
		{service, `"service@example.test","shared@example.test","foreignpa@example.test"`},
		{org, `"org@example.test","shared@example.test","platform@example.test"`},
	} {
		query := fmt.Sprintf(`mutation {setIntegrationKeyExpiryRecipients(target:%s,revision:1,addresses:[%s]) {revision}}`, setting.target, setting.addresses)
		result := stepOrganizationPost(t, f.h, map[string]any{"query": query}, foreignToken, false)
		require.Empty(t, result.Errors)
	}
	addEmail := func(user, address string, pending, disabled bool) {
		exec(`INSERT INTO user_contact_methods (user_id,name,dest,pending,disabled,private)
			VALUES ($1,'Synthetic address',jsonb_build_object('Type','builtin-smtp-email',
				'Args',jsonb_build_object('email_address',$2::text)),$3,$4,true)`, user, address, pending, disabled)
	}
	addEmail(f.h.UUID("user-a"), "orgadmin@example.test", false, false)
	addEmail(f.h.UUID("user-a"), "shared@example.test", false, false)
	addEmail(f.h.UUID("user-a"), "pending@example.test", true, false)
	addEmail(f.h.UUID("user-a"), "disabled@example.test", false, true)
	addEmail(foreignAdmin, "foreignpa@example.test", false, false)

	key := f.issue(t, "Expiry original", "generic", ",lifetimeDays:14")
	replacement := f.issue(t, "Expiry replacement", "generic", ",lifetimeDays:90")
	exec("UPDATE services SET maintenance_expires_at=now()+interval '1 day' WHERE id=$1", f.h.UUID("service-a"))
	scanner := integrationkeyexpiry.New(db, a.ConfigStore, notification.NewManager(a.DestRegistry), a.RiverDBSQL)
	other := integrationkeyexpiry.New(db, a.ConfigStore, notification.NewManager(a.DestRegistry), a.RiverDBSQL)
	update(func(c config.Config) config.Config { c.SMTP.Enable = false; return c }, true)
	require.NoError(t, scanner.Scan(ctx))
	require.Zero(t, count("SELECT count(*) FROM integration_key_expiry_reminders"))
	relay := a.ConfigStore.Config().SMTP.Address
	update(func(c config.Config) config.Config {
		c.SMTP.Enable = true
		c.SMTP.Address = "bad..example.test"
		return c
	}, true)
	require.NoError(t, scanner.Scan(ctx))
	require.Zero(t, count("SELECT count(*) FROM integration_key_expiry_reminders"))
	update(func(c config.Config) config.Config { c.SMTP.Address = relay; return c }, true)

	// InsertTx and the receipts must roll back together if the River write fails.
	exec(`CREATE FUNCTION expiry_test_fail_insert() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic River write failure'; END $$`)
	exec(`CREATE TRIGGER expiry_test_fail_insert BEFORE INSERT ON river_job FOR EACH ROW
		WHEN (NEW.kind='integration_key_expiry_delivery') EXECUTE FUNCTION expiry_test_fail_insert()`)
	require.Error(t, scanner.Scan(ctx))
	require.Zero(t, count("SELECT count(*) FROM integration_key_expiry_reminders"))
	exec("DROP TRIGGER expiry_test_fail_insert ON river_job")
	errs := make(chan error, 2)
	for _, worker := range []*integrationkeyexpiry.Worker{scanner, other} {
		go func() { errs <- worker.Scan(ctx) }()
	}
	for range 2 {
		require.NoError(t, <-errs)
	}
	require.NoError(t, scanner.Scan(ctx))
	countKey := func(id string) int {
		return count(`SELECT count(*) FROM integration_key_expiry_reminders WHERE key_audit_id=$1`, id)
	}
	require.Equal(t, 6, countKey(key.ID))
	require.Zero(t, countKey(replacement.ID))
	require.Equal(t, 6, count("SELECT count(*) FROM river_job WHERE kind='integration_key_expiry_delivery' AND args ? 'id' AND args - 'id' = '{}'::jsonb"))

	// The persisted policy changes while the running app cache still allows
	// the domain. The same queued jobs must acquire no SMTP attempt.
	update(func(c config.Config) config.Config { c.IntegrationKeyExpiry.AllowedEmailDomains = nil; return c }, false)
	require.NotEmpty(t, a.ConfigStore.Config().IntegrationKeyExpiry.AllowedEmailDomains)
	stale := f.query(t, fmt.Sprintf(`{ integrationKeyExpiryRecipients(target:%s){recipients{address allowed}} }`, service))
	require.Empty(t, stale.Errors)
	require.NotContains(t, string(stale.Data), `"allowed":true`)
	require.NotContains(t, string(stale.Data), "orgadmin@example.test")
	require.NotEmpty(t, set(service, 2, `"new@example.test"`).Errors)
	require.NoError(t, a.Engine.Resume(ctx))
	require.Eventually(t, func() bool {
		var n int
		err := db.QueryRowContext(ctx, "SELECT count(*) FROM river_job WHERE kind='integration_key_expiry_delivery' AND state='scheduled'").Scan(&n)
		return err == nil && n == 6
	}, 15*time.Second, 50*time.Millisecond)
	require.Zero(t, count("SELECT sum(attempts) FROM integration_key_expiry_reminders"))
	f.h.SMTP().WaitAndAssert()
	require.NoError(t, a.Engine.Pause(ctx))

	update(func(c config.Config) config.Config {
		c.IntegrationKeyExpiry.AllowedEmailDomains = []string{"example.test"}
		return c
	}, false)
	exec("UPDATE river_job SET state='available', scheduled_at=now() WHERE kind='integration_key_expiry_delivery' AND state='scheduled'")
	require.NoError(t, a.Engine.Resume(ctx))
	for _, addr := range []string{"service", "org", "shared", "orgadmin", "foreignpa", "platform"} {
		f.h.SMTP().ExpectMessage(addr+"@example.test", "Expiry original", "Integration Key Service A", "replacement")
	}
	f.h.SMTP().WaitAndAssert()
	require.Eventually(t, func() bool {
		var n int
		err := db.QueryRowContext(ctx, "SELECT count(*) FROM integration_key_expiry_reminders WHERE state='sent' AND attempts=1").Scan(&n)
		return err == nil && n == 6
	}, 5*time.Second, 30*time.Millisecond)
	require.True(t, key.Lifecycle.ExpiresAt.Equal(f.load(t, key.ID).Lifecycle.ExpiresAt))
	require.Equal(t, 4, count(`SELECT count(*) FROM product_audit_events
		WHERE outcome='committed' AND actor_kind='human' AND target_organization_id=$1
			AND operation IN ('service.expiry_recipients.update','organization.expiry_recipients.update')`, harness.SmokeOrganizationID))

	// Stop the startup scan before creating a new legitimate recipient for the
	// original key. This keeps the final invalid-key assertions isolated.
	require.NoError(t, a.Engine.Pause(ctx))
	defaultAdmin, defaultMember := f.h.UUID("default-expiry-admin"), f.h.UUID("default-expiry-member")
	exec("INSERT INTO users (id,name,email,role) VALUES ($1,'Default Platform Admin','','admin'),($2,'Default Member','','user')", defaultAdmin, defaultMember)
	for _, id := range []string{defaultAdmin, defaultMember} {
		exec(`INSERT INTO user_organization_assignments (user_id,effective_organization_id,
			effective_organization_classification,organization_role,mapping_outcome,
			authoritative_evaluated_at,source_config_version,matched_count)
			VALUES ($1,$2,'DEFAULT','NONE','ZERO',now(),'expiry-synthetic',0)`, id, organization.DefaultOrganizationID)
	}
	post := func(user, query string) *stepOrganizationResponse {
		return stepOrganizationPost(t, f.h, map[string]any{"query": query}, f.h.GraphQLToken(user), false)
	}
	read := fmt.Sprintf(`{integrationKeyExpiryRecipients(target:%s){revision}}`, service)
	write := fmt.Sprintf(`mutation {setIntegrationKeyExpiryRecipients(target:%s,revision:2,addresses:["defaultpa@example.test"]) {revision}}`, service)
	require.NotEmpty(t, post(defaultMember, read).Errors)
	require.NotEmpty(t, post(defaultMember, write).Errors)
	require.Empty(t, post(defaultAdmin, read).Errors)
	require.Empty(t, post(defaultAdmin, write).Errors)
	const configQuery = `{config(all:true){id}}`
	require.NotEmpty(t, post(defaultMember, configQuery).Errors)
	configResponse := post(defaultAdmin, configQuery)
	require.Empty(t, configResponse.Errors)
	require.JSONEq(t, `{"config":[{"id":"Maintenance.AlertCleanupDays"}]}`, string(configResponse.Data))
	require.Zero(t, count(`SELECT cardinality(home_addresses) FROM service_expiry_recipients WHERE service_id=$1`, f.h.UUID("service-a")))

	require.Empty(t, f.revoke(t, key.ID).Errors)
	revoked := f.issue(t, "Expiry then revoked", "generic", ",lifetimeDays:5")
	expiring := f.issue(t, "Expiry then expires", "generic", ",lifetimeDays:1")
	require.NoError(t, scanner.Scan(ctx))
	pendingRevoked, pendingExpiring := countKey(revoked.ID), countKey(expiring.ID)
	require.Positive(t, pendingRevoked)
	require.Positive(t, pendingExpiring)
	pending := pendingRevoked + pendingExpiring
	require.Empty(t, f.revoke(t, revoked.ID).Errors)
	f.setClock(t, f.start.Add(24*time.Hour))
	require.NoError(t, a.Engine.Resume(ctx))
	require.Eventually(t, func() bool {
		var n int
		err := db.QueryRowContext(ctx, `SELECT count(*) FROM integration_key_expiry_reminders
			WHERE key_audit_id IN ($1,$2) AND state='expired' AND attempts=0`, revoked.ID, expiring.ID).Scan(&n)
		return err == nil && n == pending
	}, 15*time.Second, 50*time.Millisecond)
}
