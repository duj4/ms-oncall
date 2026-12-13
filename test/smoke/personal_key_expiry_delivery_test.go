package smoke

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app"
	"github.com/target/goalert/config"
	"github.com/target/goalert/engine/integrationkeyexpiry"
	"github.com/target/goalert/engine/personalkeyexpiry"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/permission"
)

const personalExpiryQueue = "personal-key-expiry"

type personalExpiryFixture struct {
	personalFixture
	ctx     context.Context
	db      *sql.DB
	scanner *personalkeyexpiry.Worker
}

func newPersonalExpiryFixture(t *testing.T, before ...beforeEnginePause) personalExpiryFixture {
	t.Helper()
	return personalWithExpiry(t, newPersonalFixture(t, before...))
}

func personalWithExpiry(t *testing.T, f personalFixture) personalExpiryFixture {
	t.Helper()
	a := f.h.App()
	ctx := permission.SystemContext(t.Context(), "PersonalKeyExpiryTest")
	require.NoError(t, a.Engine.Pause(ctx))
	result := personalExpiryFixture{
		personalFixture: f, ctx: ctx, db: a.DB(),
		scanner: personalkeyexpiry.New(a.DB(), a.ConfigStore, notification.NewManager(a.DestRegistry), a.RiverDBSQL),
	}
	result.config(t, func(c *config.Config) {
		c.General.PublicURL = "https://goalert.example.test/portal?hidden=strip#strip"
		c.IntegrationKeyExpiry.AllowedEmailDomains = []string{"example.test", "*.corp.test"}
		c.IntegrationKeyExpiry.PlatformRecipients = []string{"platform-list@example.test"}
	})
	return result
}

func (f personalExpiryFixture) config(t *testing.T, update func(*config.Config)) {
	t.Helper()
	tx, err := f.db.BeginTx(f.ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = f.h.App().ConfigStore.UpdateConfigTx(f.ctx, tx, func(c config.Config) (config.Config, error) {
		update(&c)
		return c, nil
	})
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
}

func (f personalExpiryFixture) addEmail(t *testing.T, user, address string, pending, disabled bool) string {
	t.Helper()
	var id string
	require.NoError(t, f.db.QueryRowContext(f.ctx, `INSERT INTO user_contact_methods (user_id,name,dest,pending,disabled,private)
		VALUES ($1,'Synthetic expiry address',jsonb_build_object('Type','builtin-smtp-email',
		'Args',jsonb_build_object('email_address',$2::text)),$3,$4,true) RETURNING id`,
		f.h.UUID(user), address, pending, disabled).Scan(&id))
	return id
}

func (f personalExpiryFixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var count int
	require.NoError(t, f.db.QueryRowContext(f.ctx, query, args...).Scan(&count))
	return count
}

func (f personalExpiryFixture) waitCount(t *testing.T, expected int, query string, args ...any) {
	t.Helper()
	require.Eventually(t, func() bool {
		var count int
		err := f.db.QueryRowContext(f.ctx, query, args...).Scan(&count)
		return err == nil && count == expected
	}, 15*time.Second, 30*time.Millisecond)
}

func (f personalExpiryFixture) clock(t *testing.T, at time.Time) {
	t.Helper()
	s2Exec(t, f.s2Fixture, "UPDATE personal_key_test_clock SET decision_at=$1", at)
}

func (f personalExpiryFixture) stepJobs(t *testing.T) {
	t.Helper()
	s2Exec(t, f.s2Fixture, `UPDATE river_job SET state='available',scheduled_at=now()
		WHERE queue=$1 AND kind='personal_key_expiry_delivery' AND state='scheduled'`, personalExpiryQueue)
	require.NoError(t, f.h.App().Engine.Resume(f.ctx))
}

func TestPersonalKeyExpiryDelivery(t *testing.T) {
	f := newPersonalExpiryFixture(t)
	f.addEmail(t, "om", "Member@EXAMPLE.TEST", false, false)
	f.addEmail(t, "om", "Member@example.test", false, false)
	f.addEmail(t, "om", "member-other@west.corp.test", false, false)
	f.addEmail(t, "om", "pending@example.test", true, false)
	f.addEmail(t, "om", "disabled@example.test", false, true)
	f.addEmail(t, "om", "wildcard-root@corp.test", false, false)
	f.addEmail(t, "om", "wrong-label@notcorp.test", false, false)
	f.addEmail(t, "om", "wrong-domain@example.test.other", false, false)
	f.addEmail(t, "om", "malformed@example.test\r\nBcc: other@example.test", false, false)
	f.addEmail(t, "oa", "org-admin@example.test", false, false)
	f.addEmail(t, "pam", "platform-admin@example.test", false, false)
	f.addEmail(t, "pd0", "default-admin@example.test", false, false)
	f.addEmail(t, "ba", "foreign-admin@example.test", false, false)

	s2Exec(t, f.s2Fixture, "UPDATE users SET email='profile-only@example.test' WHERE id=$1", f.h.UUID("b"))
	s2Exec(t, f.s2Fixture, "UPDATE services SET maintenance_expires_at=now()+interval '1 day' WHERE id=$1", f.h.UUID("svc-a"))
	s2Exec(t, f.s2Fixture, `INSERT INTO organization_expiry_recipients (organization_id,addresses,home_addresses,revision)
		VALUES ($1,ARRAY['org-list@example.test'],ARRAY['org-list@example.test'],1)`, f.h.UUID("s2-org-a"))
	s2Exec(t, f.s2Fixture, `INSERT INTO service_expiry_recipients (service_id,organization_id,addresses,home_addresses,revision)
		VALUES ($1,$2,ARRAY['service-list@example.test'],ARRAY['service-list@example.test'],1)`, f.h.UUID("svc-a"), f.h.UUID("s2-org-a"))

	fifteen, seven, one := 15, 7, 1
	original := f.issue(t, "om", &fifteen)
	replacement := f.issue(t, "om", &seven)
	orgAdmin := f.issue(t, "oa", &seven)
	platformAdmin := f.issue(t, "pam", &seven)
	defaultAdmin := f.issue(t, "pd0", &one)
	noEmail := f.issue(t, "b", &seven)
	f.gql(t, replacement.Token, "{user{id}}").requireOK(t, "user")

	relay := f.h.App().ConfigStore.Config().SMTP.Address
	f.config(t, func(c *config.Config) { c.SMTP.Enable = false })
	require.NoError(t, f.scanner.Scan(f.ctx))
	require.Zero(t, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders"))
	f.config(t, func(c *config.Config) { c.SMTP.Enable = true; c.SMTP.Address = "invalid..example.test" })
	require.NoError(t, f.scanner.Scan(f.ctx))
	require.Zero(t, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders"))
	f.config(t, func(c *config.Config) { c.SMTP.Address = relay })

	s2Exec(t, f.s2Fixture, `CREATE FUNCTION reject_personal_expiry_job() RETURNS trigger LANGUAGE plpgsql AS
		'BEGIN IF NEW.queue=''personal-key-expiry'' THEN RAISE EXCEPTION ''synthetic enqueue failure''; END IF; RETURN NEW; END'`)
	s2Exec(t, f.s2Fixture, "CREATE TRIGGER reject_personal_expiry_job BEFORE INSERT ON river_job FOR EACH ROW EXECUTE FUNCTION reject_personal_expiry_job()")
	require.Error(t, f.scanner.Scan(f.ctx))
	require.Zero(t, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders"))
	require.Zero(t, f.count(t, "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_delivery'"))
	s2Exec(t, f.s2Fixture, "DROP TRIGGER reject_personal_expiry_job ON river_job")

	a := f.h.App()
	other := personalkeyexpiry.New(f.db, a.ConfigStore, notification.NewManager(a.DestRegistry), a.RiverDBSQL)
	errs := make(chan error, 2)
	go func() { errs <- f.scanner.Scan(f.ctx) }()
	go func() { errs <- other.Scan(f.ctx) }()
	require.NoError(t, <-errs)
	require.NoError(t, <-errs)
	require.NoError(t, f.scanner.Scan(f.ctx))
	for _, want := range []struct {
		key   personalReceipt
		count int
	}{
		{original, 0}, {replacement, 2}, {orgAdmin, 1}, {platformAdmin, 1}, {defaultAdmin, 1}, {noEmail, 0},
	} {
		require.Equal(t, want.count, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id=$1", want.key.Key.ID))
	}
	require.Equal(t, 5, f.count(t, `SELECT count(*) FROM river_job j JOIN personal_key_expiry_reminders r
		ON (j.args->>'id')::uuid=r.id WHERE j.kind='personal_key_expiry_delivery' AND j.queue=$1 AND j.args-'id'='{}'`, personalExpiryQueue))
	require.Zero(t, f.count(t, "SELECT count(*) FROM integration_key_expiry_reminders"))

	require.NoError(t, a.Engine.Resume(f.ctx))
	for _, address := range []string{"Member@example.test", "member-other@west.corp.test", "org-admin@example.test", "platform-admin@example.test"} {
		f.h.SMTP().ExpectMessage(address, "Personal GraphQL API key expiry reminder", "7-day reminder", "goalert.example.test/portal/profile", "replacement")
	}
	f.h.SMTP().ExpectMessage("default-admin@example.test", "Personal GraphQL API key expiry reminder", "1-day reminder", "goalert.example.test/portal/profile")
	f.waitCount(t, 5, "SELECT count(*) FROM personal_key_expiry_reminders WHERE state='sent' AND attempts=1")
	f.h.SMTP().WaitAndAssert()
	require.Equal(t, 1, f.count(t, "SELECT count(*) FROM personal_graphql_api_keys WHERE id=$1 AND expires_at=$2 AND last_used_at IS NOT NULL",
		replacement.Key.ID, replacement.Key.ExpiresAt))

	// A new process delivers the already queued job and discovers the original
	// exactly at 14 days. Already sent reminders remain deduplicated.
	require.NoError(t, a.Engine.Pause(f.ctx))
	f.addEmail(t, "b", "late-owner@example.test", false, false)
	require.NoError(t, f.scanner.Scan(f.ctx))
	var queuedID string
	require.NoError(t, f.db.QueryRowContext(f.ctx, `SELECT id FROM personal_key_expiry_reminders
		WHERE key_id=$1 AND stage=7 AND state='queued'`, noEmail.Key.ID).Scan(&queuedID))
	f.clock(t, original.Key.ExpiresAt.Add(-14*24*time.Hour))
	f.h.RestartGoAlertWithAppCfgHook(func(cfg *app.Config) { cfg.InitialConfig = nil })
	f.db = f.h.App().DB()
	f.h.SMTP().ExpectMessage("Member@example.test", "Personal GraphQL API key expiry reminder", "14-day reminder")
	f.h.SMTP().ExpectMessage("member-other@west.corp.test", "Personal GraphQL API key expiry reminder", "14-day reminder")
	f.h.SMTP().ExpectMessage("late-owner@example.test", "Personal GraphQL API key expiry reminder", "7-day reminder")
	f.waitCount(t, 1, "SELECT count(*) FROM personal_key_expiry_reminders WHERE id=$1 AND state='sent' AND attempts=1", queuedID)
	f.h.SMTP().WaitAndAssert()
	require.Equal(t, 2, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id=$1 AND stage=14", original.Key.ID))

	// The same management UUID can exist in both namespaces. Service groups
	// still receive Service Key mail from the separate worker and queue.
	a = f.h.App()
	require.NoError(t, a.Engine.Pause(f.ctx))
	s2Exec(t, f.s2Fixture, `INSERT INTO integration_keys (audit_resource_id, service_id, name, type, expires_at)
		VALUES ($1,$2,'Service namespace control','generic',now()+interval '6 days')`,
		replacement.Key.ID, f.h.UUID("svc-a"))
	serviceScanner := integrationkeyexpiry.New(f.db, a.ConfigStore, notification.NewManager(a.DestRegistry), a.RiverDBSQL)
	require.NoError(t, serviceScanner.Scan(f.ctx))
	require.Equal(t, 6, f.count(t, "SELECT count(*) FROM integration_key_expiry_reminders WHERE key_audit_id=$1 AND stage=7", replacement.Key.ID))
	require.Equal(t, 2, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id=$1 AND stage=7", replacement.Key.ID))
	require.NoError(t, a.Engine.Resume(f.ctx))
	for _, address := range []string{"service-list", "org-list", "platform-list", "org-admin", "platform-admin", "default-admin"} {
		f.h.SMTP().ExpectMessage(address+"@example.test", "Integration key expiry reminder", "Service namespace control")
	}
	f.waitCount(t, 6, "SELECT count(*) FROM integration_key_expiry_reminders WHERE key_audit_id=$1 AND state='sent'", replacement.Key.ID)
	f.h.SMTP().WaitAndAssert()
}

func TestPersonalKeyExpiryAdmissionChanges(t *testing.T) {
	f := newPersonalExpiryFixture(t, waitForInitialScan)
	// Delivery can finish before River even starts its RunOnStart
	// transaction. Wait for this generation's actual scan before pausing.
	app := f.h.App()
	stopped := app.River.Stopped()
	generation := 0
	resume := func(retry bool) {
		t.Helper()
		select {
		case <-stopped:
		default:
			t.Fatal("previous River generation still running")
		}
		before := f.count(t, "SELECT coalesce(max(id),0) FROM river_job WHERE kind='personal_key_expiry_scan'")
		if retry {
			f.stepJobs(t)
		} else {
			require.NoError(t, app.Engine.Resume(f.ctx))
		}
		next := app.River.Stopped()
		if next == nil || next == stopped {
			t.Fatal("missing new River generation")
		}
		stopped = next
		generation++
		f.waitCount(t, 1, "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_scan' AND id>$1 AND state='completed'", before)
		select {
		case <-stopped:
			t.Fatal("River stopped before pause")
		default:
		}
		t.Logf("River generation %d completed startup scan", generation)
	}
	pause := func() {
		t.Helper()
		require.NoError(t, app.Engine.Pause(f.ctx))
		select {
		case <-stopped:
			t.Logf("River generation %d stopped", generation)
		default:
			t.Fatal("Pause returned with live workers")
		}
	}
	member := f.addEmail(t, "om", "member@example.test", false, false)
	deleted := f.addEmail(t, "om", "deleted@example.test", false, false)
	changed := f.addEmail(t, "om", "changed@example.test", false, false)
	f.addEmail(t, "oa", "revoked@example.test", false, false)
	f.addEmail(t, "pam", "invalidated@example.test", false, false)
	f.addEmail(t, "pd0", "owner-deleted@example.test", false, false)
	f.addEmail(t, "ba", "exact-expiration@example.test", false, false)
	f.addEmail(t, "b", "domain-only@west.corp.test", false, false)
	seven, one := 7, 1
	live := f.issue(t, "om", &seven)
	revoked := f.issue(t, "oa", &seven)
	invalidated := f.issue(t, "pam", &seven)
	ownerDeleted := f.issue(t, "pd0", &seven)
	expires := f.issue(t, "ba", &one)
	outsideDomain := f.issue(t, "b", &seven)
	require.NoError(t, f.scanner.Scan(f.ctx))
	require.Equal(t, 8, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders"))
	ledger := expiryLedger{}
	ledger.seed(t, f.db, live, 7, "member@example.test", "sent")
	ledger.seed(t, f.db, live, 7, "deleted@example.test", "expired")
	ledger.seed(t, f.db, live, 7, "changed@example.test", "expired")
	ledger.seed(t, f.db, revoked, 7, "revoked@example.test", "expired")
	ledger.seed(t, f.db, invalidated, 7, "invalidated@example.test", "expired")
	ledger.seed(t, f.db, ownerDeleted, 7, "owner-deleted@example.test", "deleted")
	ledger.seed(t, f.db, expires, 1, "exact-expiration@example.test", "deleted")
	ledger.seed(t, f.db, outsideDomain, 7, "domain-only@west.corp.test", "expired")
	// Owner deletion and retention remove two reminders. Keep their jobs
	// accountable by retaining the synthetic IDs in memory only.
	var removedIDs string
	require.NoError(t, f.db.QueryRowContext(f.ctx, "SELECT jsonb_agg(id)::text FROM personal_key_expiry_reminders WHERE key_id IN ($1,$2)", ownerDeleted.Key.ID, expires.Key.ID).Scan(&removedIDs))
	f.config(t, func(c *config.Config) { c.IntegrationKeyExpiry.AllowedEmailDomains = nil })
	s2Exec(t, f.s2Fixture, "UPDATE user_contact_methods SET disabled=true WHERE id=$1", member)
	s2Exec(t, f.s2Fixture, "DELETE FROM user_contact_methods WHERE id=$1", deleted)
	s2Exec(t, f.s2Fixture, `UPDATE user_contact_methods SET dest=jsonb_set(dest,'{Args,email_address}','"replacement@example.test"'),disabled=true WHERE id=$1`, changed)
	f.human(t, "oa", fmt.Sprintf("mutation{revokePersonalKey(id:%q)}", revoked.Key.ID)).requireOK(t, "revokePersonalKey")
	s2Exec(t, f.s2Fixture, "UPDATE users SET role='user' WHERE id=$1", f.h.UUID("pam"))
	s2Exec(t, f.s2Fixture, "UPDATE users SET role='admin' WHERE id=$1", f.h.UUID("pam"))
	s2Exec(t, f.s2Fixture, "DELETE FROM users WHERE id=$1", f.h.UUID("pd0"))
	require.Zero(t, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id=$1", ownerDeleted.Key.ID))
	f.clock(t, expires.Key.ExpiresAt)
	resume(false)
	f.waitCount(t, 3, "SELECT count(*) FROM personal_key_expiry_reminders WHERE state='expired' AND attempts=0 AND key_id IN ($1,$2,$3)",
		revoked.Key.ID, invalidated.Key.ID, expires.Key.ID)
	f.waitCount(t, 4, "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_delivery' AND state='scheduled'")
	require.Zero(t, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE attempts>0"))
	f.h.SMTP().WaitAndAssert()
	pause()

	f.config(t, func(c *config.Config) { c.IntegrationKeyExpiry.AllowedEmailDomains = []string{"example.test"} })
	// The old contact methods are still ineligible. The new address can
	// register its own logical reminder after the next scan.
	resume(true)
	f.waitCount(t, 4, "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_delivery' AND state='scheduled'")
	require.Zero(t, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE attempts>0"))
	f.h.SMTP().WaitAndAssert()
	pause()
	// A previously admitted address can recover while SMTP is disabled.
	// Its queued job must wait with its attempt counter untouched.
	f.config(t, func(c *config.Config) { c.SMTP.Enable = false })
	s2Exec(t, f.s2Fixture, "UPDATE user_contact_methods SET disabled=false WHERE id=$1", member)
	resume(true)
	f.waitCount(t, 4, "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_delivery' AND state='scheduled'")
	require.Zero(t, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE attempts>0"))
	f.h.SMTP().WaitAndAssert()
	pause()

	f.config(t, func(c *config.Config) { c.SMTP.Enable = true })
	s2Exec(t, f.s2Fixture, "UPDATE user_contact_methods SET disabled=false WHERE id=$1", changed)
	require.NoError(t, f.scanner.Scan(f.ctx))
	ledger.seed(t, f.db, live, 7, "replacement@example.test", "sent")
	resume(true)
	f.h.SMTP().ExpectMessage("member@example.test", "Personal GraphQL API key expiry reminder")
	f.h.SMTP().ExpectMessage("replacement@example.test", "Personal GraphQL API key expiry reminder")
	f.waitCount(t, 2, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id=$1 AND state='sent'", live.Key.ID)
	require.Zero(t, f.count(t, "SELECT attempts FROM personal_key_expiry_reminders WHERE key_id=$1", outsideDomain.Key.ID))
	f.h.SMTP().WaitAndAssert()
	pause()

	f.clock(t, live.Key.ExpiresAt.Add(-24*time.Hour))
	require.NoError(t, f.scanner.Scan(f.ctx))
	ledger.seed(t, f.db, live, 1, "member@example.test", "sent")
	ledger.seed(t, f.db, live, 1, "replacement@example.test", "sent")
	resume(true)
	f.h.SMTP().ExpectMessage("member@example.test", "1-day reminder")
	f.h.SMTP().ExpectMessage("replacement@example.test", "1-day reminder")
	f.waitCount(t, 2, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id=$1 AND stage=1 AND state='sent'", live.Key.ID)
	f.waitCount(t, 2, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id=$1 AND stage=7 AND state='expired' AND attempts=0", live.Key.ID)
	f.h.SMTP().WaitAndAssert()
	t.Run("delivery_ledger", func(t *testing.T) {
		require.Equal(t, 5, generation)
		require.Equal(t, 4, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id=$1 AND state='sent' AND attempts=1", live.Key.ID))
		require.Zero(t, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE attempts>1 OR (key_id<>$1 AND attempts>0)", live.Key.ID))
		// Eight original deliveries (including the removed owner), one
		// replacement address and two one-day deliveries. Snoozes reuse
		// the same jobs. Persistence can lag the last SMTP transaction.
		f.waitCount(t, 0, "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_delivery' AND state<>'completed'")
		require.Equal(t, 11, f.count(t, "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_delivery' AND state='completed'"))
		require.Equal(t, 11, f.count(t, "SELECT count(DISTINCT args->>'id') FROM river_job WHERE kind='personal_key_expiry_delivery'"))
		require.Zero(t, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE state NOT IN ('sent','expired')"))
		require.Equal(t, 5, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE state='expired' AND attempts=0"))
		require.Zero(t, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id IN ($1,$2)", ownerDeleted.Key.ID, expires.Key.ID))
		require.Zero(t, f.count(t, `WITH expected AS (
            SELECT jsonb_array_elements_text($1::jsonb) AS id
            UNION SELECT id::text FROM personal_key_expiry_reminders
        ), deliveries AS (
            SELECT args->>'id' AS id FROM river_job WHERE kind='personal_key_expiry_delivery'
        )
        SELECT count(*) FROM expected FULL JOIN deliveries USING(id)
        WHERE expected.id IS NULL OR deliveries.id IS NULL`, removedIDs))
	})
	f.h.StopProducers()
	t.Run("final_delivery", func(t *testing.T) {
		select {
		case <-stopped:
		default:
			t.Fatal("final River generation not stopped")
		}
		ledger.verify(t, f)
	})
}

func TestPersonalKeyExpiryRetries(t *testing.T) {
	f := newPersonalExpiryFixture(t)
	method := f.addEmail(t, "om", "retry@example.test", false, false)
	f.addEmail(t, "oa", "exhaust@example.test", false, false)
	seven := 7
	retry := f.issue(t, "om", &seven)
	exhaust := f.issue(t, "oa", &seven)
	relay := f.h.App().ConfigStore.Config().SMTP.Address
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	unavailable := listener.Addr().String()
	require.NoError(t, listener.Close())

	f.config(t, func(c *config.Config) { c.SMTP.Address = unavailable })
	require.NoError(t, f.scanner.Scan(f.ctx))
	require.NoError(t, f.h.App().Engine.Resume(f.ctx))
	for attempt := 1; attempt <= 4; attempt++ {
		f.waitCount(t, 2, "SELECT count(*) FROM personal_key_expiry_reminders WHERE attempts=$1", attempt)
		if attempt < 4 {
			f.waitCount(t, 2, "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_delivery' AND state='scheduled'")
			require.NoError(t, f.h.App().Engine.Pause(f.ctx))
			f.clock(t, f.now.Add(time.Duration(1<<attempt)*time.Minute))
			f.stepJobs(t)
		}
	}
	f.waitCount(t, 2, "SELECT count(*) FROM personal_key_expiry_reminders WHERE state='exhausted' AND attempts=4")
	f.h.SMTP().WaitAndAssert()
	require.NoError(t, f.h.App().Engine.Pause(f.ctx))
	recovered := f.issue(t, "om", &seven)
	require.NoError(t, f.scanner.Scan(f.ctx))
	f.stepJobs(t)
	f.waitCount(t, 1, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id=$1 AND attempts=1", recovered.Key.ID)
	f.waitCount(t, 1, "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_delivery' AND state='scheduled'")
	require.NoError(t, f.h.App().Engine.Pause(f.ctx))

	f.config(t, func(c *config.Config) { c.SMTP.Address = relay })
	s2Exec(t, f.s2Fixture, "UPDATE user_contact_methods SET disabled=true WHERE id=$1", method)
	f.clock(t, f.now.Add(10*time.Minute))
	f.stepJobs(t)
	f.waitCount(t, 1, "SELECT count(*) FROM river_job WHERE kind='personal_key_expiry_delivery' AND state='scheduled'")
	require.Equal(t, 1, f.count(t, "SELECT attempts FROM personal_key_expiry_reminders WHERE key_id=$1", recovered.Key.ID))
	f.h.SMTP().WaitAndAssert()
	require.NoError(t, f.h.App().Engine.Pause(f.ctx))

	s2Exec(t, f.s2Fixture, "UPDATE user_contact_methods SET disabled=false WHERE id=$1", method)
	f.stepJobs(t)
	f.h.SMTP().ExpectMessage("retry@example.test", "Personal GraphQL API key expiry reminder")
	f.waitCount(t, 1, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id=$1 AND state='sent' AND attempts=2", recovered.Key.ID)
	require.Equal(t, 2, f.count(t, "SELECT count(*) FROM personal_key_expiry_reminders WHERE key_id IN ($1,$2) AND state='exhausted'", retry.Key.ID, exhaust.Key.ID))
	f.h.SMTP().WaitAndAssert()
}
