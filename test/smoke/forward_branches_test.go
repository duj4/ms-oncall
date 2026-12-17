package smoke

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/lock"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/test/smoke/migratetest"
)

type forwardPath struct {
	m       migrate.Connector
	catalog []expectedMigration
	pos     int
	times   ledgerTimes
}

func newForwardPath(t *testing.T, a *pgtest.Admission, catalog []expectedMigration, pos int) *forwardPath {
	t.Helper()
	db := a.NewDatabase(t, "forward_path_")
	p := &forwardPath{m: db.Connect, catalog: catalog}
	p.advance(t, pos)
	return p
}

// Use a new observer after DDL, independent of the migration connection
// and any prepared plans or views of an earlier transaction.
func (p *forwardPath) observe(t *testing.T) *pgx.Conn {
	t.Helper()
	c, err := p.m(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Close(context.Background())) })
	p.times = checkPrefix(t, c, p.catalog[:p.pos], p.times)
	return c
}

func (p *forwardPath) advance(t *testing.T, pos int) *pgx.Conn {
	t.Helper()
	require.Greater(t, pos, p.pos)
	ctx := t.Context()
	c := p.observe(t)
	start := campaignClock(t, c)
	require.NoError(t, c.Close(ctx))
	n, err := p.m.Up(ctx, p.catalog[pos-1].name)
	require.NoError(t, err)
	require.Equal(t, pos-p.pos, n)
	prior := p.pos
	p.pos = pos
	c = p.observe(t)
	end := campaignClock(t, c)
	for _, entry := range p.catalog[prior:pos] {
		at := p.times.applied[entry.id]
		require.True(t, !at.Before(start) && !at.After(end), entry.name)
	}
	return c
}

func (p *forwardPath) finish(t *testing.T) *pgx.Conn {
	t.Helper()
	ctx := t.Context()
	c := p.advance(t, len(p.catalog))
	before := migratetest.Capture(t, ctx, c)
	n, err := p.m.ApplyAll(ctx)
	require.NoError(t, err)
	require.Zero(t, n)
	require.NoError(t, p.m.VerifyAll(ctx))
	require.NoError(t, p.m.VerifyIsLatest(ctx))
	before.RequireEqual(t, migratetest.Capture(t, ctx, c))
	schema, err := os.ReadFile("../../migrate/schema.sql")
	require.NoError(t, err)
	require.True(t, bytes.Equal(schema, canonicalSchemaThrough(t, c, "")))
	return c
}

// At 317 the table, data update, validation and both records are in
// one transaction. Each trigger fails only after observing its phase.
// No sequence is needed to infer execution from a later side effect.
func (p *forwardPath) failPrivacy(t *testing.T, phase string) {
	t.Helper()
	ctx := t.Context()
	c := p.observe(t)
	clean := migratetest.Capture(t, ctx, c)
	table, event, condition := "user_contact_methods", "UPDATE", "OLD.name='Hook' AND NOT OLD.private AND NEW.private"
	switch phase {
	case "execution":
		table, event, condition = "gorp_migrations", "INSERT", fmt.Sprintf("NEW.id='%s'", p.catalog[316].id)
	case "provenance":
		table, event, condition = "ms_oncall_migration_provenance", "INSERT", "NEW.canonical_position=317 AND EXISTS(SELECT FROM gorp_migrations WHERE id=NEW.migration_id)"
	case "convert":
	default:
		t.Fatal("unknown phase")
	}
	campaignExec(t, c, fmt.Sprintf(`CREATE FUNCTION stop_privacy() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
 IF (%s) AND EXISTS(SELECT FROM user_contact_methods WHERE name='Hook' AND private)
 AND EXISTS(SELECT FROM pg_constraint WHERE conrelid='user_contact_methods'::regclass
   AND conname='contact_method_webhook_private_check' AND convalidated=%t)
 THEN RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='stop_%s'; END IF;
 RETURN NEW;
 END; $$;
 CREATE TRIGGER stop_privacy AFTER %s ON %s FOR EACH ROW EXECUTE FUNCTION stop_privacy()`, condition, phase != "convert", phase, event, table))
	before := migratetest.Capture(t, ctx, c)
	n, err := p.m.ApplyAll(ctx)
	require.Zero(t, n)
	var pg *pgconn.PgError
	require.ErrorAs(t, err, &pg)
	require.Equal(t, "23514", pg.Code)
	require.Equal(t, "stop_"+phase, pg.ConstraintName)
	require.ErrorContains(t, err, p.catalog[316].name)
	c = p.observe(t)
	before.RequireEqual(t, migratetest.Capture(t, ctx, c))
	checkPeople(t, c, 316)
	campaignCheck(t, c, "SELECT to_regclass('uik_config') IS NOT NULL AND to_regprocedure('contact_method_force_webhook_private()') IS NULL")
	campaignExec(t, c, "DROP TRIGGER stop_privacy ON "+table+"; DROP FUNCTION stop_privacy()")
	c = p.observe(t)
	clean.RequireEqual(t, migratetest.Capture(t, ctx, c))
	checkPeople(t, c, 316)
	checkRelations(t, c, 316)
	n, err = p.m.Up(ctx, p.catalog[315].name)
	require.NoError(t, err)
	require.Zero(t, n)
	clean.RequireEqual(t, migratetest.Capture(t, ctx, c))
	t.Logf("317 %s SQLSTATE=23514 prefix=316 rollback and re-admission checked", phase)
}

// Cancellation before admission has no transaction to roll back. Require
// a real wait on this database, then join the caller before releasing the lock.
func (p *forwardPath) cancelWaiting(t *testing.T) {
	ctx := t.Context()
	c := p.observe(t)
	before := migratetest.Capture(t, ctx, c)
	var held bool
	require.NoError(t, c.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", lock.GlobalMigrate).Scan(&held))
	require.True(t, held)
	wait, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	var steps int
	var migrationErr error
	go func() {
		defer close(done)
		steps, migrationErr = p.m.ApplyAll(wait)
	}()
	deadline := time.Now().Add(5 * time.Second)
	var blocked bool
	var err error
	for time.Now().Before(deadline) {
		err = c.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database()
   AND pid<>pg_backend_pid() AND state='idle' AND query LIKE '%pg_try_advisory_lock%')`).Scan(&blocked)
		if err != nil || blocked {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	require.NoError(t, err)
	require.True(t, blocked)
	require.ErrorIs(t, migrationErr, context.Canceled)
	require.ErrorContains(t, migrationErr, "get migration lock")
	require.Zero(t, steps)
	require.NoError(t, c.QueryRow(ctx, "SELECT pg_advisory_unlock($1)", lock.GlobalMigrate).Scan(&held))
	require.True(t, held)
	c = p.observe(t)
	before.RequireEqual(t, migratetest.Capture(t, ctx, c))
	checkPeople(t, c, 316)
	checkRelations(t, c, 316)
}

func (p *forwardPath) upgradeContacts(t *testing.T, phase string) migratetest.State {
	t.Helper()
	c := p.observe(t)
	seedCurrent(t, c)
	checkPeople(t, c, 315)
	c = p.advance(t, 316)
	checkPeople(t, c, 316)
	versions := checkGenerated(t, c, 316, nil)
	if phase == "lock" {
		p.cancelWaiting(t)
	} else if phase != "" {
		p.failPrivacy(t, phase)
	}
	c = p.advance(t, 317)
	checkPeople(t, c, 317)
	checkGenerated(t, c, 317, versions)
	requireMigrationRefusal(t, p.m, p.catalog[315].name)
	c = p.finish(t)
	checkGenerated(t, c, 322, versions)
	result := tailBusiness(t, c)
	checkOwnership(t, c)
	return result
}

// The same service and policy are used only after organization ownership
// exists. An unowned historical graph is exercised by TestForwardLegacyRoots.
const ownedService = `
 INSERT INTO organizations(id,classification,display_name,canonical_name)
 VALUES ('00000000-0000-4000-8000-000000000031','NORMAL','Example','example');
 INSERT INTO normal_organizations(organization_id,corporate_mapping_key,iana_time_zone)
 SELECT id,'example','Etc/UTC' FROM organizations WHERE canonical_name='example';
 INSERT INTO escalation_policies(id,name,organization_id)
 SELECT '00000000-0000-4000-8000-000000000032','Primary',organization_id FROM normal_organizations;
 INSERT INTO services(id,name,organization_id,escalation_policy_id)
 SELECT '00000000-0000-4000-8000-000000000033','Example service',organization_id,id FROM escalation_policies;`

func TestForwardBusinessBranches(t *testing.T) {
	a := pgtest.Require(t)
	catalog := campaignCatalog(t)
	for _, tc := range []struct {
		name  string
		pos   int
		check func(*testing.T, *forwardPath)
	}{
		{"early", 1, earlyHistory}, {"resources", 6, legacyResources}, {"events", 281, directEvents}, {"sessions", 302, sessionHistory},
		{"key-refusal", 309, func(t *testing.T, p *forwardPath) { p.refuseKey(t, "generic", false) }},
		{"retired-key", 317, func(t *testing.T, p *forwardPath) { p.refuseKey(t, "universal", false) }},
		{"retired-config", 317, func(t *testing.T, p *forwardPath) { p.refuseKey(t, "generic", true) }},
		{"operations", 317, alertOperations}, {"controls", 282, comparisonControls},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.check(t, newForwardPath(t, a, catalog, tc.pos)) })
	}
	// The reference is independent of the failures and the recovered databases.
	fresh := newForwardPath(t, a, catalog, len(catalog))
	c := fresh.observe(t)
	seedCurrent(t, c)
	control := tailBusiness(t, c)
	for _, phase := range []string{"convert", "execution", "provenance", "lock"} {
		t.Run(phase, func(t *testing.T) {
			p := newForwardPath(t, a, catalog, 315)
			control.RequireEqual(t, p.upgradeContacts(t, phase))
			if phase == "lock" {
				t.Attr("pgtest.checked", "lock=cancelled prefix=316 tail=322 fresh=equal")
			} else {
				t.Attr("pgtest.checked", "fault="+phase+" rolled-back=317 prefix=316 tail=322 fresh=equal")
			}
		})
	}
}

func earlyHistory(t *testing.T, p *forwardPath) {
	c := p.observe(t)
	campaignExec(t, c, `INSERT INTO goalert_user(id,first_name,last_name,email,role,login)
 VALUES ('00000000-0000-4000-8000-000000000001','Single','','alpha@example.invalid','','alpha');
 INSERT INTO contact(id,user_id,name,type,value,opt_out,carrier)
 SELECT '00000000-0000-4000-8000-000000000011',id,'Mobile','SMS','12025550101',true,'ATT' FROM goalert_user;
 INSERT INTO notification_rule(id,user_id,contact_id,delay)
 SELECT '00000000-0000-4000-8000-000000000021',user_id,id,3 FROM contact`)
	// In a single request, 2 must commit even though the execution
	// record for 3 fails. Keep the historical contacts and their text IDs.
	contacts := campaignRows(t, c, "SELECT * FROM contact")
	rules := campaignRows(t, c, "SELECT * FROM notification_rule")
	campaignExec(t, c, fmt.Sprintf("ALTER TABLE gorp_migrations ADD CONSTRAINT stop_settings CHECK(id<>'%s')", p.catalog[2].id))
	n, err := p.m.Up(t.Context(), p.catalog[3].name)
	var pg *pgconn.PgError
	require.ErrorAs(t, err, &pg)
	require.Equal(t, "23514", pg.Code)
	require.Equal(t, "stop_settings", pg.ConstraintName)
	require.ErrorContains(t, err, p.catalog[2].name)
	require.Equal(t, 1, n)
	p.pos = 2
	c = p.observe(t)
	campaignCheck(t, c, `SELECT to_regclass('user_contact_methods') IS NULL AND to_regclass('user_notification_rules') IS NULL
 AND to_regtype('enum_user_contact_method_type') IS NULL AND to_regtype('enum_user_contact_method_carrier') IS NULL
 AND NOT EXISTS(SELECT FROM pg_extension WHERE extname='pgcrypto')`)
	require.Equal(t, contacts, campaignRows(t, c, "SELECT * FROM contact"))
	require.Equal(t, rules, campaignRows(t, c, "SELECT * FROM notification_rule"))
	campaignExec(t, c, "ALTER TABLE gorp_migrations DROP CONSTRAINT stop_settings")
	c = p.observe(t)
	campaignCheck(t, c, "SELECT NOT EXISTS(SELECT FROM pg_constraint WHERE conname='stop_settings')")
	campaignCheck(t, c, "SELECT name='Single' AND role='user' AND bio='' FROM users")
	requireMigrationRefusal(t, p.m, p.catalog[0].name)
	t.Log("3 execution SQLSTATE=23514 committed=2 rollback and re-admission checked")
	c = p.advance(t, 3)
	campaignCheck(t, c, `SELECT count(*)=1 AND bool_and(cm.carrier='ATT' AND r.delay=3 AND cm.disabled AND cm.type='SMS' AND cm.value='12025550101')
 FROM user_contact_methods cm JOIN user_notification_rules r ON cm.id=r.contact_method_id AND cm.user_id=r.user_id`)
	c = p.advance(t, 6)
	campaignCheck(t, c, "SELECT delay_minutes=3 FROM user_notification_rules")
	c = p.advance(t, 21)
	campaignCheck(t, c, "SELECT value='+12025550101' AND disabled FROM user_contact_methods")
	c = p.advance(t, 30)
	campaignCheck(t, c, "SELECT pg_typeof(created_at)='timestamp'::regtype AND created_at IS NOT NULL FROM user_notification_rules")
	c = p.advance(t, 45)
	var created time.Time
	require.NoError(t, c.QueryRow(t.Context(), "SELECT created_at FROM user_notification_rules").Scan(&created))
	require.True(t, created.Equal(p.times.applied[p.catalog[29].id]))
	c = p.finish(t)
	var retained time.Time
	require.NoError(t, c.QueryRow(t.Context(), "SELECT created_at FROM user_notification_rules").Scan(&retained))
	require.True(t, retained.Equal(created))
	expectRows(t, c, `SELECT u.id,u.name,u.role::text,cm.id,cm.disabled,cm.dest,r.id,r.delay_minutes
 FROM users u JOIN user_contact_methods cm ON u.id=cm.user_id JOIN user_notification_rules r ON r.contact_method_id=cm.id AND r.user_id=u.id`,
		`SELECT '00000000-0000-4000-8000-000000000001'::uuid,'Single'::text,'user'::text,'00000000-0000-4000-8000-000000000011'::uuid,true,
 '{"Type":"builtin-twilio-sms","Args":{"phone_number":"+12025550101"}}'::jsonb,'00000000-0000-4000-8000-000000000021'::uuid,3`)
	t.Attr("pgtest.checked", "role=2 rollback=3 contacts=3 country=21 timestamps=45 tail=322")
}

func directEvents(t *testing.T, p *forwardPath) {
	c := p.observe(t)
	campaignExec(t, c, ownedService+`
 INSERT INTO alerts(service_id,summary,status,dedup_key) SELECT id,'Example','triggered','other:example' FROM services;
 INSERT INTO rotations(name,organization_id,type,time_zone)
 SELECT name,organization_id,'daily','Etc/UTC' FROM normal_organizations CROSS JOIN (VALUES('A'),('B')) r(name);
 UPDATE rotations SET description='changed' WHERE name='A'`)
	campaignCheck(t, c, `SELECT count(*)=3 AND count(DISTINCT entity_id)=2 FROM entity_updates WHERE entity_type='rotation'`)
	const alert = "SELECT id,service_id,created_at,dedup_key FROM alerts"
	const rotations = "SELECT id,name,organization_id,description,type,time_zone FROM rotations"
	campaignCheck(t, c, `SELECT count(*)=2 AND count(DISTINCT name)=2 AND bool_and(name IN ('A','B') AND organization_id='00000000-0000-4000-8000-000000000031') FROM rotations`)
	campaignCheck(t, c, `SELECT status='triggered' AND summary='Example' AND service_id='00000000-0000-4000-8000-000000000033' FROM alerts`)
	statusJob := historicalRows(t, c, 1, `SELECT jsonb_build_object('AlertID',id),2::smallint,25::smallint FROM alerts`,
		`SELECT args,priority,max_attempts FROM river_job WHERE kind='status-manager-look-for-work'`)
	oldAlert := historicalRows(t, c, 1, alert, alert)
	oldRotations := historicalRows(t, c, 2, rotations, rotations)
	rotationJobs := historicalRows(t, c, 2, `SELECT jsonb_build_object('RotationID',id),2::smallint,25::smallint FROM rotations`,
		`SELECT args,priority,max_attempts FROM river_job WHERE kind='rotation-manager-update'`)
	c = p.advance(t, 282)
	oldAlert(c)
	oldRotations(c)
	campaignExec(t, c, "UPDATE alerts SET status=status")
	campaignCheck(t, c, "SELECT NOT EXISTS(SELECT FROM river_job WHERE kind='status-manager-look-for-work')")
	campaignExec(t, c, "UPDATE alerts SET status='active'; UPDATE alerts SET summary='Edited'")
	const status = `SELECT count(*)=1 AND bool_and(a.status='active' AND a.summary='Edited'
 AND s.name='Example service' AND s.organization_id=e.organization_id AND e.name='Primary' AND o.canonical_name='example')
 FROM alerts a JOIN services s ON s.id=a.service_id JOIN escalation_policies e ON e.id=s.escalation_policy_id
 JOIN organizations o ON o.id=s.organization_id`
	statusJob(c)
	oldAlert(c)
	campaignCheck(t, c, status)
	c = p.advance(t, 283)
	campaignCheck(t, c, "SELECT NOT EXISTS(SELECT FROM entity_updates WHERE entity_type='rotation')")
	check := func(db *pgx.Conn) {
		oldAlert(db)
		oldRotations(db)
		statusJob(db)
		campaignCheck(t, db, status)
		rotationJobs(db)
	}
	check(c)
	check(signalJobs(t, p, c))
	t.Attr("pgtest.checked", "status=282 rotations=283 queues=285 cycles=287 guard=289 retirement=319 tail=322")
}

func sessionHistory(t *testing.T, p *forwardPath) {
	c := p.advance(t, 303)
	requireMigrationRefusal(t, p.m, p.catalog[301].name)
	campaignExec(t, c, `INSERT INTO users(id,name) VALUES('00000000-0000-4000-8000-000000000001','Session');
 INSERT INTO auth_user_sessions(id,user_id,user_agent) SELECT gen_random_uuid(),id,'legacy' FROM users`)
	identity := campaignRows(t, c, "SELECT id,user_id,created_at,last_access_at FROM auth_user_sessions")
	c = p.advance(t, 304)
	require.Equal(t, identity, campaignRows(t, c, "SELECT id,user_id,created_at,last_access_at FROM auth_user_sessions"))
	campaignCheck(t, c, "SELECT audit_resource_id IS NOT NULL AND audit_resource_id<>'00000000-0000-0000-0000-000000000000' FROM auth_user_sessions")
	requireMigrationRefusal(t, p.m, p.catalog[302].name)
	old := campaignRows(t, c, "SELECT id,user_id,audit_resource_id,created_at,last_access_at FROM auth_user_sessions")
	require.Len(t, old, 1)
	c = p.advance(t, 310)
	require.Equal(t, old, campaignRows(t, c, "SELECT id,user_id,audit_resource_id,created_at,last_access_at FROM auth_user_sessions"))
	c = p.advance(t, 311)
	campaignExec(t, c, `INSERT INTO auth_user_sessions(id,user_id,user_agent) SELECT gen_random_uuid(),id,'current' FROM users`)
	check := func(c *pgx.Conn) {
		require.Equal(t, old, campaignRows(t, c, "SELECT id,user_id,audit_resource_id,created_at,last_access_at FROM auth_user_sessions WHERE user_agent='legacy'"))
		campaignCheck(t, c, `SELECT count(*)=2 AND count(DISTINCT audit_resource_id)=2 AND count(DISTINCT user_agent)=2
   AND bool_and(ROW(credential_hash,previous_credential_hash,last_rotated_at,expired_at) IS NULL AND
    (legacy_session_cutoff IS NOT DISTINCT FROM CASE WHEN user_agent='legacy' THEN m.applied_at END))
   FROM auth_user_sessions s JOIN users u ON u.id=s.user_id CROSS JOIN ms_oncall_migration_provenance m WHERE m.canonical_position=311`)
	}
	check(c)
	check(p.finish(t))
	t.Attr("pgtest.checked", "identity=304 cutoff=311 legacy=1 current=1 tail=322")
}

func (p *forwardPath) refuseKey(t *testing.T, kind string, config bool) {
	c := p.observe(t)
	ctx := t.Context()
	campaignExec(t, c, ownedService)
	tag, err := c.Exec(ctx, "INSERT INTO integration_keys(service_id,name,type) SELECT id,'Example key',$1 FROM services", kind)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	if p.pos == 309 {
		campaignExec(t, c, `INSERT INTO alerts(service_id,summary,dedup_key) SELECT id,'History','other:history' FROM services;
    INSERT INTO alert_logs(alert_id,event,message,sub_type,sub_integration_key_id)
    SELECT a.id,'created','Created','integration_key',k.id FROM alerts a JOIN integration_keys k ON k.service_id=a.service_id`)
		audit := historicalRows(t, c, 1, `SELECT l.id,l.alert_id,l.timestamp,l.message,l.sub_type,k.audit_resource_id,NULL::uuid
     FROM alert_logs l JOIN integration_keys k ON l.sub_integration_key_id=k.id WHERE k.audit_resource_id<>k.id`,
			`SELECT id,alert_id,timestamp,message,sub_type,sub_integration_key_audit_id,sub_integration_key_id FROM alert_logs`)
		audit(p.advance(t, 310))
		c = p.advance(t, 311)
		audit(c)
	}
	if config {
		campaignExec(t, c, `INSERT INTO uik_config(id,config,primary_token) SELECT id,'{"Version":1}',gen_random_uuid() FROM integration_keys`)
	}
	state := migratetest.Capture(t, ctx, c)
	n, err := p.m.ApplyAll(ctx)
	require.Zero(t, n)
	var pg *pgconn.PgError
	require.ErrorAs(t, err, &pg)
	require.ErrorContains(t, err, p.catalog[p.pos].name)
	if p.pos == 311 {
		require.Equal(t, "55000", pg.Code)
		require.Contains(t, pg.Message, "requires an empty integration_keys")
	} else {
		require.Equal(t, "P0001", pg.Code)
		require.Contains(t, pg.Message, "prior disposition")
	}
	state.RequireEqual(t, migratetest.Capture(t, ctx, p.observe(t)))
	if p.pos == 311 {
		t.Attr("pgtest.checked", "history=310 rejected=312 unchanged=311")
	} else {
		t.Attr("pgtest.checked", "rejected=318 unchanged=317")
	}
}

func alertOperations(t *testing.T, p *forwardPath) {
	c := p.observe(t)
	campaignExec(t, c, ownedService+`INSERT INTO integration_keys(service_id,name,type) SELECT id,'Retained','generic' FROM services`)
	const key = `SELECT k.id,k.name,k.audit_resource_id,k.service_id,k.type::text,k.created_at,k.expires_at,k.revoked_at,s.organization_id
  FROM integration_keys k JOIN services s ON s.id=k.service_id`
	campaignCheck(t, c, `SELECT count(*)=1 AND bool_and(name='Retained' AND type='generic' AND id<>audit_resource_id AND revoked_at IS NULL
  AND isfinite(created_at) AND expires_at-created_at=interval '2160 hours') FROM integration_keys`)
	retained := campaignRows(t, c, key)
	require.Len(t, retained, 1)
	c = p.advance(t, 318)
	require.Equal(t, retained, campaignRows(t, c, key))
	campaignCheck(t, c, "SELECT to_regclass('uik_config') IS NULL")
	c = p.advance(t, 319)
	campaignExec(t, c, `
  UPDATE escalation_policies SET repeat=-1;
 INSERT INTO alerts(service_id,summary,status,created_at,source,dedup_key)
 SELECT id,'Historical','closed','2020-01-01Z','manual',NULL FROM services;
 INSERT INTO alerts(service_id,summary,status,created_at,source,dedup_key)
 SELECT id,'Unmeasured','closed','2020-01-01Z','manual',NULL FROM services;
 INSERT INTO alerts(service_id,summary,status,source,dedup_key)
 SELECT id,'Open','triggered','manual','user:one' FROM services;
 INSERT INTO alerts(service_id,summary,status,source,dedup_key)
 SELECT id,'Other','triggered','manual','other:one' FROM services;
 INSERT INTO alert_metrics(alert_id,service_id,closed_at)
 SELECT id,service_id,'2020-01-02 12:34:56.123456Z' FROM alerts WHERE summary='Historical'`)
	before := campaignRows(t, c, "SELECT id,service_id,summary,created_at FROM alerts")
	check := func(c *pgx.Conn) {
		require.Equal(t, retained, campaignRows(t, c, key))
		require.Equal(t, before, campaignRows(t, c, "SELECT id,service_id,summary,created_at FROM alerts"))
		expectRows(t, c, `SELECT a.summary,a.dedup_key,a.closed_at,e.repeat FROM alerts a
  JOIN services s ON s.id=a.service_id JOIN escalation_policies e ON s.escalation_policy_id=e.id AND s.organization_id=e.organization_id`,
			`VALUES ('Historical',NULL,'2020-01-02 12:34:56.123456Z'::timestamptz,9),('Unmeasured',NULL,NULL,9),('Open','manual-user:one',NULL,9),('Other','other:one',NULL,9)`)
	}
	check(p.advance(t, 320))
	check(p.finish(t))
	t.Attr("pgtest.checked", "key=318 repeat=9 closed=1 namespaced=1 tail=322")
}

func comparisonControls(t *testing.T, p *forwardPath) {
	c := p.observe(t)
	pairs := []struct{ label, left, right string }{
		{"null-empty", "NULL::text", "''::text"},
		{"empty-null", "''::text", "NULL::text"},
		{"null-text", "NULL::text", "'null'::text"},
		{"json-null", "NULL::jsonb", "'null'::jsonb"},
		{"missing-key", `'{}'::jsonb`, `'{"x":null}'::jsonb`},
		{"json-type", `'{"x":1}'::jsonb`, `'{"x":"1"}'::jsonb`},
		{"boolean", "true", "'t'::text"},
		{"numeric", "9007199254740993.00000000001", "9007199254740993.00000000000"},
		{"precision", "1::numeric(24,2)", "1::numeric(23,2)"},
		{"array", "ARRAY[1,2,2]", "ARRAY[2,1,2]"},
		{"lost", "1 UNION ALL SELECT 1", "1"},
		{"extra", "1", "1 UNION ALL SELECT 1"},
		{"multiplicity", "1 UNION ALL SELECT 2 UNION ALL SELECT 1", "1 UNION ALL SELECT 2 UNION ALL SELECT 2"},
		{"uuid", "'00000000-0000-4000-8000-000000000001'::uuid", "'00000000-0000-4000-8000-000000000002'::uuid"},
		{"microsecond", "'2020-01-01 00:00:00.000001Z'::timestamptz", "'2020-01-01 00:00:00Z'::timestamptz"},
		{"time-type", "'2020-01-01'::timestamp", "'2020-01-01Z'::timestamptz"},
		{"time-precision", "'2020-01-01'::timestamp(3)", "'2020-01-01'::timestamp(6)"},
		{"length", "'a'::varchar(1)", "'a'::varchar(8)"},
		{"framing", "'ab'::text,'c'::text", "'a'::text,'bc'::text"},
		{"foreign-key", "1,2 UNION ALL SELECT 2,1", "1,1 UNION ALL SELECT 2,2"},
	}
	require.Len(t, pairs, 20)
	for _, tc := range pairs {
		a := campaignRows(t, c, "SELECT "+tc.left)
		require.NotEqual(t, a, campaignRows(t, c, "SELECT "+tc.right), tc.label)
		t.Log("rejected", tc.label)
	}
	expectRows(t, c, `VALUES (1),(2),(2)`, `VALUES (2),(1),(2)`)
	expectRows(t, c, `SELECT '{"x":1,"y":null}'::jsonb`, `SELECT '{"y":null,"x":1}'::jsonb`)
	campaignExec(t, c, `CREATE TABLE probe_parent(id int PRIMARY KEY);
 CREATE TABLE probe_child(id int, parent_id int CONSTRAINT probe_fk REFERENCES probe_parent ON DELETE CASCADE,
 CONSTRAINT probe_positive CHECK (id>0), CONSTRAINT probe_unique UNIQUE(id));
 INSERT INTO probe_parent VALUES(1),(2); INSERT INTO probe_child VALUES(1,2),(2,1)`)
	for _, change := range []string{
		"DROP CONSTRAINT probe_unique",
		"DROP CONSTRAINT probe_positive, ADD CONSTRAINT probe_positive CHECK(id>=0)",
		"DROP CONSTRAINT probe_fk, ADD CONSTRAINT probe_fk FOREIGN KEY(parent_id) REFERENCES probe_parent ON DELETE RESTRICT",
	} {
		state := migratetest.Capture(t, t.Context(), c)
		campaignExec(t, c, "ALTER TABLE probe_child "+change)
		next := migratetest.Capture(t, t.Context(), c)
		require.Equal(t, state["public.probe_child"], next["public.probe_child"])
		require.NotEqual(t, state["constraints"], next["constraints"])
		t.Log("rejected", change)
	}
	// Corrupt copies only. The actual database and its ledgers remain intact.
	var records []sourceRecord
	for i, e := range p.catalog[:p.pos] {
		records = append(records, sourceRecord{i + 1, e, p.times.applied[e.id], p.times.recorded[e.id]})
	}
	validate := func(rows []sourceRecord) error {
		return validateSource(p.catalog[:p.pos], rows, p.times.applied, p.times.recorded)
	}
	require.NoError(t, validate(records))
	require.Error(t, validate(records[:len(records)-1]))
	require.Error(t, validate(append(records, records[0])))
	t.Log("rejected missing and extra provenance")
	changes := map[string]func(*sourceRecord){
		"duplicate":   func(r *sourceRecord) { *r = records[0] },
		"order":       func(r *sourceRecord) { r.position++ },
		"digest":      func(r *sourceRecord) { r.entry.digest = records[0].entry.digest },
		"predecessor": func(r *sourceRecord) { r.entry.previous = nil },
		"binding":     func(r *sourceRecord) { r.entry.source = "{}" },
		"dependency":  func(r *sourceRecord) { r.entry.dependency = "root" },
		"origin":      func(r *sourceRecord) { r.entry.origin = "PRE_LEDGER_BOOTSTRAP" },
		"applied":     func(r *sourceRecord) { r.applied = r.applied.Add(time.Microsecond) },
		"recorded":    func(r *sourceRecord) { r.recorded = r.recorded.Add(time.Microsecond) },
	}
	require.Len(t, changes, 9)
	for label, change := range changes {
		modified := slices.Clone(records)
		change(&modified[281])
		require.Error(t, validate(modified), label)
		t.Log("rejected provenance", label)
	}
	t.Attr("pgtest.checked", "typed=20 catalog=3 ledger=11")
}
