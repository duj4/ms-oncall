package smoke

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/test/smoke/migratetest"
)

func verifyMigrationPosition(t *testing.T, m migrate.Connector, position int) {
	t.Helper()
	err := m.VerifyAll(t.Context())
	if position == len(migrate.Names()) {
		require.NoError(t, err)
	} else {
		require.ErrorContains(t, err, "has not been applied")
	}
}

func requireMigrationRefusal(t *testing.T, m migrate.Connector, target string) {
	t.Helper()
	ctx := t.Context()
	c, err := m(ctx)
	require.NoError(t, err)
	defer c.Close(ctx)
	before := migratetest.Capture(t, ctx, c)
	position := len(before["public.gorp_migrations"])
	require.Greater(t, position, 1)
	n, err := m.Up(ctx, target)
	require.ErrorIs(t, err, migrate.ErrLowerTarget)
	require.Zero(t, n)
	before.RequireEqual(t, migratetest.Capture(t, ctx, c))
	n, err = m.Up(ctx, migrate.Names()[position-1])
	require.NoError(t, err)
	require.Zero(t, n)
	before.RequireEqual(t, migratetest.Capture(t, ctx, c))
}

type expectedMigration struct {
	id, name, original, digest, source, bundle, provenance, adaptation, dependency, origin string
	previous                                                                               *string
}

// Build expectations independently from the checked-in manifest and files.
// The exported copy and the database are both subjects of the comparison.
func campaignCatalog(t *testing.T) []expectedMigration {
	t.Helper()
	export := t.TempDir()
	require.NoError(t, migrate.DumpMigrations(export))
	read := func(path string) []byte { data, err := os.ReadFile(path); require.NoError(t, err); return data }
	raw := read("../../migrate/history.json")
	require.Equal(t, raw, read(filepath.Join(export, "migration-history.json")))
	var history struct {
		Bundles []struct {
			ID, Provenance string
			First          int `json:"first_position"`
			Source         json.RawMessage
			Adaptation     string `json:"adaptation_evidence"`
			Depends        struct {
				Bundle           string `json:"bundle_id"`
				ID               string `json:"migration_id"`
				SHA256, Evidence string
			} `json:"depends_on"`
			Entries []struct {
				ID, SHA256 string
				Original   string `json:"original_id"`
			}
		}
	}
	require.NoError(t, json.Unmarshal(raw, &history))
	var catalog []expectedMigration
	for _, b := range history.Bundles {
		require.Equal(t, len(catalog)+1, b.First)
		source, err := json.Marshal(b.Source)
		require.NoError(t, err)
		for j, e := range b.Entries {
			data := read("../../migrate/migrations/" + e.ID)
			require.Equal(t, e.SHA256, fmt.Sprintf("%x", sha256.Sum256(data)))
			require.Equal(t, data, read(filepath.Join(export, "migrations", e.ID)))
			m := expectedMigration{id: e.ID, name: strings.TrimSuffix(e.ID[15:], ".sql"), original: e.Original, digest: e.SHA256,
				source: string(source), bundle: b.ID, provenance: b.Provenance, adaptation: b.Adaptation, origin: "CANONICAL_EXECUTION", dependency: "CANONICAL_HISTORY_ROOT"}
			if len(catalog) < 274 {
				m.origin = "PRE_LEDGER_BOOTSTRAP"
			}
			if len(catalog) > 0 {
				prior := catalog[len(catalog)-1]
				m.previous = &prior.id
				m.dependency = fmt.Sprintf("CANONICAL_PREDECESSOR|id=%s|sha256=%s", prior.id, prior.digest)
				if j == 0 {
					d := b.Depends
					require.Equal(t, []string{prior.bundle, prior.id, prior.digest}, []string{d.Bundle, d.ID, d.SHA256})
					m.dependency = fmt.Sprintf("BUNDLE_DEPENDENCY|bundle=%s|id=%s|sha256=%s|evidence=%s", d.Bundle, d.ID, d.SHA256, d.Evidence)
				}
			}
			catalog = append(catalog, m)
		}
	}
	names := migrate.Names()
	require.Len(t, catalog, 323)
	require.Len(t, names, len(catalog))
	for i, m := range catalog {
		require.Equal(t, m.name, names[i])
	}
	return catalog
}

type ledgerTimes struct{ applied, recorded map[string]time.Time }

func checkPrefix(t *testing.T, c *pgx.Conn, expected []expectedMigration, last ledgerTimes) ledgerTimes {
	t.Helper()
	ctx := t.Context()
	var execution, source bool
	require.NoError(t, c.QueryRow(ctx, `SELECT to_regclass('public.gorp_migrations') IS NOT NULL,
        to_regclass('public.ms_oncall_migration_provenance') IS NOT NULL`).Scan(&execution, &source))
	require.Equal(t, len(expected) > 0, execution)
	require.Equal(t, len(expected) >= 275, source)
	if !execution {
		return ledgerTimes{}
	}
	times := ledgerTimes{make(map[string]time.Time), make(map[string]time.Time)}
	rows, err := c.Query(ctx, "SELECT id, applied_at FROM public.gorp_migrations")
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var id string
		var at time.Time
		require.NoError(t, rows.Scan(&id, &at))
		require.False(t, at.IsZero())
		require.NotContains(t, times.applied, id)
		times.applied[id] = at
	}
	require.NoError(t, rows.Err())
	require.Len(t, times.applied, len(expected))
	for _, m := range expected {
		if _, ok := times.applied[m.id]; !ok {
			t.Fatalf("missing %s", m.id)
		}
		if old, ok := last.applied[m.id]; ok && !old.Equal(times.applied[m.id]) {
			t.Fatalf("applied time changed for %s", m.id)
		}
	}
	if !source {
		return times
	}
	rows, err = c.Query(ctx, `SELECT canonical_position,migration_id,migration_name,original_migration_id,content_sha256,source_binding,
        bundle_id,provenance_class,adaptation_evidence,dependency_evidence,record_origin,predecessor_migration_id,applied_at,recorded_at
        FROM public.ms_oncall_migration_provenance ORDER BY canonical_position`)
	require.NoError(t, err)
	defer rows.Close()
	var observed []sourceRecord
	for rows.Next() {
		var r sourceRecord
		got := &r.entry
		require.NoError(t, rows.Scan(&r.position, &got.id, &got.name, &got.original, &got.digest, &got.source, &got.bundle, &got.provenance, &got.adaptation, &got.dependency, &got.origin, &got.previous, &r.applied, &r.recorded))
		observed = append(observed, r)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, validateSource(expected, observed, times.applied, last.recorded))
	for _, r := range observed {
		times.recorded[r.entry.id] = r.recorded
	}
	return times
}

func campaignCheck(t *testing.T, c *pgx.Conn, query string) {
	t.Helper()
	var ok bool
	require.NoError(t, c.QueryRow(t.Context(), query).Scan(&ok))
	require.True(t, ok, query)
}

func TestFullMigrationCampaign(t *testing.T) {
	admission := pgtest.Require(t)
	database := admission.NewDatabase(t, "migrate_campaign_")
	migrations := migrate.Connector(database.Connect)
	catalog := campaignCatalog(t)
	transitions := campaignTransitions()
	require.Len(t, transitions, len(catalog))
	var times ledgerTimes
	var previous migratetest.State
	var versions map[string]string
	var defaultCreated time.Time
	for i, m := range catalog {
		if !t.Run(m.name, func(t *testing.T) {
			ctx := t.Context()
			c, err := database.Connect(ctx)
			require.NoError(t, err)
			defer c.Close(ctx)
			require.Equal(t, database.Name(), c.Config().Database)
			checkPrefix(t, c, catalog[:i], times)
			if i == 280 {
				campaignCheck(t, c, "SELECT NOT EXISTS(TABLE services) AND NOT EXISTS(TABLE schedules) AND NOT EXISTS(TABLE rotations) AND NOT EXISTS(TABLE escalation_policies)")
			}
			tr, ok := transitions[i+1]
			require.True(t, ok)
			tr.check(t, c, false)
			start := campaignClock(t, c)
			n, err := migrations.Up(ctx, m.name)
			require.NoError(t, err)
			require.Equal(t, 1, n)
			times = checkPrefix(t, c, catalog[:i+1], times)
			end := campaignClock(t, c)
			require.True(t, !times.applied[m.id].Before(start) && !times.applied[m.id].After(end))
			tr.check(t, c, true)
			t.Logf("transition %d invariant=%t checked before and after Up", i+1, tr.invariant)
			pos := i + 1
			switch pos {
			case 48:
				campaignExec(t, c, campaignPeople)
			case 92:
				campaignExec(t, c, campaignStatus)
			case 315:
				require.Len(t, campaignRows(t, c, "SELECT id FROM user_contact_methods"), 3)
				campaignExec(t, c, campaignWebhook)
			}
			checkBusinessPrefix(t, c, pos)
			checkPeople(t, c, pos)
			checkSeeds(t, c, pos)
			if pos >= 276 {
				var created time.Time
				require.NoError(t, c.QueryRow(ctx, "SELECT created_at FROM organizations WHERE classification='DEFAULT'").Scan(&created))
				if pos == 276 {
					require.True(t, !created.Before(times.applied[m.id]) && !created.After(end))
					defaultCreated = created
				}
				require.True(t, created.Equal(defaultCreated))
			}
			checkRelations(t, c, pos)
			versions = checkGenerated(t, c, pos, versions)
			state := migratetest.Capture(t, ctx, c)
			checkRowDelta(t, c, pos, previous, state)
			previous = state
			require.NotEmpty(t, state["constraints"])
			require.Len(t, state["public.gorp_migrations"], i+1)
			n, err = migrations.Up(ctx, m.name)
			require.NoError(t, err)
			require.Zero(t, n)
			state.RequireEqual(t, migratetest.Capture(t, ctx, c))
			prior, refusal, want := "unknown", "unknown", migrate.ErrUnknownTarget
			if i > 0 {
				prior, refusal, want = catalog[i-1].name, "lower", migrate.ErrLowerTarget
			}
			n, err = migrations.Up(ctx, prior)
			require.ErrorIs(t, err, want)
			require.Zero(t, n)
			state.RequireEqual(t, migratetest.Capture(t, ctx, c))
			t.Attr("pgtest.checked", fmt.Sprintf("prefix=%d step=1 repeat=0 rejected=%s unchanged=2 differential=checked", len(times.applied), refusal))
		}) {
			return
		}
	}
	ctx := t.Context()
	c, err := database.Connect(ctx)
	require.NoError(t, err)
	defer c.Close(ctx)
	state := migratetest.Capture(t, ctx, c)
	n, err := migrations.ApplyAll(ctx)
	require.NoError(t, err)
	require.Zero(t, n)
	require.NoError(t, migrations.VerifyAll(ctx))
	require.NoError(t, migrations.VerifyIsLatest(ctx))
	state.RequireEqual(t, migratetest.Capture(t, ctx, c))
	fresh := admission.NewDatabase(t, "campaign_fresh_")
	other := migrate.Connector(fresh.Connect)
	freshStart := campaignClock(t, c)
	n, err = other.ApplyAll(ctx)
	require.NoError(t, err)
	require.Equal(t, len(catalog), n)
	require.NoError(t, other.VerifyAll(ctx))
	require.NoError(t, other.VerifyIsLatest(ctx))
	freshConn, err := fresh.Connect(ctx)
	require.NoError(t, err)
	defer freshConn.Close(ctx)
	freshTimes := checkPrefix(t, freshConn, catalog, ledgerTimes{})
	freshEnd := campaignClock(t, freshConn)
	freshState := migratetest.Capture(t, ctx, freshConn)
	n, err = other.ApplyAll(ctx)
	require.NoError(t, err)
	require.Zero(t, n)
	freshState.RequireEqual(t, migratetest.Capture(t, ctx, freshConn))
	for _, at := range freshTimes.applied {
		require.True(t, !at.Before(freshStart) && !at.After(freshEnd))
	}

	schema, err := os.ReadFile("../../migrate/schema.sql")
	require.NoError(t, err)
	for _, db := range []*pgx.Conn{c, freshConn} {
		require.True(t, bytes.Equal(schema, canonicalSchemaThrough(t, db, "")), "schema.sql mismatch")
	}
	seedCurrent(t, freshConn)
	tailBusiness(t, c).RequireEqual(t, tailBusiness(t, freshConn))
	upgrade := newForwardPath(t, admission, catalog, 315)
	tailBusiness(t, c).RequireEqual(t, upgrade.upgradeContacts(t, ""))
	checkOwnership(t, c)
	checkOwnership(t, freshConn)
	t.Attr("pgtest.checked", "tail=323 fresh=323 repeat=0 prefix=315 schema=equal business=equal")
}

func checkBusinessPrefix(t *testing.T, c *pgx.Conn, pos int) {
	t.Helper()
	if pos >= 48 && pos < 315 {
		campaignCheck(t, c, `SELECT (SELECT count(*)=2 FROM users) AND count(*)=3 AND count(DISTINCT user_id)=2
          FROM user_contact_methods cm JOIN users u ON cm.user_id=u.id`)
	}
	if pos >= 288 && pos < 315 {
		campaignCheck(t, c, "SELECT count(*)=3 AND bool_and(private IS FALSE) FROM user_contact_methods")
	}
	if pos >= 316 {
		campaignCheck(t, c, `SELECT count(DISTINCT directory_target_version)=4 AND bool_and(pg_typeof(directory_target_version)='uuid'::regtype AND directory_verified_at IS NULL AND directory_purpose IS NULL AND directory_target_version<>'00000000-0000-0000-0000-000000000000'::uuid) FROM user_contact_methods`)
	}
	switch pos {
	case 1:
		campaignCheck(t, c, "SELECT to_regclass('goalert_user') IS NOT NULL")
	case 2:
		campaignCheck(t, c, "SELECT to_regtype('enum_user_role') IS NOT NULL")
	case 67:
		campaignCheck(t, c, "SELECT 'acknowledged'::enum_alert_log_event::text='acknowledged'")
	case 276:
		campaignCheck(t, c, "SELECT id='296e2656-7221-53fe-bd0a-832d24ccfd03' AND classification='DEFAULT' FROM organizations")
	case 281:
		campaignCheck(t, c, `SELECT count(*)=4 FROM pg_attribute WHERE attrelid IN ('services'::regclass,'schedules'::regclass,'rotations'::regclass,'escalation_policies'::regclass) AND attname='organization_id' AND attnotnull`)
	case 282:
		campaignCheck(t, c, "SELECT EXISTS(SELECT FROM pg_trigger WHERE tgrelid='alerts'::regclass AND tgname='trg_track_alert_status_update' AND tgfoid='fn_track_alert_status()'::regprocedure)")
	case 303:
		campaignCheck(t, c, "SELECT NOT EXISTS(TABLE auth_subject_delete_audit_events)")
	case 304:
		campaignCheck(t, c, "SELECT NOT EXISTS(TABLE user_session_revoke_audit_events)")
	case 312:
		campaignCheck(t, c, "SELECT NOT EXISTS(TABLE integration_keys)")
	case 314:
		campaignCheck(t, c, "SELECT NOT EXISTS(TABLE personal_graphql_api_keys)")
	case 318:
		campaignCheck(t, c, "SELECT to_regclass('uik_config') IS NULL")
	}
}

// Keep all historical roots on their own forward branch. They cannot enter
// position 281, and must never be truncated to allow the campaign to pass.
func TestForwardLegacyRoots(t *testing.T) {
	admission := pgtest.Require(t)
	catalog := campaignCatalog(t)
	checkPhoneUpgrade(t, admission.NewDatabase(t, "phone_prefix_").Connect, catalog)
	db := admission.NewDatabase(t, "legacy_roots_")
	ctx := t.Context()
	m := migrate.Connector(db.Connect)
	c, err := db.Connect(ctx)
	require.NoError(t, err)
	defer c.Close(ctx)
	var times ledgerTimes
	last := 0
	up := func(pos int) {
		n, e := m.Up(ctx, migrate.Names()[pos-1])
		require.NoError(t, e)
		require.Equal(t, pos-last, n)
		times = checkPrefix(t, c, catalog[:pos], times)
		last = pos
	}
	up(48)
	_, err = c.Exec(ctx, renderQuery(t, migrateInitData))
	require.NoError(t, err)
	campaignCheck(t, c, "SELECT count(*)=6 FROM alerts a JOIN services s ON s.id=a.service_id")
	exec := func(sql string) {
		t.Helper()
		_, err := c.Exec(ctx, sql)
		require.NoError(t, err)
	}
	checkLegacyCycles(t, c, up)
	up(61)
	campaignCheck(t, c, "SELECT NOT EXISTS(TABLE rotation_state) AND (SELECT count(*)=2 FROM rotation_participants)")
	up(62)
	campaignCheck(t, c, `SELECT count(*)=1 AND bool_and(p.position=0 AND s.position=p.position AND s.shift_start=r.start_time)
		FROM rotation_state s JOIN rotation_participants p ON p.id=s.rotation_participant_id AND p.rotation_id=s.rotation_id
		JOIN rotations r ON r.id=s.rotation_id`)
	checkLegacyAlerts(t, c, up)
	up(82)
	exec("INSERT INTO process_alerts(alert_id,client_id,deadline) SELECT min(id),gen_random_uuid(),now()+interval '1 day' FROM alerts")
	exec("INSERT INTO process_alerts(alert_id) VALUES(2)")
	up(83)
	campaignCheck(t, c, "SELECT count(*)=1 AND min(alert_id)=1 FROM process_alerts")
	exec("UPDATE process_alerts SET deadline=now()-interval '1 day'")
	campaignCheck(t, c, "SELECT count(*)=1 AND bool_and(deadline < now()) FROM process_alerts")
	up(84)
	campaignCheck(t, c, "SELECT NOT EXISTS(TABLE process_alerts)")
	checkLegacyMessages(t, c, up)
	subjects := checkLegacySubjects(t, c, up)
	up(131)
	campaignCheck(t, c, "SELECT NOT EXISTS(TABLE ep_step_on_call_users) AND EXISTS(SELECT FROM escalation_policy_actions WHERE user_id IS NOT NULL)")
	up(132)
	campaignCheck(t, c, `SELECT count(*)=1 AND bool_and(o.start_time IS NOT NULL AND o.end_time IS NULL)
		FROM escalation_policy_actions a JOIN ep_step_on_call_users o ON a.escalation_policy_step_id=o.ep_step_id AND a.user_id=o.user_id`)
	campaignCheck(t, c, `SELECT NOT EXISTS(SELECT FROM escalation_policy_state s JOIN escalation_policy_steps p ON p.id=s.escalation_policy_step_id
		WHERE s.next_escalation IS DISTINCT FROM s.last_escalation + p.delay * interval '1 minute')`)
	t.Log("nonempty transitions 62, 84, 132 verified")
	checkLegacyDelivery(t, c, up)
	checkLegacySessions(t, c, up, catalog[199].id)
	up(247)
	_, err = c.Exec(ctx, renderQuery(t, duplicateChannels))
	require.NoError(t, err)
	campaignCheck(t, c, "SELECT count(*)=5 FROM notification_channels")
	const rules = `SELECT s.name, s.id, d.data::jsonb AS data, d.data::jsonb #> '{V1,OnCallNotificationRules,0}' AS rule FROM schedules s JOIN schedule_data d ON d.schedule_id=s.id WHERE s.name IN ('schedule 1','schedule 2','schedule 3')`
	var before, after string
	snapshot := func(out *string) {
		require.NoError(t, c.QueryRow(ctx, "SELECT jsonb_agg(r ORDER BY name)::text FROM ("+rules+") r").Scan(out))
	}
	snapshot(&before)
	up(248)
	snapshot(&after)
	require.Equal(t, before, after)
	campaignCheck(t, c, `WITH rules AS (`+rules+`)
        SELECT (SELECT count(*)=4 FROM notification_channels) AND count(*)=3 AND
         count(n.id)=1 AND count(d.old_id)=1 AND count(survivor.id)=1 AND
         bool_and((rule->>('Extra'||CASE WHEN r.name='schedule 1' THEN '' ELSE right(r.name,1) END)=
                  'Field'||CASE WHEN r.name='schedule 1' THEN '' ELSE right(r.name,1) END) IS TRUE)
         AND bool_and(CASE WHEN r.name='schedule 3' THEN n.id IS NULL AND d.old_id IS NULL
              ELSE (n.id IS NULL)<>(d.old_id IS NULL) AND coalesce(n.name,survivor.name)='chan 1' END)
         AND count(*) FILTER (WHERE r.name='schedule 1' AND data#>>'{V1,Foo}'='Bar')=1
        FROM rules r LEFT JOIN notification_channels n ON n.id=(rule->>'ChannelID')::uuid
        LEFT JOIN notification_channel_duplicates d ON d.old_id=(rule->>'ChannelID')::uuid
        LEFT JOIN notification_channels survivor ON survivor.id=d.new_id`)
	checkLegacyChannels(t, c, up)
	subjects(c)
	snapshot(&after)
	require.Equal(t, before, after)
	state := migratetest.Capture(t, ctx, c)
	n, err := m.Up(ctx, migrate.Names()[280])
	require.Zero(t, n)
	var pg *pgconn.PgError
	require.ErrorAs(t, err, &pg)
	require.Equal(t, "23502", pg.Code)
	state.RequireEqual(t, migratetest.Capture(t, ctx, c))
	t.Attr("pgtest.checked", "phone=21 cycles=55 alerts=101 subjects=115 sessions=200 dedup=248 channels=256 roots=280 rejected=281")
}

func checkPhoneUpgrade(t *testing.T, m migrate.Connector, catalog []expectedMigration) {
	ctx := t.Context()
	c, err := m(ctx)
	require.NoError(t, err)
	defer c.Close(ctx)
	n, err := m.Up(ctx, migrate.Names()[19])
	require.NoError(t, err)
	require.Equal(t, 20, n)
	times := checkPrefix(t, c, catalog[:20], ledgerTimes{})
	_, err = c.Exec(ctx, `INSERT INTO users(id,name,email,role) VALUES(gen_random_uuid(),'phone fixture','','user');
		INSERT INTO user_contact_methods(id,user_id,name,type,value)
		SELECT gen_random_uuid(),id,k,k::enum_user_contact_method_type,v FROM users CROSS JOIN
		(VALUES ('SMS','15550100001'),('VOICE','+15550100002'),('EMAIL','example')) sample(k,v)`)
	require.NoError(t, err)
	campaignCheck(t, c, "SELECT count(*)=3 AND bool_or(type='SMS' AND value='15550100001') FROM user_contact_methods")
	n, err = m.Up(ctx, migrate.Names()[20])
	require.NoError(t, err)
	require.Equal(t, 1, n)
	campaignCheck(t, c, `SELECT count(*)=3 AND bool_and(value=CASE type WHEN 'SMS' THEN '+15550100001' WHEN 'VOICE' THEN '+15550100002' ELSE 'example' END)
		FROM user_contact_methods JOIN users ON users.id=user_id`)
	checkPrefix(t, c, catalog[:21], times)
	t.Log("nonempty transition 21 verified")
}

type sourceRecord struct {
	position          int
	entry             expectedMigration
	applied, recorded time.Time
}

func validateSource(expected []expectedMigration, observed []sourceRecord, applied, recorded map[string]time.Time) error {
	if len(observed) != len(expected) || len(expected) < 275 {
		return fmt.Errorf("invalid provenance length %d for prefix %d", len(observed), len(expected))
	}
	for i, want := range expected {
		r := observed[i]
		if r.position != i+1 || !reflect.DeepEqual(want, r.entry) {
			return fmt.Errorf("invalid provenance identity at %d", i+1)
		}
		// The foundation transaction registers all bootstrap rows and itself.
		// Subsequent entries have the same transaction clock as their own Up.
		if r.applied.IsZero() || !r.applied.Equal(applied[want.id]) || r.recorded.IsZero() || !r.recorded.Equal(applied[expected[max(i, 274)].id]) {
			return fmt.Errorf("wrong transaction time at %d", i+1)
		}
		if old, ok := recorded[want.id]; ok && !old.Equal(r.recorded) {
			return fmt.Errorf("changed recording time at %d", i+1)
		}
	}
	return nil
}
