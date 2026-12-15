package smoke

import (
	"bytes"
	"context"
	"fmt"
	"github.com/target/goalert/devtools/pgtest"
	"math/rand"
	"testing"
	"text/template"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // import db driver
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/test/smoke/harness"
	"github.com/target/goalert/test/smoke/migratetest"
)

const campaignUsers = `

insert into users (id, bio, email, role, name)
values
	({{uuid "u1"}}, {{text 20}}, {{text 8}}, 'admin', {{text 10}}),
	({{uuid "u2"}}, {{text 20}}, {{text 8}}, 'admin', {{text 10}});

`
const migrateInitData = campaignUsers + `
insert into schedules (id, name, description, time_zone)
values
	({{uuid "sched1"}}, {{text 10}}, {{text 20}}, 'America/Chicago'),
	({{uuid "sched2"}}, {{text 10}}, {{text 20}}, 'America/Chicago');

insert into rotations (id, schedule_id, name, description, type)
values
	({{uuid "rot1"}}, {{uuid "sched1"}}, {{text 10}}, {{text 20}}, 'daily'),
	({{uuid "rot2"}}, {{uuid "sched2"}}, {{text 10}}, {{text 20}}, 'daily');


insert into rotation_participants (id, rotation_id, position, user_id)
values
	({{uuid "rp1"}}, {{uuid "rot1"}}, 0, {{uuid "u1"}}),
	({{uuid "rp2"}}, {{uuid "rot1"}}, 1, {{uuid "u2"}});

insert into escalation_policies (id, name, description, repeat)
values
	({{uuid "e1"}}, {{text 10}}, {{text 20}}, 1),
	({{uuid "e2"}}, {{text 10}}, {{text 20}}, 0);

insert into escalation_policy_steps (id, delay, step_number, escalation_policy_id)
values
	({{uuid "es1"}}, 1, 0, {{uuid "e1"}}),
	({{uuid "es2"}}, 1, 1, {{uuid "e1"}}),
	({{uuid "es3"}}, 1, 2, {{uuid "e1"}}),
	({{uuid "es4"}}, 1, 0, {{uuid "e2"}});

insert into escalation_policy_actions (id, escalation_policy_step_id, user_id, schedule_id)
values
	({{uuid "epa1"}}, {{uuid "es1"}}, {{uuid "u1"}}, NULL),
	({{uuid "epa2"}}, {{uuid "es1"}}, NULL, {{uuid "sched1"}});

insert into services (id, name, description, escalation_policy_id)
values
	({{uuid "s1"}}, {{text 10}}, {{text 20}}, {{uuid "e1"}}),
	({{uuid "s2"}}, {{text 10}}, {{text 20}}, {{uuid "e1"}}),
	({{uuid "s3"}}, {{text 10}}, {{text 20}}, {{uuid "e2"}});

insert into alerts (description, service_id)
values
	({{text 30}}, {{uuid "s1"}}),
	({{text 30}}, {{uuid "s1"}}),
	({{text 30}}, {{uuid "s2"}}),
	({{text 30}}, {{uuid "s2"}}),
	({{text 30}}, {{uuid "s1"}}),
	({{text 30}}, {{uuid "s3"}});

` + campaignContacts + `
insert into user_notification_cycles (id, user_id, alert_id, escalation_level, started_at)
values
	({{uuid "ncy1"}}, {{uuid "u1"}}, 1, 0, now());

insert into sent_notifications (id, cycle_id, alert_id, contact_method_id, notification_rule_id, sent_at)
values
	({{uuid "cb1"}}, {{uuid "ncy1"}}, 1, {{uuid "c1"}}, {{uuid "n1"}}, now()),
	({{uuid "cb2"}}, {{uuid "ncy1"}}, 1, {{uuid "c2"}}, {{uuid "n2"}}, now());
`

const campaignContacts = `
insert into user_contact_methods (id, user_id, name, type, value)
values
	({{uuid "c1"}}, {{uuid "u1"}}, {{text 8}}, 'SMS', {{phone "1"}}),
	({{uuid "c2"}}, {{uuid "u1"}}, {{text 8}}, 'VOICE', {{phone "1"}}),
	({{uuid "c3"}}, {{uuid "u2"}}, {{text 8}}, 'SMS', {{phone "2"}});

insert into user_notification_rules (id, user_id, contact_method_id, delay_minutes)
values
	({{uuid "n1"}}, {{uuid "u1"}}, {{uuid "c1"}}, 0),
	({{uuid "n2"}}, {{uuid "u1"}}, {{uuid "c2"}}, 1);

`

const duplicateChannels = `
		insert into notification_channels (id, type, name, value) values
			({{uuid "nc1"}}, 'SLACK', 'chan 1', {{uuid "chan1"}}),
			({{uuid "nc2"}}, 'SLACK', 'chan 1', {{uuid "chan1"}}), -- intentionally duplicate
			({{uuid "nc3"}}, 'SLACK', 'chan 3', {{uuid "chan3"}});
		
		insert into schedules (id, name, time_zone) values
			({{uuid "sched1"}}, 'schedule 1', 'UTC'),
			({{uuid "sched2"}}, 'schedule 2', 'UTC'),
			({{uuid "sched3"}}, 'schedule 3', 'UTC');
		
		insert into schedule_data (schedule_id, data) values
			({{uuid "sched1"}}, '{"V1": {"Foo": "Bar", "OnCallNotificationRules": [{ "Extra": "Field", "ChannelID": {{uuidJSON "nc1"}} }] } }'),
			({{uuid "sched2"}}, '{"V1": {"OnCallNotificationRules": [{ "Extra2": "Field2", "ChannelID": {{uuidJSON "nc2"}} }] } }'),
			({{uuid "sched3"}}, '{"V1": {"OnCallNotificationRules": [{  "Extra3": "Field3", "ChannelID": {{uuidJSON "nc-invalid"}} }] } }');
	`

// https://stackoverflow.com/questions/22892120/how-to-generate-a-random-string-of-a-fixed-length-in-golang
var letterRunes = []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")

func randStringRunes(n int) string {
	b := make([]rune, n)
	for i := range b {
		b[i] = letterRunes[rand.Intn(len(letterRunes))]
	}
	return string(b)
}

func renderQuery(t *testing.T, sql string) string {
	tmpl := template.New("sql")
	uuidG := harness.NewDataGen(t, "UUID", harness.DataGenFunc(harness.GenUUID))
	phoneCCG := harness.NewDataGen(t, "Phone", harness.DataGenArgFunc(harness.GenPhoneCC))
	strs := make(map[string]bool)
	tmpl.Funcs(template.FuncMap{
		"uuid":     func(id string) string { return fmt.Sprintf("'%s'", uuidG.Get(id)) },
		"uuidJSON": func(id string) string { return fmt.Sprintf(`"%s"`, uuidG.Get(id)) },
		"phone":    func(id string) string { return fmt.Sprintf("'%s'", phoneCCG.Get(id)) },
		"phoneCC":  func(cc, id string) string { return fmt.Sprintf("'%s'", phoneCCG.GetWithArg(cc, id)) },
		"text": func(n int) string {
			val := randStringRunes(n)
			for strs[val] {
				val = randStringRunes(n)
			}
			strs[val] = true
			return fmt.Sprintf("'%s'", val)
		},
	})
	_, err := tmpl.Parse(sql)
	if err != nil {
		t.Fatalf("failed to parse query template: %v", err)
	}
	b := new(bytes.Buffer)
	err = tmpl.Execute(b, nil)
	if err != nil {
		t.Fatalf("failed to render query template: %v", err)
	}
	return b.String()
}

func TestMigrations(t *testing.T) {
	testProtectedMigrationLifecycle(t)
}

// The strict Runner exercises the real migration, connector and snapshot paths
// on an empty private database, with data export limited to one fixture table.
func testProtectedMigrationLifecycle(t *testing.T) {
	database := pgtest.Require(t).NewDatabase(t, "migrate_test_")
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	migrations := migrate.Connector(database.Connect)
	const before, target = "users-table", "user-settings"
	count, err := migrations.Up(ctx, before)
	require.NoError(t, err)
	require.Equal(t, 2, count)
	requireMigrationRefusal(t, migrations, "init")
	count, err = migrations.Up(ctx, target)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.ErrorContains(t, migrations.VerifyAll(ctx), "has not been applied")
	require.ErrorContains(t, migrations.VerifyIsLatest(ctx), "latest migration in DB")

	pool, err := database.OpenPool(ctx)
	require.NoError(t, err)
	defer pool.Close()
	_, err = pool.Exec(ctx, "CREATE TABLE pgtest_snapshot_fixture (value text); INSERT INTO pgtest_snapshot_fixture VALUES ('fixture')")
	require.NoError(t, err)
	snapshot, err := migratetest.NewSnapshotTables(ctx, pool, "pgtest_snapshot_fixture")
	require.NoError(t, err)
	require.Equal(t, []migratetest.TableSnapshot{{
		Name: "pgtest_snapshot_fixture", Columns: []string{"value"}, Rows: [][]string{{"fixture"}},
	}}, snapshot.TableData)
	pool.Reset()
	afterReconnect, err := migratetest.NewSnapshotTables(ctx, pool, "pgtest_snapshot_fixture")
	require.NoError(t, err)
	require.Equal(t, snapshot.TableData, afterReconnect.TableData)

	requireMigrationRefusal(t, migrations, before)
	count, err = migrations.Up(ctx, target)
	require.NoError(t, err)
	require.Zero(t, count)

	var current string
	conn, err := database.Connect(ctx)
	require.NoError(t, err)
	defer conn.Close(ctx)
	require.NoError(t, conn.QueryRow(ctx, "SELECT current_database()").Scan(&current))
	require.Equal(t, database.Name(), current)
	c, err := database.OpenDB()
	require.NoError(t, err)
	defer c.Close()
	var firstPID, nextPID int
	c.SetMaxIdleConns(0)
	require.NoError(t, c.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&firstPID))
	require.NoError(t, c.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&nextPID))
	require.NotEqual(t, firstPID, nextPID)

	t.Log("protected Up, lower-target rejection, version checks, one-table Snapshot, pool reconnect, pgx and database/sql reconnect passed")
}
