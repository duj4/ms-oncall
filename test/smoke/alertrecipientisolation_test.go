package smoke

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app"
	"github.com/target/goalert/test/smoke/harness"
)

const t1Common = `
INSERT INTO organizations(id,classification,display_name,canonical_name)
VALUES ({{uuid "org-b"}},'NORMAL','D08 T1 Org B','d08-t1-b');
INSERT INTO normal_organizations(organization_id,organization_classification,corporate_mapping_key,iana_time_zone)
VALUES ({{uuid "org-b"}},'NORMAL','synthetic:d08-t1-b','Asia/Shanghai');
INSERT INTO users(id,name,email,role) VALUES
 ({{uuid "target"}},'Synthetic target','target@example.invalid','user'),
 ({{uuid "control"}},'Synthetic home control','control@example.invalid','user');
INSERT INTO user_contact_methods(id,user_id,name,type,value) VALUES
 ({{uuid "cm-target"}},{{uuid "target"}},'synthetic immediate','EMAIL',{{email "target"}}),
 ({{uuid "cm-delayed"}},{{uuid "target"}},'synthetic delayed','EMAIL',{{email "delayed"}}),
 ({{uuid "cm-control"}},{{uuid "control"}},'synthetic home','EMAIL',{{email "control"}});
INSERT INTO user_notification_rules(user_id,contact_method_id,delay_minutes) VALUES
 ({{uuid "target"}},{{uuid "cm-target"}},0),
 ({{uuid "control"}},{{uuid "cm-control"}},0);
INSERT INTO escalation_policies(id,name,organization_id) VALUES
 ({{uuid "ep-a"}},'D08 T1 Home Policy',{{smokeOrganizationID}}),
 ({{uuid "ep-b"}},'D08 T1 Unrelated Policy',{{uuid "org-b"}});
INSERT INTO escalation_policy_steps(id,escalation_policy_id,delay)
VALUES ({{uuid "step-a"}},{{uuid "ep-a"}},60);
INSERT INTO services(id,name,escalation_policy_id,organization_id) VALUES
 ({{uuid "svc-a"}},'D08 T1 Home Service',{{uuid "ep-a"}},{{smokeOrganizationID}}),
 ({{uuid "svc-b"}},'D08 T1 Unrelated Service',{{uuid "ep-b"}},{{uuid "org-b"}});
`
const t1Rotation = `
INSERT INTO rotations(id,name,type,start_time,shift_length,time_zone,organization_id)
VALUES ({{uuid "rot-a"}},'D08 T1 Home Rotation','daily',now(),1,'Asia/Shanghai',{{smokeOrganizationID}});
INSERT INTO rotation_participants(id,rotation_id,user_id,position)
VALUES ({{uuid "part-target"}},{{uuid "rot-a"}},{{uuid "target"}},0);
INSERT INTO schedules(id,name,time_zone,organization_id)
VALUES ({{uuid "sched-a"}},'D08 T1 Home Schedule','Asia/Shanghai',{{smokeOrganizationID}});
INSERT INTO schedule_rules(id,schedule_id,tgt_rotation_id)
VALUES ({{uuid "rule-rot"}},{{uuid "sched-a"}},{{uuid "rot-a"}});
INSERT INTO schedule_rules(id,schedule_id,tgt_user_id)
VALUES ({{uuid "rule-control"}},{{uuid "sched-a"}},{{uuid "control"}});
INSERT INTO escalation_policy_actions(id,escalation_policy_step_id,schedule_id)
VALUES ({{uuid "action-sched"}},{{uuid "step-a"}},{{uuid "sched-a"}});
`
const t1Direct = `
INSERT INTO escalation_policy_actions(id,escalation_policy_step_id,user_id) VALUES
 ({{uuid "action-target"}},{{uuid "step-a"}},{{uuid "target"}}),
 ({{uuid "action-control"}},{{uuid "step-a"}},{{uuid "control"}});
`

type t1TableCount struct {
	Table string `json:"table"`
	Rows  int    `json:"rows"`
}

type t1Evidence struct {
	Sink     *harness.D08SinkObservation `json:"sink,omitempty"`
	Tables   []t1TableCount              `json:"tables,omitempty"`
	Scenario string                      `json:"scenario,omitempty"`
	Verified bool                        `json:"verified,omitempty"`
	Count    int                         `json:"count,omitempty"`
	SQLState string                      `json:"sqlstate,omitempty"`
}

func t1RequireOK(t *testing.T, err error) {
	t.Helper()
	require.True(t, err == nil, "D08 operation failed (details withheld)")
}

const t1SQLTimeout = 15 * time.Second

func t1SQLContext(t *testing.T) (context.Context, context.CancelFunc) {
	return context.WithTimeout(t.Context(), t1SQLTimeout)
}

func t1Query(t *testing.T, db *sql.DB, destination []any, query string, args ...any) {
	t.Helper()
	ctx, cancel := t1SQLContext(t)
	defer cancel()
	t1RequireOK(t, db.QueryRowContext(ctx, query, args...).Scan(destination...))
}

func t1Exec(t *testing.T, db *sql.DB, query string, args ...any) (sql.Result, error) {
	t.Helper()
	ctx, cancel := t1SQLContext(t)
	defer cancel()
	return db.ExecContext(ctx, query, args...)
}

// t1Poll runs each query synchronously under one deadline. The caller
// cannot leave while a polling callback still holds a database connection.
func t1Poll(ctx context.Context, interval time.Duration, check func(context.Context) (bool, error)) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		ok, err := check(ctx)
		if err != nil {
			return err
		}
		if ok {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return ctx.Err()
}

func t1Write(t *testing.T, name string, value t1Evidence) {
	t.Helper()
	root := os.Getenv("D08_T1_EVIDENCE")
	if root == "" {
		return
	}
	data, err := json.MarshalIndent(value, "", "  ")
	require.True(t, err == nil, "encode D08 evidence failed")
	dir := filepath.Join(root, t.Name())
	require.True(t, os.MkdirAll(dir, 0700) == nil, "prepare D08 evidence directory failed")
	require.True(t, os.WriteFile(filepath.Join(dir, name+".json"), append(data, '\n'), 0600) == nil, "write D08 evidence failed")
}

func t1AssertSnapshotTable(t *testing.T, before, after json.RawMessage, table string) {
	t.Helper()
	var a, b any
	t1RequireOK(t, json.Unmarshal(before, &a))
	t1RequireOK(t, json.Unmarshal(after, &b))
	require.True(t, reflect.DeepEqual(a, b), "D08 snapshot table changed: "+table)
}
func t1Snapshot(t *testing.T, db *sql.DB, label string) map[string]json.RawMessage {
	t.Helper()
	tables := []string{"organizations", "normal_organizations", "users", "user_organization_assignments", "rotations", "rotation_participants", "rotation_state", "schedules", "schedule_rules", "schedule_data", "user_overrides", "schedule_on_call_users", "escalation_policies", "escalation_policy_steps", "escalation_policy_actions", "ep_step_on_call_users", "services", "alerts", "escalation_policy_state", "notification_policy_cycles", "user_notification_rules", "user_contact_methods", "outgoing_messages", "alert_logs"}
	state := map[string]json.RawMessage{}
	var counts []t1TableCount
	ctx, cancel := t1SQLContext(t)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	t1RequireOK(t, err)
	defer func() { _ = tx.Rollback() }()
	for _, table := range tables {
		var raw string
		var count int
		t1RequireOK(t, tx.QueryRowContext(ctx, "SELECT coalesce(jsonb_agg(x ORDER BY x::text),'[]'::jsonb)::text, count(*) FROM (SELECT to_jsonb(t) AS x FROM "+table+" t) a").Scan(&raw, &count))
		counts = append(counts, t1TableCount{Table: table, Rows: count})
		state[table] = json.RawMessage(raw)
	}
	t1RequireOK(t, tx.Commit())
	t1Write(t, label, t1Evidence{Tables: counts})
	return state
}
func t1New(t *testing.T, foreign, direct bool) (*harness.Harness, *sql.DB) {
	t.Helper()
	org := "{{smokeOrganizationID}}"
	if foreign {
		org = `{{uuid "org-b"}}`
	}
	fixture := t1Common + fmt.Sprintf(`
INSERT INTO user_organization_assignments(user_id,effective_organization_id,effective_organization_classification,effective_normal_organization_id,organization_role,mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count)
VALUES ({{uuid "target"}},%s,'NORMAL',%s,'ORG_MEMBER','EXACTLY_ONE',now(),'d08-t1-r0-synthetic',1);
`, org, org)
	if direct {
		fixture += t1Direct
	} else {
		fixture += t1Rotation
	}
	if t.Name() == "TestOutboundRecipientAssignmentChange" {
		fixture += `INSERT INTO user_notification_rules(user_id,contact_method_id,delay_minutes) VALUES ({{uuid "target"}},{{uuid "cm-delayed"}},2);`
	}
	h := harness.NewStoppedHarness(t, fixture, nil, "")
	db, err := h.OutboundIsolationDB()
	t1RequireOK(t, err)
	db.SetMaxIdleConns(0)
	t.Cleanup(func() { t1RequireOK(t, db.Close()) })
	query := "INSERT INTO rotation_participants(id,rotation_id,user_id,position) VALUES($1,$2,$3,1)"
	parent := h.UUID("rot-a")
	if direct {
		query = "INSERT INTO escalation_policy_actions(id,escalation_policy_step_id,user_id) VALUES($1,$2,$3)"
		parent = h.UUID("step-a")
	}
	_, invalidErr := t1Exec(t, db, query, h.UUID("invalid-rel"), parent, h.UUID("missing-user"))
	var fk *pgconn.PgError
	require.True(t, errors.As(invalidErr, &fk), "expected D08 foreign key rejection")
	require.True(t, fk.Code == "23503", "unexpected D08 foreign key SQLSTATE")
	t1Write(t, "negative-missing-user", t1Evidence{Verified: true, SQLState: "23503"})
	t1Snapshot(t, db, "00-before-engine")
	if root := os.Getenv("D08_T1_EVIDENCE"); root != "" {
		logfile := t1EngineLog(t, root)
		h.SetD08EngineEvidence(logfile)
	}
	h.StartWithAppCfgHook(func(c *app.Config) {
		c.InitialConfig.Slack.Enable = false
		c.InitialConfig.Twilio.Enable = false
		c.InitialConfig.Mailgun.Enable = false
		c.InitialConfig.Webhook.Enable = false
	})
	t.Cleanup(func() {
		defer h.Close()
		t1RequireOK(t, db.Close())
	})
	return h, db
}
func t1EngineLog(t *testing.T, root string) *os.File {
	t.Helper()
	dir := filepath.Join(root, t.Name())
	require.True(t, os.MkdirAll(dir, 0700) == nil, "prepare D08 engine evidence directory failed")
	file, err := os.OpenFile(filepath.Join(dir, "engine.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	require.True(t, err == nil, "open D08 engine evidence failed")
	t.Cleanup(func() { require.True(t, file.Close() == nil, "close D08 engine evidence failed") })
	return file
}

func t1Receive(t *testing.T, h *harness.Harness, address, summary string) {
	t.Helper()
	t1RequireOK(t, h.D08T1Consume(h.Email(address), summary, "D08-T1 SYNTHETIC HOME ALERT DETAILS"))
}
func t1Sink(t *testing.T, h *harness.Harness, label string) {
	t.Helper()
	observation, err := h.D08T1Sink()
	t1RequireOK(t, err)
	t1Write(t, label, t1Evidence{Sink: &observation})
}
func t1AssertResolved(t *testing.T, h *harness.Harness, db *sql.DB, direct bool) {
	t.Helper()
	ctx, cancel := t1SQLContext(t)
	defer cancel()
	t1RequireOK(t, t1Poll(ctx, 25*time.Millisecond, func(ctx context.Context) (bool, error) {
		var count int
		err := db.QueryRowContext(ctx, "SELECT count(*) FROM ep_step_on_call_users WHERE ep_step_id=$1 AND user_id IN ($2,$3) AND end_time IS NULL", h.UUID("step-a"), h.UUID("target"), h.UUID("control")).Scan(&count)
		return count == 2, err
	}))
	if !direct {
		var count int
		t1Query(t, db, []any{&count}, "SELECT count(*) FROM schedule_on_call_users WHERE schedule_id=$1 AND user_id IN ($2,$3) AND end_time IS NULL", h.UUID("sched-a"), h.UUID("target"), h.UUID("control"))
		require.Equal(t, 2, count)
	}
}
func t1Unrelated(t *testing.T, h *harness.Harness, db *sql.DB) string {
	t.Helper()
	var raw string
	t1Query(t, db, []any{&raw}, `SELECT jsonb_build_object('organization',(SELECT to_jsonb(o) FROM organizations o WHERE id=$1),'normal',(SELECT to_jsonb(n) FROM normal_organizations n WHERE organization_id=$1),'service',(SELECT to_jsonb(s) FROM services s WHERE id=$2),'policy',(SELECT to_jsonb(p) FROM escalation_policies p WHERE id=$3),'alerts',(SELECT coalesce(jsonb_agg(a),'[]') FROM alerts a WHERE service_id=$2))::text`, h.UUID("org-b"), h.UUID("svc-b"), h.UUID("ep-b"))
	return raw
}
func t1AssertForeign(t *testing.T, h *harness.Harness, db *sql.DB, foreign bool) {
	t.Helper()
	var matches bool
	t1Query(t, db, []any{&matches}, "SELECT a.effective_organization_id=s.organization_id FROM user_organization_assignments a CROSS JOIN services s WHERE a.user_id=$1 AND s.id=$2", h.UUID("target"), h.UUID("svc-a"))
	require.Equal(t, !foreign, matches)
}
func t1Alert(t *testing.T, h *harness.Harness, db *sql.DB, summary string) int {
	t.Helper()
	var id int
	t1Query(t, db, []any{&id}, "INSERT INTO alerts(service_id,summary,details,dedup_key) VALUES($1,$2,$3,'auto:1:'||$2) RETURNING id", h.UUID("svc-a"), summary, "D08-T1 SYNTHETIC HOME ALERT DETAILS")
	h.Trigger()
	return id
}
func TestOutboundRecipientHistoricalRotation(t *testing.T) {
	h, db := t1New(t, true, false)
	untouched := t1Unrelated(t, h, db)
	t1AssertForeign(t, h, db, true)
	h.Trigger()
	staffingContained(t, h, db, true)
	t1Snapshot(t, db, "01-resolved-before-alert")
	id := t1Alert(t, h, db, "D08-T1-01 historical rotation")
	staffingNoIntent(t, h, db, id)
	t1Receive(t, h, "control", "D08-T1-01")
	t1Sink(t, h, "sink-final")
	t1Snapshot(t, db, "02-after-notification")
	require.True(t, untouched == t1Unrelated(t, h, db), "unrelated D08 organization changed")
	t1Write(t, "result", t1Evidence{Scenario: "T1-01", Verified: true})
}
func TestOutboundRecipientAssignmentChange(t *testing.T) {
	h, db := t1New(t, false, false)
	untouched := t1Unrelated(t, h, db)
	t1AssertForeign(t, h, db, false)
	h.Trigger()
	t1AssertResolved(t, h, db, false)
	oldAlert := t1Alert(t, h, db, "D08-T1-02 before assignment change")
	t1Receive(t, h, "target", "D08-T1-02 before")
	t1Receive(t, h, "control", "D08-T1-02 before")
	before := t1Snapshot(t, db, "01-legal-cycle-before-change")
	var oldCycle string
	t1Query(t, db, []any{&oldCycle}, "SELECT id FROM notification_policy_cycles WHERE alert_id=$1 AND user_id=$2", oldAlert, h.UUID("target"))
	query := "UPDATE user_organization_assignments SET effective_organization_id=$1,effective_normal_organization_id=$1,authoritative_evaluated_at=statement_timestamp(),source_config_version='d08-t1-data-plane-simulation' WHERE user_id=$2"
	res, err := t1Exec(t, db, query, h.UUID("org-b"), h.UUID("target"))
	t1RequireOK(t, err)
	n, err := res.RowsAffected()
	t1RequireOK(t, err)
	require.EqualValues(t, 1, n)
	t1Write(t, "assignment-change", t1Evidence{Verified: true, Count: int(n)})
	t1AssertForeign(t, h, db, true)
	immediate := t1Snapshot(t, db, "02-immediately-after-change")
	t1AssertSnapshotTable(t, before["rotation_participants"], immediate["rotation_participants"], "rotation_participants")
	var sameCycle string
	t1Query(t, db, []any{&sameCycle}, "SELECT id FROM notification_policy_cycles WHERE alert_id=$1 AND user_id=$2", oldAlert, h.UUID("target"))
	require.True(t, oldCycle == sameCycle, "D08 notification cycle changed")
	h.FastForward(3 * time.Minute)
	h.Trigger()
	staffingContained(t, h, db, true)
	require.Zero(t, staffingCount(t, db, `SELECT count(*) FROM outgoing_messages WHERE alert_id=$1 AND contact_method_id=$2`, oldAlert, h.UUID("cm-delayed")))
	require.Equal(t, 1, staffingCount(t, db, `SELECT count(*) FROM notification_policy_cycles WHERE id=$1 AND last_tick IS NOT NULL`, oldCycle))
	t1Sink(t, h, "sink-old-cycle-after-change")
	t1Snapshot(t, db, "03-old-cycle-delayed-suppressed")
	newAlert := t1Alert(t, h, db, "D08-T1-02 after assignment change")
	staffingNoIntent(t, h, db, newAlert)
	t1Receive(t, h, "control", "D08-T1-02 after")
	t1Snapshot(t, db, "04-new-cycle-after-change")
	h.FastForward(3 * time.Minute)
	h.Trigger()
	staffingNoIntent(t, h, db, newAlert)
	t1Sink(t, h, "sink-final")
	t1Snapshot(t, db, "05-final")
	require.True(t, untouched == t1Unrelated(t, h, db), "unrelated D08 organization changed")
	t1Write(t, "result", t1Evidence{Scenario: "T1-02", Verified: true})
}
func TestOutboundRecipientHistoricalDirectUser(t *testing.T) {
	h, db := t1New(t, true, true)
	untouched := t1Unrelated(t, h, db)
	t1AssertForeign(t, h, db, true)
	h.Trigger()
	staffingContained(t, h, db, false)
	t1Snapshot(t, db, "01-resolved-before-alert")
	id := t1Alert(t, h, db, "D08-T1-03 historical direct user")
	staffingNoIntent(t, h, db, id)
	t1Receive(t, h, "control", "D08-T1-03")
	t1Sink(t, h, "sink-final")
	t1Snapshot(t, db, "02-after-notification")
	require.True(t, untouched == t1Unrelated(t, h, db), "unrelated D08 organization changed")
	t1Write(t, "result", t1Evidence{Scenario: "T1-03", Verified: true})
}

// Assert terminal persistence before observing the sink: a timeout alone is
// not evidence of authorization enforcement. No provider ID or successful
// send timestamp may be recorded for a rejected attempt.
func t1Rejected(t *testing.T, h *harness.Harness, db *sql.DB, alertID int, cm string, count int) {
	t.Helper()
	ctx, cancel := t1SQLContext(t)
	defer cancel()
	t1RequireOK(t, t1Poll(ctx, 25*time.Millisecond, func(ctx context.Context) (bool, error) {
		var n int
		err := db.QueryRowContext(ctx, `SELECT count(*) FROM outgoing_messages WHERE alert_id=$1 AND contact_method_id=$2 AND last_status='failed' AND status_details='notification_recipient_org_denied' AND next_retry_at IS NULL AND cycle_id IS NULL AND sent_at IS NULL AND provider_msg_id IS NULL`, alertID, h.UUID(cm)).Scan(&n)
		return n >= count, err
	}))
	address := "target"
	if cm == "cm-delayed" {
		address = "delayed"
	}
	unread, err := h.D08T1HasUnread(h.Email(address))
	t1RequireOK(t, err)
	require.False(t, unread, "rejected recipient reached SMTP sink")
	var n int
	t1Query(t, db, []any{&n}, `SELECT count(*) FROM outgoing_messages WHERE alert_id=$1 AND contact_method_id=$2 AND (sent_at IS NOT NULL OR provider_msg_id IS NOT NULL OR last_status IN ('sent','delivered','queued_remotely'))`, alertID, h.UUID(cm))
	require.Zero(t, n)
}

func TestOutboundRecipientSameOrganization(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run(fmt.Sprint(direct), func(t *testing.T) {
			h, db := t1New(t, false, direct)
			id := t1Alert(t, h, db, "D08 positive same org")
			t1Receive(t, h, "target", "D08 positive")
			t1Receive(t, h, "control", "D08 positive")
			var n int
			t1Query(t, db, []any{&n}, `SELECT count(*) FROM outgoing_messages WHERE alert_id=$1 AND last_status='sent' AND sent_at IS NOT NULL`, id)
			require.Equal(t, 2, n)
			t1Snapshot(t, db, "positive-final")
			t1Sink(t, h, "sink-final")
		})
	}
}
