package smoke

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type expiryDelivery struct {
	job    int64
	key    uuid.UUID
	stage  int
	digest [32]byte
	state  string
}

type expiryLedger map[uuid.UUID]expiryDelivery

// Bind independently chosen recipients to the original reminder and job
// before resuming workers. Two reminders will no longer exist at shutdown.
func (l expiryLedger) seed(t *testing.T, db *sql.DB, key personalReceipt, stage int, address, state string) {
	t.Helper()
	id, err := uuid.Parse(key.Key.ID)
	require.NoError(t, err)
	data := append([]byte("personal-key-expiry\x00"), id[:]...)
	d := expiryDelivery{key: id, stage: stage, digest: sha256.Sum256(append(data, address...)), state: state}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var reminder uuid.UUID
	err = db.QueryRowContext(ctx, `SELECT r.id,j.id FROM personal_key_expiry_reminders r
 JOIN river_job j ON j.args->>'id'=r.id::text
 WHERE j.kind='personal_key_expiry_delivery' AND j.queue=$1
 AND r.key_id=$2 AND r.stage=$3 AND r.destination_digest=$4`, personalExpiryQueue, id, stage, d.digest[:]).Scan(&reminder, &d.job)
	require.True(t, err == nil && reminder != uuid.Nil && d.job > 0, "missing seeded delivery")
	_, duplicate := l[reminder]
	require.False(t, duplicate, "duplicate seeded delivery")
	l[reminder] = d
}

func (l expiryLedger) verify(t *testing.T, f personalExpiryFixture) {
	t.Helper()
	require.Len(t, l, 11)
	db, err := f.h.OutboundIsolationDB()
	require.True(t, err == nil, "open final observer")
	defer func() { require.True(t, db.Close() == nil, "close final observer") }()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	// One snapshot, including orphan reminders and jobs with no reminder.
	rows, err := db.QueryContext(ctx, `WITH deliveries AS (
 SELECT id, args->>'id' AS reminder, state, queue, finalized_at FROM river_job
 WHERE kind='personal_key_expiry_delivery'
 )
 SELECT j.id,j.reminder,j.state,j.queue,j.finalized_at IS NOT NULL,r.id IS NOT NULL,
 coalesce(r.key_id::text,''),coalesce(r.stage,0),r.destination_digest,
 coalesce(r.state,''),coalesce(r.attempts,0)
 FROM deliveries j FULL JOIN personal_key_expiry_reminders r ON j.reminder=r.id::text`)
	require.True(t, err == nil, "read final delivery state")
	defer rows.Close()
	jobs := map[int64]bool{}
	seen := map[uuid.UUID]bool{}
	var sent, expired, deleted int
	for rows.Next() {
		var job int64
		var reminder, state, queue, key, status string
		var finalized, present bool
		var stage, attempts int
		var digest []byte
		err = rows.Scan(&job, &reminder, &state, &queue, &finalized, &present, &key, &stage, &digest, &status, &attempts)
		require.True(t, err == nil, "orphan reminder or malformed delivery")
		id, err := uuid.Parse(reminder)
		d, exists := l[id]
		require.True(t, err == nil && id.String() == reminder && exists && d.job == job && !jobs[job] && !seen[id], "unexpected or duplicate delivery identity")
		seen[id], jobs[job] = true, true
		require.True(t, state == "completed" && finalized && queue == personalExpiryQueue, "unfinished or misrouted delivery")
		if d.state == "deleted" {
			require.False(t, present, "retained deleted reminder")
			deleted++
			continue
		}
		require.True(t, present && key == d.key.String() && stage == d.stage && len(digest) == 32 && [32]byte(digest) == d.digest, "reminder identity mismatch")
		require.True(t, status == d.state, "unexpected final reminder state")
		switch status {
		case "sent":
			require.Equal(t, 1, attempts)
			sent++
		case "expired":
			require.Zero(t, attempts)
			expired++
		default:
			t.Fatal("nonterminal reminder")
		}
	}
	require.True(t, rows.Err() == nil, "incomplete delivery inventory")
	require.Len(t, jobs, len(l), "missing original jobs")
	require.Equal(t, 4, sent)
	require.Equal(t, 5, expired)
	require.Equal(t, 2, deleted)
	read := f.h.CheckEmailOnly(t, "Personal GraphQL API key expiry reminder", map[int][]string{
		7: {"member@example.test", "replacement@example.test"},
		1: {"member@example.test", "replacement@example.test"},
	})
	require.Equal(t, sent, read)
	t.Attr("pgtest.checked", fmt.Sprintf("jobs=%d sent=%d expired=%d deleted=%d read=%d", len(jobs), sent, expired, deleted, read))
}
