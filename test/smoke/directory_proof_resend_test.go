package smoke

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

type directoryProofFixture struct {
	t     *testing.T
	h     *harness.Harness
	db    *sql.DB
	owner string
}

func newDirectoryProofFixture(t *testing.T) *directoryProofFixture {
	t.Helper()
	h := harness.NewHarness(t, directoryFixture, "")
	t.Cleanup(h.Close)
	return &directoryProofFixture{t: t, h: h, db: h.App().DB(), owner: h.UUID("user-a")}
}

func (f *directoryProofFixture) exec(query string) json.RawMessage {
	f.t.Helper()
	result := f.h.GraphQLQueryUserT(f.t, f.owner, query)
	require.Empty(f.t, result.Errors)
	return result.Data
}

func (f *directoryProofFixture) create(kind, address string) string {
	f.t.Helper()
	var result struct{ CreateUserContactMethod struct{ ID string } }
	data := f.exec(fmt.Sprintf("mutation{createUserContactMethod(input:{userID:%q,name:\"Synthetic resend\",type:%s,value:%q}){id}}", f.owner, kind, address))
	require.NoError(f.t, json.Unmarshal(data, &result))
	id := result.CreateUserContactMethod.ID
	require.NotEmpty(f.t, id)
	f.t.Cleanup(func() { f.queue(id, "final") })
	return id
}

func (f *directoryProofFixture) send(id string) {
	f.t.Helper()
	f.exec(fmt.Sprintf("mutation{sendContactMethodVerification(input:{contactMethodID:%q})}", id))
}

func (f *directoryProofFixture) verify(id string, code int) {
	f.t.Helper()
	f.exec(fmt.Sprintf("mutation{verifyContactMethod(input:{contactMethodID:%q,code:%d})}", id, code))
}

type directoryProofContactState struct {
	version                                string
	verified, published, disabled, pending bool
}

func (f *directoryProofFixture) contact(id string) directoryProofContactState {
	f.t.Helper()
	var cm directoryProofContactState
	err := f.db.QueryRowContext(f.t.Context(), `
		SELECT directory_target_version, directory_verified_at IS NOT NULL, directory_purpose IS NOT NULL, disabled, pending
		FROM user_contact_methods WHERE id=$1`, id).Scan(&cm.version, &cm.verified, &cm.published, &cm.disabled, &cm.pending)
	require.NoError(f.t, err)
	return cm
}

type directoryProofChallenge struct {
	id, version string
	code        int
	expires     time.Time
	sent        bool
}

func (f *directoryProofFixture) challenge(id string, stage string) directoryProofChallenge {
	f.t.Helper()
	var c directoryProofChallenge
	var active, fitsRealClock bool
	err := f.db.QueryRowContext(f.t.Context(), `
		SELECT id, directory_target_version, code, expires_at, sent,
		       expires_at > now(), expires_at > clock_timestamp()
		FROM user_verification_codes WHERE contact_method_id=$1`, id).
		Scan(&c.id, &c.version, &c.code, &c.expires, &c.sent, &active, &fitsRealClock)
	require.NoError(f.t, err)
	f.t.Logf("%s: challenge=%s version=%s expires=%s queued=%t effective_clock_valid=%t database_wall_clock_valid=%t",
		stage, c.id, c.version, c.expires.Format(time.RFC3339Nano), c.sent, active, fitsRealClock)
	require.True(f.t, active, "challenge must remain active in the engine clock")
	require.True(f.t, fitsRealClock, "challenge must remain active in the verification clock")
	return c
}

func (f *directoryProofFixture) queue(id, stage string) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var entries string
	err := f.db.QueryRowContext(ctx, `
		SELECT COALESCE(json_agg(json_build_object(
		    'type', message_type, 'state', last_status, 'queued', created_at, 'sent', sent_at,
		    'next_retry', next_retry_at, 'retry_count', retry_count
		) ORDER BY created_at, id)::text, '[]')
		FROM outgoing_messages WHERE contact_method_id=$1`, id).Scan(&entries)
	if err != nil {
		f.t.Errorf("%s: read verification queue: %v", stage, err)
		return
	}
	f.t.Logf("%s: queue and send history %s", stage, entries)
}

func (f *directoryProofFixture) lastSend(id string) time.Time {
	f.t.Helper()
	var sent sql.NullTime
	err := f.db.QueryRowContext(f.t.Context(), "SELECT max(sent_at) FROM outgoing_messages WHERE contact_method_id=$1", id).Scan(&sent)
	require.NoError(f.t, err)
	require.True(f.t, sent.Valid, "engine send history was recorded")
	return sent.Time
}

func (f *directoryProofFixture) movePastCooldown(id string, lastSend time.Time) {
	f.t.Helper()
	// The store and message engine both use the fixture DB clock. Allow one
	// second beyond their one-minute windows and the global five-second window.
	f.h.FastForward(time.Minute + time.Second)
	var requestReady bool
	var now time.Time
	err := f.db.QueryRowContext(f.t.Context(), `
		SELECT now(), last_test_verify_at + interval '1 minute' < now()
		FROM user_contact_methods WHERE id=$1`, id).Scan(&now, &requestReady)
	require.NoError(f.t, err)
	sendsReady := lastSend.Add(time.Minute).Before(now)
	f.t.Logf("cooldown: db_now=%s last_send=%s API_ready=%t per_contact_send_ready=%t", now.Format(time.RFC3339Nano), lastSend.Format(time.RFC3339Nano), requestReady, sendsReady)
	require.True(f.t, requestReady, "API cooldown elapsed")
	require.True(f.t, sendsReady, "message history is outside the send window")
}

func TestCrossOrganizationDirectoryProofEmailResend(t *testing.T) {
	f := newDirectoryProofFixture(t)
	const address = "directory-resend@example.invalid"
	id := f.create("EMAIL", address)
	created := f.contact(id)
	require.True(t, created.disabled && created.pending)
	require.False(t, created.verified || created.published)

	f.send(id)
	first := f.challenge(id, "first request")
	require.Equal(t, created.version, first.version)
	f.h.SMTP().ExpectMessage(address, "Verification", strconv.Itoa(first.code))
	t.Log("Mailpit received the first verification")
	f.h.Trigger()
	f.queue(id, "first Mailpit delivery")

	f.movePastCooldown(id, f.lastSend(id))
	active := f.challenge(id, "before resend")
	require.Equal(t, first.id, active.id)
	require.Equal(t, first.expires, active.expires)
	f.send(id)
	refreshed := f.challenge(id, "same-target resend")
	require.Equal(t, first.version, refreshed.version)
	require.True(t, refreshed.expires.After(first.expires), "resend extended the challenge lifetime")
	require.Equal(t, first.id, refreshed.id)
	require.Equal(t, first.code, refreshed.code)
	f.h.Trigger()
	f.queue(id, "before second Mailpit receive")
	f.h.SMTP().ExpectMessage(address, "Verification", strconv.Itoa(refreshed.code))
	t.Log("Mailpit received the second verification")
	f.h.Trigger()
	f.queue(id, "second Mailpit delivery")
	require.True(t, f.challenge(id, "before owner verification").sent)

	f.verify(id, refreshed.code)
	verified := f.contact(id)
	require.Equal(t, created.version, verified.version)
	require.True(t, verified.verified)
	require.False(t, verified.disabled || verified.pending)
	require.False(t, verified.published, "verification grants proof; the owner must still publish explicitly")
	var settings struct {
		MyContactDirectoryPublications []struct{ ContactMethodID, State string }
	}
	require.NoError(t, json.Unmarshal(f.exec("{myContactDirectoryPublications{contactMethodID state}}"), &settings))
	require.Len(t, settings.MyContactDirectoryPublications, 1)
	require.Equal(t, id, settings.MyContactDirectoryPublications[0].ContactMethodID)
	require.Equal(t, "not_published", settings.MyContactDirectoryPublications[0].State)
	t.Log("owner verification established proof and the publication state remained not_published")
}

func TestCrossOrganizationDirectoryProofReplacement(t *testing.T) {
	f := newDirectoryProofFixture(t)
	const oldAddress = "directory-original@example.invalid"
	const newAddress = "directory-replacement@example.invalid"
	oldID := f.create("EMAIL", oldAddress)
	f.send(oldID)
	old := f.challenge(oldID, "original destination")
	f.h.SMTP().ExpectMessage(oldAddress, "Verification", strconv.Itoa(old.code))
	require.True(t, f.challenge(oldID, "original delivery").sent)

	update := fmt.Sprintf("mutation{updateUserContactMethod(input:{id:%q,value:%q})}", oldID, newAddress)
	require.NotEmpty(t, f.h.GraphQLQueryUserT(t, f.owner, update).Errors)
	require.Equal(t, old.version, f.contact(oldID).version)
	deleteContact := nativeConfirmedQuery(t, f.h, f.owner, "CONTACT_METHOD", []string{oldID}, nativeDelete("contactMethod", oldID))
	require.JSONEq(t, `{"deleteAll":true}`, string(f.exec(deleteContact)))
	var oldChallengeExists bool
	require.NoError(t, f.db.QueryRowContext(t.Context(),
		"SELECT EXISTS(SELECT FROM user_verification_codes WHERE contact_method_id=$1)", oldID).Scan(&oldChallengeExists))
	require.False(t, oldChallengeExists)

	id := f.create("EMAIL", newAddress)
	method := f.contact(id)
	require.NotEqual(t, oldID, id)
	require.NotEqual(t, old.version, method.version)
	oldCode := fmt.Sprintf("mutation{verifyContactMethod(input:{contactMethodID:%q,code:%d})}", id, old.code)
	require.NotEmpty(t, f.h.GraphQLQueryUserT(t, f.owner, oldCode).Errors)
	require.False(t, f.contact(id).verified)

	f.h.FastForward(time.Minute + time.Second)
	f.send(id)
	fresh := f.challenge(id, "replacement destination")
	require.Equal(t, method.version, fresh.version)
	require.NotEqual(t, old.id, fresh.id)
	f.h.SMTP().ExpectMessage(newAddress, "Verification", strconv.Itoa(fresh.code))
	require.True(t, f.challenge(id, "replacement delivery").sent)
	f.verify(id, fresh.code)
	verified := f.contact(id)
	require.Equal(t, method.version, verified.version)
	require.True(t, verified.verified)
	require.False(t, verified.disabled || verified.pending || verified.published)
}
