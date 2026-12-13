package smoke

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/assignment"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/auth/authtoken"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/test/smoke/harness"
)

const browserSessionPath = "/api/v2/identity/session"
const rotateSessionPath = browserSessionPath + "/rotate"

type lifecycleReply struct {
	code      int
	sessionID string
	body      []byte
	new       *http.Cookie
	err       error
}

func lifecycleResponse(response *http.Response) lifecycleReply {
	reply := lifecycleReply{code: response.StatusCode, sessionID: response.Header.Get(auth.SessionIdentityHeader)}
	for _, c := range response.Cookies() {
		if c.Name == auth.CookieName {
			reply.new = c
		}
	}
	reply.body, reply.err = io.ReadAll(response.Body)
	reply.err = errors.Join(reply.err, response.Body.Close())
	return reply
}

func lifecycleRequest(ctx context.Context, base, method, route, token, body string, explicit bool) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, base+route, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Origin", base)
	req.Header.Set("X-GoAlert-Session", "browser")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if explicit {
		req.Header.Set("Authorization", "Bearer "+token)
	} else {
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: token})
	}
	return req, nil
}

func lifecycleHTTP(ctx context.Context, base, method, route, token, body string, explicit bool) lifecycleReply {
	req, err := lifecycleRequest(ctx, base, method, route, token, body, explicit)
	if err != nil {
		return lifecycleReply{err: err}
	}
	response, err := (&http.Client{Timeout: 18 * time.Second}).Do(req)
	if err != nil {
		return lifecycleReply{err: err}
	}
	return lifecycleResponse(response)
}

func (r lifecycleReply) requireCode(t *testing.T, code int) lifecycleReply {
	t.Helper()
	require.NoError(t, r.err)
	require.Equal(t, code, r.code)
	return r
}

func (r lifecycleReply) rotationStatus(t *testing.T, status string, delay int) {
	t.Helper()
	var data struct {
		Status       string
		RetryAfterMS int
	}
	require.NoError(t, json.Unmarshal(r.body, &data))
	require.Equal(t, status, data.Status)
	require.Equal(t, delay, data.RetryAfterMS)
}

type humanLifecycleFixture struct {
	*s2Fixture
	start time.Time
}

func newHumanLifecycleFixture(t *testing.T) humanLifecycleFixture {
	t.Helper()
	if !harness.Isolated() {
		t.Skip("requires the private pgtest runner")
	}
	f := humanLifecycleFixture{globalOrganizationFixture(t), time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)}
	f.exec(t, `create table human_session_test_clock (decision_at timestamptz not null)`)
	f.exec(t, `insert into human_session_test_clock values ($1)`, f.start)
	f.exec(t, `create or replace function public.human_session_clock() returns timestamptz
		language sql volatile set search_path = pg_catalog
		as 'select decision_at from public.human_session_test_clock'`)
	return f
}

func (f humanLifecycleFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	_, err := f.h.App().DB().ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
}

func (f humanLifecycleFixture) clock(t *testing.T, at time.Time) {
	t.Helper()
	f.exec(t, `update human_session_test_clock set decision_at = $1`, at)
}

func (f humanLifecycleFixture) token(t *testing.T, id string) (uuid.UUID, string) {
	t.Helper()
	return f.tokenForUser(t, f.h.UUID(id))
}

func (f humanLifecycleFixture) tokenForUser(t *testing.T, user string) (uuid.UUID, string) {
	t.Helper()
	tok, err := f.h.App().AuthHandler.CreateSession(t.Context(), "Synthetic Human Session", user)
	require.NoError(t, err)
	signed, err := tok.Encode(f.h.App().SessionKeyring.Sign)
	require.NoError(t, err)
	return tok.ID, signed
}

func (f humanLifecycleFixture) row(t *testing.T, id uuid.UUID) (created, access time.Time, rotated, expired sql.NullTime) {
	t.Helper()
	require.NoError(t, f.h.App().DB().QueryRowContext(t.Context(), `
		select created_at, last_access_at, last_rotated_at, expired_at from auth_user_sessions where id = $1
	`, id).Scan(&created, &access, &rotated, &expired))
	return
}

func (f humanLifecycleFixture) get(t *testing.T, token string, code int) {
	t.Helper()
	r := lifecycleHTTP(t.Context(), f.h.URL(), http.MethodGet, browserSessionPath, token, "", false).requireCode(t, code)
	require.Nil(t, r.new)
}

func (f humanLifecycleFixture) rotate(t *testing.T, token string, code int) lifecycleReply {
	t.Helper()
	return lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, rotateSessionPath, token, "", false).requireCode(t, code)
}

func TestHumanSessionLifecycleHTTP(t *testing.T) {
	f := newHumanLifecycleFixture(t)
	const day = 24 * time.Hour
	t.Run("clock_boundaries", func(t *testing.T) {
		f.clock(t, f.start)
		id, raw := f.token(t, "om")
		created, last, rotated, _ := f.row(t, id)
		require.True(t, created.Equal(f.start) && last.Equal(f.start))
		require.False(t, rotated.Valid)

		f.clock(t, f.start.Add(10*time.Minute-time.Microsecond))
		r := f.rotate(t, raw, http.StatusOK)
		r.rotationStatus(t, "not_due", 1)
		require.Nil(t, r.new)
		f.get(t, raw, http.StatusNoContent)
		query := `{"query":"{currentOrganizationContext{userID}}"}`
		lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, "/api/graphql", raw, query, true).requireCode(t, http.StatusOK)
		_, last, rotated, _ = f.row(t, id)
		require.True(t, last.Equal(f.start))
		require.False(t, rotated.Valid)

		f.clock(t, f.start.Add(7*day-time.Microsecond))
		f.get(t, raw, http.StatusNoContent)
		f.clock(t, f.start.Add(7*day))
		f.get(t, raw, http.StatusUnauthorized)
		f.rotate(t, raw, http.StatusUnauthorized)
		f.clock(t, f.start.Add(7*day+time.Microsecond))
		f.get(t, raw, http.StatusUnauthorized)
		f.clock(t, f.start.Add(7*day-time.Microsecond))
		f.get(t, raw, http.StatusUnauthorized)
		_, _, rotated, expired := f.row(t, id)
		require.False(t, rotated.Valid)
		require.True(t, expired.Valid && expired.Time.Equal(f.start.Add(7*day)))
	})

	t.Run("rotation_and_absolute", func(t *testing.T) {
		f.clock(t, f.start)
		id, raw := f.token(t, "om")
		original := raw
		rotateAt := f.start.Add(10 * time.Minute)
		f.clock(t, rotateAt)
		r := f.rotate(t, raw, http.StatusOK)
		r.rotationStatus(t, "rotated", 600000)
		require.NotNil(t, r.new)
		require.Equal(t, id.String(), r.sessionID)
		require.True(t, r.new.Value != raw && r.new.HttpOnly && r.new.SameSite == http.SameSiteStrictMode)
		require.Positive(t, r.new.MaxAge)
		require.LessOrEqual(t, r.new.MaxAge, int((30*day - 10*time.Minute).Seconds()))
		raw = r.new.Value
		tok, _, err := authtoken.Parse(raw, nil)
		require.NoError(t, err)
		require.Equal(t, id, tok.ID)
		f.get(t, raw, http.StatusNoContent)
		f.get(t, original, http.StatusUnauthorized)
		r = f.rotate(t, original, http.StatusConflict)
		r.rotationStatus(t, "rotated_elsewhere", 1000)
		require.Nil(t, r.new)
		f.clock(t, rotateAt.Add(15*time.Second-time.Microsecond))
		f.rotate(t, original, http.StatusConflict)
		f.clock(t, rotateAt.Add(15*time.Second))
		f.rotate(t, original, http.StatusUnauthorized)
		for _, days := range []int{6, 12, 18, 24, 29} {
			at := f.start.Add(time.Duration(days) * day)
			f.clock(t, at)
			r = f.rotate(t, raw, http.StatusOK)
			r.rotationStatus(t, "rotated", 600000)
			require.NotNil(t, r.new)
			raw = r.new.Value
			created, access, rotated, expired := f.row(t, id)
			require.True(t, created.Equal(f.start) && access.Equal(f.start))
			require.True(t, rotated.Valid && rotated.Time.Equal(at))
			require.False(t, expired.Valid)
		}
		f.clock(t, f.start.Add(30*day-3*time.Minute))
		r = f.rotate(t, raw, http.StatusOK)
		r.rotationStatus(t, "rotated", 180000)
		require.NotNil(t, r.new)
		raw = r.new.Value
		f.clock(t, f.start.Add(30*day-2*time.Minute))
		r = f.rotate(t, raw, http.StatusOK)
		r.rotationStatus(t, "not_due", 120000)
		require.Nil(t, r.new)
		f.clock(t, f.start.Add(30*day-time.Microsecond))
		f.get(t, raw, http.StatusNoContent)
		f.clock(t, f.start.Add(30*day))
		f.rotate(t, raw, http.StatusUnauthorized)
		f.clock(t, f.start.Add(30*day+time.Microsecond))
		f.get(t, raw, http.StatusUnauthorized)
	})

	t.Run("legacy_transition", func(t *testing.T) {
		f.clock(t, f.start)
		legacy := &authtoken.Token{Version: 1, Type: authtoken.TypeSession, ID: uuid.New()}
		old, err := legacy.Encode(f.h.App().SessionKeyring.Sign)
		require.NoError(t, err)
		f.exec(t, `insert into auth_user_sessions(id,user_id,created_at,last_access_at,legacy_session_cutoff)
			values ($1,$2,$3::timestamptz - interval '10 days',$3::timestamptz - interval '6 days',$3)`, legacy.ID, f.h.UUID("om"), f.start)
		f.get(t, old, http.StatusNoContent)
		_, last, rotated, _ := f.row(t, legacy.ID)
		require.Equal(t, f.start.Add(-6*day), last.UTC())
		require.False(t, rotated.Valid)
		r := f.rotate(t, old, http.StatusOK)
		r.rotationStatus(t, "rotated", 600000)
		require.NotNil(t, r.new)
		f.get(t, r.new.Value, http.StatusNoContent)
		f.get(t, old, http.StatusUnauthorized)
		f.rotate(t, old, http.StatusConflict)
		f.clock(t, f.start.Add(15*time.Second))
		f.rotate(t, old, http.StatusUnauthorized)

		// Historical NULL and corrupted values use creation, never the
		// migration time. A 2020 backfill cannot extend the original cap.
		for _, access := range []string{"NULL", "'infinity'", "$1::timestamptz - interval '2 days'", "$1::timestamptz + interval '1 hour'"} {
			var deadline time.Time
			require.NoError(t, f.h.App().DB().QueryRowContext(t.Context(), `
				select public.human_session_deadline($1::timestamptz - interval '1 day',
					(`+access+`)::timestamptz, NULL, $1, false, $1)
			`, f.start).Scan(&deadline))
			require.True(t, deadline.Equal(f.start.Add(6*day)))
		}
		var mayAuthorize bool
		require.NoError(t, f.h.App().DB().QueryRowContext(t.Context(), `
			select coalesce($1::timestamptz < public.human_session_deadline(
				'2020-09-01'::timestamptz, '2020-09-22'::timestamptz, NULL, $1, false, $1), false)
		`, f.start).Scan(&mayAuthorize))
		require.False(t, mayAuthorize)
	})

	t.Run("protected_routes", func(t *testing.T) {
		f.clock(t, f.start)
		_, raw := f.token(t, "om")
		req, err := lifecycleRequest(t.Context(), f.h.URL(), http.MethodPost, rotateSessionPath, raw, "", false)
		require.NoError(t, err)
		req.Header.Set("Sec-Fetch-Site", "same-site")
		response, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		lifecycleResponse(response).requireCode(t, http.StatusForbidden)
		lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, rotateSessionPath, raw, "", true).requireCode(t, http.StatusForbidden)
		lifecycleHTTP(t.Context(), f.h.URL(), http.MethodGet, "/api/graphql", raw, "", false).requireCode(t, http.StatusNotFound)

		currentID, current := f.token(t, "om")
		status := lifecycleHTTP(t.Context(), f.h.URL(), http.MethodGet, browserSessionPath, current, "", false)
		require.Equal(t, currentID.String(), status.requireCode(t, http.StatusNoContent).sessionID)
		f.clock(t, f.start.Add(10*time.Minute))
		for _, route := range []string{"/api/graphql", rotateSessionPath, "/api/v2/identity/logout"} {
			req, err := lifecycleRequest(t.Context(), f.h.URL(), http.MethodPost, route, current,
				`{"query":"{currentOrganizationContext{userID}}"}`, false)
			require.NoError(t, err)
			req.Header.Set(auth.SessionIdentityHeader, uuid.NewString())
			response, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			require.Nil(t, lifecycleResponse(response).requireCode(t, http.StatusUnauthorized).new)
		}
		f.get(t, current, http.StatusNoContent)
		_, _, rotated, _ := f.row(t, currentID)
		require.False(t, rotated.Valid)
	})
}

func makeIndependentSessionHandler(t *testing.T, f humanLifecycleFixture, db *sql.DB) http.Handler {
	t.Helper()
	a, err := auth.NewHandler(t.Context(), db, auth.HandlerConfig{SessionKeyring: f.h.App().SessionKeyring})
	require.NoError(t, err)
	wrapped := a.WrapHandler(http.HandlerFunc(a.ServeRotateSession))
	cfg := f.h.Config()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped.ServeHTTP(w, r.WithContext(cfg.Context(r.Context())))
	})
}

func localSessionRotation(ctx context.Context, handler http.Handler, token string) lifecycleReply {
	req, err := lifecycleRequest(ctx, "http://localhost", http.MethodPost, rotateSessionPath, token, "", false)
	if err != nil {
		return lifecycleReply{err: err}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return lifecycleResponse(rec.Result())
}

func waitForSessionLock(t *testing.T, f humanLifecycleFixture, filter string, count int) {
	t.Helper()
	require.Eventually(t, func() bool {
		var waiting int
		err := f.h.App().DB().QueryRowContext(t.Context(), `
			select count(*) from pg_stat_activity
			where datname = current_database() and wait_event_type = 'Lock' and lower(query) like $1
		`, filter).Scan(&waiting)
		return err == nil && waiting >= count
	}, 5*time.Second, 10*time.Millisecond)
}

func (f humanLifecycleFixture) holdSession(t *testing.T, id uuid.UUID) *sql.Tx {
	t.Helper()
	tx, err := f.h.App().DB().BeginTx(t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	_, err = tx.ExecContext(t.Context(), `select id from auth_user_sessions where id = $1 for update`, id)
	require.NoError(t, err)
	return tx
}

func TestHumanSessionLifecycleCompetition(t *testing.T) {
	f := newHumanLifecycleFixture(t)
	independent, err := f.h.OutboundIsolationDB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, independent.Close()) })
	second := makeIndependentSessionHandler(t, f, independent)
	t.Run("multi_instance_response_order", func(t *testing.T) {
		f.clock(t, f.start)
		id, raw := f.token(t, "om")
		f.clock(t, f.start.Add(10*time.Minute))
		tx := f.holdSession(t, id)
		replies := make(chan lifecycleReply, 2)
		go func() {
			replies <- lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, rotateSessionPath, raw, "", false)
		}()
		go func() { replies <- localSessionRotation(t.Context(), second, raw) }()
		waitForSessionLock(t, f, "%select id from auth_user_sessions%for update%", 2)
		require.NoError(t, tx.Commit())
		first, last := <-replies, <-replies
		if first.code == http.StatusConflict {
			first, last = last, first
		}
		first.requireCode(t, http.StatusOK).rotationStatus(t, "rotated", 600000)
		last.requireCode(t, http.StatusConflict)
		require.NotNil(t, first.new)
		require.Nil(t, last.new)
		f.get(t, first.new.Value, http.StatusNoContent)
		// A lost response leaves the browser carrying only the immediately
		// previous token. The server cannot return the new credential.
		f.get(t, raw, http.StatusUnauthorized)
		require.Nil(t, f.rotate(t, raw, http.StatusConflict).new)
		f.clock(t, f.start.Add(10*time.Minute+15*time.Second))
		require.Nil(t, f.rotate(t, raw, http.StatusUnauthorized).new)
	})
	t.Run("waited_expiry_cleanup", func(t *testing.T) {
		f.clock(t, f.start)
		id, raw := f.token(t, "om")
		f.clock(t, f.start.Add(168*time.Hour-time.Microsecond))
		tx := f.holdSession(t, id)
		reply := make(chan lifecycleReply, 1)
		go func() {
			reply <- lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, rotateSessionPath, raw, "", false)
		}()
		waitForSessionLock(t, f, "%select id from auth_user_sessions%for update%", 1)
		f.clock(t, f.start.Add(168*time.Hour))
		// Cleanup may operate on other rows, but cannot delete this locked one.
		_, err := gadb.New(independent).CleanupMgrDeleteOldSessions(t.Context())
		require.NoError(t, err)
		require.NoError(t, tx.Commit())
		(<-reply).requireCode(t, http.StatusUnauthorized)
		_, _, rotated, expired := f.row(t, id)
		require.False(t, rotated.Valid)
		require.True(t, expired.Valid)
		_, err = gadb.New(independent).CleanupMgrDeleteOldSessions(t.Context())
		require.NoError(t, err)
		f.clock(t, f.start.Add(1*time.Hour))
		f.get(t, raw, http.StatusUnauthorized)
	})
	for _, mode := range []string{"logout", "self_revoke", "end_other", "platform_revoke", "user_cascade"} {
		t.Run(mode, func(t *testing.T) {
			f.clock(t, f.start)
			user := f.h.UUID("om")
			if mode == "user_cascade" {
				user = sd7User(t, f.h)
				sd8Assign(t, f.h, user, harness.SmokeOrganizationID)
			}
			id, raw := f.tokenForUser(t, user)
			_, actor := f.token(t, "om")
			_, platform := f.token(t, "pam")
			f.clock(t, f.start.Add(10*time.Minute))
			var userTargets []assignment.RawTarget
			var confirmation *graphql2.DeletionSafetyConfirmationInput
			if mode == "user_cascade" {
				userTargets = []assignment.RawTarget{{Type: assignment.TargetTypeUser, ID: user}}
				var err error
				confirmation, err = smokeDeletionConfirmation(t, f.h, sd3System(), userTargets)
				require.NoError(t, err)
			}
			var tx *sql.Tx
			if mode == "user_cascade" {
				// The D09 path fails fast if a Session is already locked.
				// Let the actual cascade take the row first, then stop it
				// before deleting through a test-owned advisory lock.
				f.exec(t, `create function gate_human_session_cascade() returns trigger language plpgsql as $$
					begin perform pg_advisory_xact_lock(904311); return old; end $$`)
				f.exec(t, fmt.Sprintf(`create trigger gate_human_session_cascade before delete on auth_user_sessions
					for each row when (old.id = '%s') execute function gate_human_session_cascade()`, id))
				var err error
				tx, err = f.h.App().DB().BeginTx(t.Context(), nil)
				require.NoError(t, err)
				t.Cleanup(func() { _ = tx.Rollback() })
				_, err = tx.ExecContext(t.Context(), `select pg_advisory_xact_lock(904311)`)
				require.NoError(t, err)
			} else {
				tx = f.holdSession(t, id)
			}
			var blocker int
			require.NoError(t, tx.QueryRowContext(t.Context(), `select pg_backend_pid()`).Scan(&blocker))
			deleting := make(chan lifecycleReply, 1)
			var requestBody, path, credential string
			switch mode {
			case "logout":
				path, credential = "/api/v2/identity/logout", raw
			case "self_revoke":
				path, credential = "/api/graphql", raw
				requestBody = fmt.Sprintf(`{"query":%q}`, usQuery(id.String()))
			case "end_other":
				path, credential = "/api/graphql", actor
				requestBody = `{"query":"mutation{endAllAuthSessionsByCurrentUser}"}`
			case "platform_revoke":
				path, credential = "/api/graphql", platform
				requestBody = fmt.Sprintf(`{"query":%q}`, usQuery(id.String()))
			}
			go func() {
				if mode == "user_cascade" {
					ok, err := sd7App(f.h).Mutation().DeleteAll(sd3System(), userTargets, confirmation)
					if err == nil && !ok {
						err = errors.New("system user deletion was not applied")
					}
					deleting <- lifecycleReply{code: http.StatusOK, err: err}
					return
				}
				deleting <- lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, path, credential, requestBody, false)
			}()
			require.Eventually(t, func() bool {
				select {
				case result := <-deleting:
					t.Errorf("revocation returned before blocking on the held Session: status=%d error=%v", result.code, result.err)
					return true
				default:
				}
				var waiting bool
				err := f.h.App().DB().QueryRowContext(t.Context(), `
					select exists(select from pg_stat_activity where datname = current_database()
						and wait_event_type = 'Lock' and $1 = any(pg_blocking_pids(pid)))
				`, blocker).Scan(&waiting)
				return err == nil && waiting
			}, 5*time.Second, 10*time.Millisecond)
			if t.Failed() {
				return
			}
			rotation := make(chan lifecycleReply, 1)
			go func() { rotation <- localSessionRotation(t.Context(), second, raw) }()
			waitForSessionLock(t, f, "%select id from auth_user_sessions%for update%", 1)
			require.NoError(t, tx.Commit())
			result := (<-deleting).requireCode(t, http.StatusOK)
			require.False(t, bytes.Contains(result.body, []byte(`"errors"`)))
			(<-rotation).requireCode(t, http.StatusUnauthorized)
			f.get(t, raw, http.StatusUnauthorized)
			require.Zero(t, sd8Scalar(t, f.h, `select count(*) from auth_user_sessions where id=$1`, id))
		})
	}
}

func checkDeferredSessionExpiry(t *testing.T, f humanLifecycleFixture) {
	t.Helper()
	f.clock(t, f.start)
	id, raw := f.token(t, "om")
	ends := f.start.Add(168 * time.Hour)
	f.clock(t, ends.Add(-time.Microsecond))
	f.exec(t, `create function wait_during_human_session_rotation() returns trigger language plpgsql as $$
		begin perform pg_advisory_xact_lock(904312); return new; end $$`)
	f.exec(t, fmt.Sprintf(`create trigger wait_during_human_session_rotation before update of last_rotated_at
		on auth_user_sessions for each row when (old.id = '%s') execute function wait_during_human_session_rotation()`, id))

	gate, err := f.h.App().DB().BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = gate.Rollback() }()
	_, err = gate.ExecContext(t.Context(), `select pg_advisory_xact_lock(904312)`)
	require.NoError(t, err)
	reply := make(chan lifecycleReply, 1)
	go func() {
		reply <- lifecycleHTTP(t.Context(), f.h.URL(), http.MethodPost, rotateSessionPath, raw, "", false)
	}()
	waitForSessionLock(t, f, "%set previous_credential_hash%", 1)
	f.clock(t, ends)
	require.NoError(t, gate.Commit())
	require.Nil(t, (<-reply).requireCode(t, http.StatusUnauthorized).new)
	_, _, rotated, expired := f.row(t, id)
	require.False(t, rotated.Valid)
	require.True(t, expired.Valid && expired.Time.Equal(ends))
	f.clock(t, ends.Add(-time.Microsecond))
	f.get(t, raw, http.StatusUnauthorized)
	f.exec(t, `drop trigger wait_during_human_session_rotation on auth_user_sessions`)
	f.clock(t, f.start)
}

func TestHumanSessionLifecycleCommitFailures(t *testing.T) {
	f := newHumanLifecycleFixture(t)
	checkDeferredSessionExpiry(t, f)
	id, raw := f.token(t, "om")
	f.clock(t, f.start.Add(10*time.Minute))
	f.exec(t, `create function fail_human_session_rotation() returns trigger language plpgsql as $$
		begin raise exception using errcode='23514', message='synthetic rotation rejection'; end $$`)
	f.exec(t, `create trigger fail_human_session_rotation before update of last_rotated_at
		on auth_user_sessions for each row execute function fail_human_session_rotation()`)
	expectRejection := f.h.ExpectJoinedPostgresError("rotate human session", "23514", "synthetic rotation rejection")
	require.Nil(t, f.rotate(t, raw, http.StatusServiceUnavailable).new)
	expectRejection()
	f.get(t, raw, http.StatusNoContent)
	_, _, rotated, _ := f.row(t, id)
	require.False(t, rotated.Valid)
	f.exec(t, `drop trigger fail_human_session_rotation on auth_user_sessions`)

	var dbName string
	require.NoError(t, f.h.App().DB().QueryRowContext(t.Context(), "select current_database()").Scan(&dbName))
	config, err := harness.ConnConfig(dbName)
	require.NoError(t, err)
	gate := &asSocketGate{entered: make(chan struct{}), release: make(chan struct{}), finalized: make(chan struct{})}
	dial := config.DialFunc
	config.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &usLostCommitResponse{Conn: conn, gate: gate}, nil
	}
	db := sql.OpenDB(asSocketConnector{Connector: stdlib.GetConnector(*config), gate: gate})
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gate.release) }) }
	defer release()
	h := makeIndependentSessionHandler(t, f, db)
	reply := make(chan lifecycleReply, 1)
	go func() { reply <- localSessionRotation(t.Context(), h, raw) }()
	select {
	case <-gate.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("rotation did not reach real COMMIT")
	}
	require.Eventually(t, func() bool {
		var saved sql.NullTime
		err := f.h.App().DB().QueryRowContext(t.Context(), `select last_rotated_at from auth_user_sessions where id=$1`, id).Scan(&saved)
		return err == nil && saved.Valid
	}, 5*time.Second, 15*time.Millisecond)
	release()
	result := (<-reply).requireCode(t, http.StatusServiceUnavailable)
	result.rotationStatus(t, "commit_unknown", 1000)
	require.Nil(t, result.new)
	require.EqualValues(t, 1, gate.commits.Load())
	f.get(t, raw, http.StatusUnauthorized)
	require.Nil(t, f.rotate(t, raw, http.StatusConflict).new)
}
