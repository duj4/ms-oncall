package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/target/goalert/auth/authtoken"
	"github.com/target/goalert/config"
	"github.com/target/goalert/util/log"
	"github.com/target/goalert/util/sqlutil"
)

// SessionIdentityHeader binds a browser document to the Session that admitted
// it. The UUID identifies the row but does not authenticate a request.
const SessionIdentityHeader = "X-GoAlert-Session-ID"

const (
	sessionAbsoluteLifetime   = 720 * time.Hour
	sessionRotationIntervalMS = int64(600000)
)

const currentHumanSessionSQL = `
	with decision as materialized (select public.human_session_clock() as at)
	select u.id, u.role, at, sess.expired_at is not null,
		coalesce(at < public.human_session_deadline(
			sess.created_at, sess.last_access_at, sess.last_rotated_at,
			sess.legacy_session_cutoff, sess.credential_hash is not null, at), false)
	from auth_user_sessions sess
	join users u on u.id = sess.user_id
	cross join decision
	where sess.id = $1 and (not $2::boolean or sess.credential_hash is not distinct from $3::bytea)
`

const readRotationStateSQL = `
	with decision as materialized (select public.human_session_clock() as at)
	select at, expired_at is not null,
		coalesce(at < public.human_session_deadline(
			created_at, last_access_at, last_rotated_at,
			legacy_session_cutoff, credential_hash is not null, at), false),
		credential_hash is not distinct from $2::bytea,
		coalesce(credential_hash is not null and last_rotated_at <= at
			and at < last_rotated_at + interval '15 seconds'
			and previous_credential_hash is not distinct from $2::bytea, false),
		case when coalesce(last_rotated_at, created_at) between at - interval '10 minutes' and at
				and credential_hash is not null then
			ceil(extract(epoch from (coalesce(last_rotated_at, created_at) - at)) * 1000)::bigint + 600000
		else 0 end,
		public.human_session_deadline(created_at, last_access_at, last_rotated_at,
			legacy_session_cutoff, credential_hash is not null, at)
	from auth_user_sessions cross join decision
	where id = $1
`

var errSessionLookup = errors.New("human session lookup failed")
var errRotationCommit = errors.New("human session rotation commit unconfirmed")

type sessionLookupErrorKey struct{}

func withSessionLookupError(ctx context.Context, err error) context.Context {
	if !errors.Is(err, errSessionLookup) {
		return ctx
	}
	return context.WithValue(ctx, sessionLookupErrorKey{}, err)
}

// SessionLookupFailed reports whether canonical admission could not read the
// Session store. The request has no authenticated human identity in this case.
func SessionLookupFailed(ctx context.Context) bool {
	return ctx.Value(sessionLookupErrorKey{}) != nil
}

func newHumanSessionToken(id uuid.UUID) *authtoken.Token {
	tok := &authtoken.Token{Version: 4, Type: authtoken.TypeSession, ID: id}
	// crypto/rand.Read always fills the buffer or terminates on failure.
	_, _ = rand.Read(tok.SessionSecret[:])
	return tok
}

func sessionDigest(tok *authtoken.Token) []byte {
	if tok == nil || tok.Version != 4 {
		return nil
	}
	sum := sha256.Sum256(tok.SessionSecret[:])
	return sum[:]
}

// FindCurrentUserSession reads current Session and User state by stable ID.
// Authentication also has to match a credential, through findCurrentUserSession.
func (h *Handler) FindCurrentUserSession(ctx context.Context, sessionID uuid.UUID) (*CurrentUserSession, error) {
	return h.findCurrentUserSession(ctx, sessionID, nil)
}

func (h *Handler) findCurrentUserSession(ctx context.Context, sessionID uuid.UUID, tok *authtoken.Token) (*CurrentUserSession, error) {
	if h == nil || h.fetchSession == nil || sessionID == uuid.Nil {
		return nil, ErrCurrentUserSessionNotFound
	}

	session := &CurrentUserSession{ID: sessionID}
	var at time.Time
	var expired, active bool
	err := h.fetchSession.QueryRowContext(ctx, sessionID.String(), tok != nil, sessionDigest(tok)).
		Scan(&session.UserID, &session.UserRole, &at, &expired, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCurrentUserSessionNotFound
	}
	if err != nil {
		return nil, errors.Join(errSessionLookup, err)
	}
	if expired || session.UserID == uuid.Nil {
		return nil, ErrCurrentUserSessionNotFound
	}
	if !active {
		if err := h.recordSessionExpiration(ctx, sessionID, at, tok); err != nil {
			return nil, errors.Join(errSessionLookup, err)
		}
		return nil, ErrCurrentUserSessionNotFound
	}
	return session, nil
}

// recordSessionExpiration rechecks the locked row. A successful intervening
// rotation may have changed the credential and its idle deadline.
func (h *Handler) recordSessionExpiration(ctx context.Context, id uuid.UUID, observed time.Time, tok *authtoken.Token) error {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer sqlutil.Rollback(ctx, "record session expiration", tx)
	err = lockHumanSession(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		with decision as materialized (select greatest($2::timestamptz, public.human_session_clock()) as at)
		update auth_user_sessions set expired_at = at
		from decision
		where id = $1 and expired_at is null
			and (not $3::boolean or credential_hash is not distinct from $4::bytea)
			and not coalesce(at < public.human_session_deadline(
				created_at, last_access_at, last_rotated_at,
				legacy_session_cutoff, credential_hash is not null, at), false)
	`, id, observed, tok != nil, sessionDigest(tok))
	if err != nil {
		return err
	}
	return tx.Commit()
}

func lockHumanSession(ctx context.Context, tx *sql.Tx, id uuid.UUID) error {
	var locked uuid.UUID
	return tx.QueryRowContext(ctx, `select id from auth_user_sessions where id = $1 for update`, id).Scan(&locked)
}

type sessionRotation struct {
	Status       string `json:"status"`
	RetryAfterMS int64  `json:"retryAfterMs"`
	cookie       string
	maxAge       time.Duration
}

func (h *Handler) rotateHumanSession(ctx context.Context, tok *authtoken.Token) (sessionRotation, error) {
	var result sessionRotation
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer sqlutil.Rollback(ctx, "rotate human session", tx)

	if err := lockHumanSession(ctx, tx, tok.ID); errors.Is(err, sql.ErrNoRows) {
		result.Status = "unavailable"
		return result, nil
	} else if err != nil {
		return result, err
	}

	var at time.Time
	var deadline sql.NullTime
	var expired, active, current, previous bool
	var wait int64
	err = tx.QueryRowContext(ctx, readRotationStateSQL, tok.ID, sessionDigest(tok)).
		Scan(&at, &expired, &active, &current, &previous, &wait, &deadline)
	if err != nil {
		return result, err
	}
	if expired || !active {
		result.Status = "expired"
		if !expired && current {
			err = expireLockedSession(ctx, tx, tok.ID, at)
		}
		return result, err
	}
	if previous {
		result.Status, result.RetryAfterMS = "rotated_elsewhere", 1000
		return result, nil
	}
	if requester := RequesterFromContext(ctx); !current || requester.SessionID() != tok.ID {
		result.Status = "invalid"
		return result, nil
	}
	if wait > 0 {
		result.Status, result.RetryAfterMS = "not_due", min(wait, max(1, deadline.Time.Sub(at).Milliseconds()))
		return result, nil
	}

	next := newHumanSessionToken(tok.ID)
	signed, err := next.Encode(h.cfg.SessionKeyring.Sign)
	if err != nil {
		return result, err
	}
	var remainingMS sql.NullInt64
	var updateTime time.Time
	err = tx.QueryRowContext(ctx, `
		with decision as materialized (select public.human_session_clock() as at), rotated as (
			update auth_user_sessions
			set previous_credential_hash = credential_hash, credential_hash = $2,
				last_rotated_at = at, legacy_session_cutoff = null
			from decision
			where id = $1 and at >= $3 and at < $4
			returning floor(extract(epoch from (created_at - at)) * 1000 + 2592000000)::bigint as remaining
		)
		select at, remaining from decision left join rotated on true
	`, tok.ID, sessionDigest(next), at, deadline.Time).Scan(&updateTime, &remainingMS)
	if err != nil {
		return result, err
	}
	if !remainingMS.Valid {
		if updateTime.Before(at) {
			return result, errors.New("database clock moved backward during rotation")
		}
		result.Status = "expired"
		return result, expireLockedSession(ctx, tx, tok.ID, updateTime)
	}
	if err := tx.Commit(); err != nil {
		var rejected *pgconn.PgError
		if errors.As(err, &rejected) {
			if rejected.Code == "23514" && rejected.Message == "human session expired during rotation" {
				result.Status = "expired"
				return result, h.recordSessionExpiration(ctx, tok.ID, deadline.Time, tok)
			}
			return result, err
		}
		if errors.Is(err, pgx.ErrTxCommitRollback) {
			return result, err
		}
		return result, errors.Join(errRotationCommit, err)
	}
	return sessionRotation{
		Status:       "rotated",
		RetryAfterMS: max(1, min(sessionRotationIntervalMS, remainingMS.Int64)),
		cookie:       signed,
		maxAge:       time.Duration(remainingMS.Int64) * time.Millisecond,
	}, nil
}

func expireLockedSession(ctx context.Context, tx *sql.Tx, id uuid.UUID, at time.Time) error {
	if _, err := tx.ExecContext(ctx, `update auth_user_sessions set expired_at = $2 where id = $1`, id, at); err != nil {
		return err
	}
	return tx.Commit()
}

// BrowserSessionRequest checks the explicit same-origin convention for the
// browser lifecycle endpoints. Cross-origin requests cannot set the marker
// without preflight, and an Origin or fetch metadata must attest same-origin.
func BrowserSessionRequest(req *http.Request) bool {
	if req.Header.Get("X-GoAlert-Session") != "browser" {
		return false
	}
	if site := req.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	origin := req.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Scheme == req.URL.Scheme && strings.EqualFold(u.Host, req.Host) {
		return true
	}
	cfg := config.FromContext(req.Context())
	if !cfg.ShouldUsePublicURL() {
		return false
	}
	public, err := url.Parse(cfg.PublicURL())
	return err == nil && u.Scheme == public.Scheme && strings.EqualFold(u.Host, public.Host)
}

// ServeRotateSession is the browser-only credential rotation endpoint.
func (h *Handler) ServeRotateSession(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !BrowserSessionRequest(req) || GetToken(req) != "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	credential, ok := h.selectHumanSessionCookie(req)
	if !ok || !credential.matchesBrowser(req) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	start := time.Now()
	result, err := h.rotateHumanSession(req.Context(), credential.token)
	if err != nil {
		log.Log(req.Context(), errors.Join(errors.New("rotate human session"), err))
		if errors.Is(err, errRotationCommit) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(sessionRotation{Status: "commit_unknown", RetryAfterMS: 1000})
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch result.Status {
	case "rotated":
		w.Header().Set(SessionIdentityHeader, credential.token.ID.String())
		h.setSessionCookie(w, req, result.cookie, result.maxAge-time.Since(start))
	case "not_due":
		w.Header().Set(SessionIdentityHeader, credential.token.ID.String())
	case "rotated_elsewhere":
		w.WriteHeader(http.StatusConflict)
	default:
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_ = json.NewEncoder(w).Encode(result)
}

// ServeLogout revokes this browser's signed Session credentials and clears its
// cookies after the database confirms the deletion.
func (h *Handler) ServeLogout(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := req.Context()
	if req.Header.Get(SessionIdentityHeader) != "" {
		credential, ok := h.selectHumanSessionCookie(req)
		if !ok || !credential.matchesBrowser(req) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	if err := h.endBrowserSession(ctx, req); err != nil {
		log.Log(ctx, errors.Join(errors.New("end human session"), err))
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ClearCookie(w, req, CookieName, true)
	ClearCookie(w, req, v1CookieName, true)
	ClearCookie(w, req, sessionIdentityCookie, true)
}

func (h *Handler) endBrowserSession(ctx context.Context, req *http.Request) error {
	var tokens []*authtoken.Token
	for _, c := range req.Cookies() {
		if c.Name != CookieName && c.Name != v1CookieName {
			continue
		}
		credential, err := h.parseHumanSessionCredential(c.Value)
		if err == nil {
			tokens = append(tokens, credential.token)
		}
	}
	requester := RequesterFromContext(ctx)
	if len(tokens) == 0 && requester == nil {
		if SessionLookupFailed(ctx) {
			return errSessionLookup
		}
		return nil
	}
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer sqlutil.Rollback(ctx, "logout human session", tx)
	if requester != nil {
		_, err = tx.ExecContext(ctx, `delete from auth_user_sessions where id = $1`, requester.SessionID())
		if err != nil {
			return err
		}
	}
	for _, tok := range tokens {
		// Lock first so even a delete delayed by a concurrent rotation evaluates
		// the previous-credential window against the current database clock.
		err = lockHumanSession(ctx, tx, tok.ID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			with decision as materialized (select public.human_session_clock() as at)
			delete from auth_user_sessions using decision
			where id = $1 and (credential_hash is not distinct from $2::bytea
				or credential_hash is not null and last_rotated_at <= at
					and at < last_rotated_at + interval '15 seconds'
					and previous_credential_hash is not distinct from $2::bytea)
		`, tok.ID, sessionDigest(tok))
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}
