package migrate

import (
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/migratetest"
)

// Keep the fixture's guarded dial and identity verification. Consume a real
// server response and withhold it from pgx only at the selected statement.
type lostResponse struct {
	net.Conn
	armed, lost atomic.Bool
}

func (w *lostResponse) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if n > 0 && w.armed.Swap(false) {
		w.lost.Store(true)
		_ = w.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

func TestPostgresUnknownCommit(t *testing.T) {
	plan, err := embeddedPlan()
	require.NoError(t, err)
	for _, prefix := range []int{275, 322} {
		for _, stmt := range []string{"", strings.TrimSpace(plan[prefix].Up.statements[2]), "commit"} {
			ctx, db, sqlDB := boundedAuditDB(t, prefix)
			if prefix == 322 {
				seedRetirement(t, ctx, sqlDB)
			}
			m := Connector(db.Connect)
			before := migratetest.Capture(t, ctx, forwardObserver(t, m))
			var pid uint32
			var calls, hits int
			wire := new(lostResponse)
			fault := Connector(func(ctx context.Context) (*pgx.Conn, error) {
				calls++
				cfg, err := db.ConnConfig()
				if err != nil {
					return nil, err
				}
				dial := cfg.DialFunc
				cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
					conn, err := dial(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					wire.Conn = conn
					return wire, nil
				}
				cfg.Tracer = beforeStatement{stmt, func() { hits++; wire.armed.Store(true) }}
				c, err := pgx.ConnectConfig(ctx, cfg)
				if err == nil {
					pid = c.PgConn().PID()
				}
				return c, err
			})
			request, cancel := context.WithCancel(ctx)
			if stmt == "" {
				cancel()
			}
			target := Names()[276]
			if prefix == 322 {
				target = Names()[322]
			}
			n, err := fault.Up(request, target)
			cancel()
			require.Error(t, err)
			require.Zero(t, n)
			c := forwardObserver(t, m)
			if stmt == "" {
				require.ErrorIs(t, err, context.Canceled)
				require.Zero(t, calls)
			} else {
				require.Equal(t, 1, calls)
				require.Equal(t, 1, hits)
				require.True(t, wire.lost.Load())
				require.NotZero(t, pid)
				require.Eventually(t, func() bool {
					var gone bool
					return c.QueryRow(ctx, "SELECT NOT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND pid=$1)", pid).Scan(&gone) == nil && gone
				}, 5*time.Second, 20*time.Millisecond)
			}
			if prefix == 322 {
				if stmt == "commit" {
					require.ErrorContains(t, err, "commit")
					requireRetired(t, m, c, before)
				} else {
					before.RequireEqual(t, migratetest.Capture(t, ctx, c))
					requireAdvance(t, ctx, m, Names()[321], 0)
					requireAdvance(t, ctx, m, "", 1)
					requireRetired(t, m, c, before)
				}
				t.Logf("step 323 connections=%d lost=%d commit=%t confirmed=%d", calls, hits, stmt == "commit", n)
				continue
			}
			pos := 275
			if stmt == "commit" {
				require.ErrorContains(t, err, "commit")
				pos = 276
				checkForward(t, c, "SELECT count(*)=1 AND bool_and(canonical_name='ms-oncall.default' AND classification='DEFAULT') FROM public.organizations")
			} else {
				before.RequireEqual(t, migratetest.Capture(t, ctx, c))
				checkForward(t, c, "SELECT to_regclass('public.organizations') IS NULL AND to_regtype('public.ms_oncall_organization_classification') IS NULL")
			}
			checkForward(t, c, "SELECT to_regclass('public.user_organization_assignments') IS NULL")
			checkForward(t, c, `SELECT (SELECT count(*) FROM public.gorp_migrations)=$1
			AND (SELECT count(*) FROM public.ms_oncall_migration_provenance)=$1
			AND (SELECT count(*) FROM public.ms_oncall_migration_provenance p JOIN public.gorp_migrations g
				ON g.id=p.migration_id AND g.applied_at=p.applied_at WHERE p.canonical_position BETWEEN 1 AND $1)=$1`, pos)
			verified := migratetest.Capture(t, ctx, c)
			requireAdvance(t, ctx, m, Names()[pos-1], 0)
			require.ErrorContains(t, m.VerifyAll(ctx), "has not been applied")
			require.ErrorContains(t, m.VerifyIsLatest(ctx), "but expected")
			verified.RequireEqual(t, migratetest.Capture(t, ctx, c))
			t.Logf("connections=%d responses lost=%d confirmed=%d persisted=%d next absent, repeat unchanged", calls, hits, n, pos)
		}
	}
}
