package harness

import (
	"context"
	"database/sql"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/target/goalert/app"
	"github.com/target/goalert/devtools/pgmocktime"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/migrate"
)

func connectMaintenanceDB(ctx context.Context) (*pgx.Conn, error) {
	if privateDB != nil {
		return privateDB.Connect(ctx, dbURLStr, privateDB.Database())
	}
	return connectDatabase(ctx, DBURL(""), "")
}

func connectDatabase(ctx context.Context, raw, database string) (*pgx.Conn, error) {
	if privateDB != nil {
		return privateDB.Connect(ctx, raw, database)
	}
	if !syntheticFixture {
		return nil, pgtest.ErrRun
	}
	if _, err := pgtest.ParseURI(raw); err != nil {
		return nil, err
	}
	return pgx.Connect(ctx, raw)
}

// Isolated reports whether the suite is using the strict private Runner.
func Isolated() bool { return privateDB != nil }

// Connect opens a checked connection to the named database in the smoke cluster.
func Connect(ctx context.Context, database string) (*pgx.Conn, error) {
	return connectDatabase(ctx, DBURL(database), database)
}

// ConnConfig carries the smoke connection policy across new physical connections.
func ConnConfig(database string) (*pgx.ConnConfig, error) {
	cfg, err := poolConfig(DBURL(database), database)
	if err != nil {
		return nil, err
	}
	return cfg.ConnConfig, nil
}

func poolConfig(raw, database string) (*pgxpool.Config, error) {
	if privateDB != nil {
		return privateDB.PoolConfig(raw, database)
	}
	if !syntheticFixture {
		return nil, pgtest.ErrRun
	}
	return pgxpool.ParseConfig(raw)
}

func (h *Harness) connect(ctx context.Context) (*pgx.Conn, error) {
	if h.ownedDatabase != nil {
		return h.ownedDatabase.Connect(ctx)
	}
	return connectDatabase(ctx, h.dbURL, h.dbName)
}

func (h *Harness) poolConfig() (*pgxpool.Config, error) {
	if h.ownedDatabase != nil {
		return h.ownedDatabase.PoolConfig()
	}
	return poolConfig(h.dbURL, h.dbName)
}

// OpenPool creates a pool whose physical connections use the smoke connection policy.
func OpenPool(ctx context.Context, database string) (*pgxpool.Pool, error) {
	cfg, err := poolConfig(DBURL(database), database)
	if err != nil {
		return nil, err
	}
	return pgxpool.NewWithConfig(ctx, cfg)
}

// NewMockTime creates a clock using the smoke pool connection policy.
func NewMockTime(ctx context.Context, database string) (*pgmocktime.Mocker, error) {
	cfg, err := poolConfig(DBURL(database), database)
	if err != nil {
		return nil, err
	}
	return pgmocktime.NewWithConfig(ctx, cfg)
}

// Migrations connects each operation to the named database in the smoke cluster.
func Migrations(database string) migrate.Connector {
	return func(ctx context.Context) (*pgx.Conn, error) { return Connect(ctx, database) }
}

// OpenDB provides a checked database/sql connector to smoke tests that own
// their own database lifecycle, including the stand-alone migration smoke.
func OpenDB(database string) (*sql.DB, error) {
	return openDatabase(DBURL(database), database)
}

func openDatabase(raw, database string) (*sql.DB, error) {
	if privateDB == nil && syntheticFixture {
		return sql.Open("pgx", raw)
	}
	cfg, err := poolConfig(raw, database)
	if err != nil {
		return nil, err
	}
	return stdlib.OpenDB(*cfg.ConnConfig), nil
}

// LifecyclePool creates a separate application pool in this fixture. Tests
// exercising an expired shutdown own it through ShutdownDone and Run exit.
func (h *Harness) LifecyclePool(tracer pgx.QueryTracer) *app.ApplicationPool {
	h.t.Helper()
	cfg, err := h.poolConfig()
	requireDBNoError(h.t, err, "load lifecycle connection policy")
	if cfg.ConnConfig.Tracer != nil {
		h.t.Fatal("unexpected existing application tracer")
	}
	cfg.ConnConfig.Tracer = tracer
	cfg.ConnConfig.ConnectTimeout = testConnectBudget
	cfg.MaxConns = 5
	pool, err := app.NewApplicationPool(h.workContext(), cfg)
	requireDBNoError(h.t, err, "open lifecycle pool")
	return pool
}
