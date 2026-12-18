package app

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/target/goalert/migrate"
)

// Keep every physical connection, including listeners that copy the
// connection config, on the same admitted logical database.
func guardConnections(cfg *pgx.ConnConfig) func(context.Context, *pgx.Conn) error {
	var mu sync.Mutex
	var id string
	check := func(ctx context.Context, c *pgconn.PgConn) error {
		current, err := migrate.CheckDatabase(ctx, c)
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		if id != "" && current != id {
			return errors.New("database identity changed")
		}
		id = current
		return nil
	}
	prior := cfg.AfterConnect
	cfg.AfterConnect = func(ctx context.Context, c *pgconn.PgConn) error {
		if prior != nil {
			if err := prior(ctx, c); err != nil {
				return err
			}
		}
		return check(ctx, c)
	}
	return func(ctx context.Context, c *pgx.Conn) error { return check(ctx, c.PgConn()) }
}

// ApplicationPool can only be initialized by NewApplicationPool. In
// particular, NewApp must never accept a pool with just a startup check.
type ApplicationPool struct{ *applicationPool }

type applicationPool = pgxpool.Pool

// NewApplicationPool checks new connections as well as each checkout.
// Preserve the caller's dial policy, physical target checks and tracer.
func NewApplicationPool(ctx context.Context, cfg *pgxpool.Config) (*ApplicationPool, error) {
	cfg = cfg.Copy()
	check := guardConnections(cfg.ConnConfig)
	prior := cfg.PrepareConn
	cfg.PrepareConn = func(ctx context.Context, c *pgx.Conn) (bool, error) {
		if err := check(ctx, c); err != nil {
			return false, err
		}
		if prior != nil {
			return prior(ctx, c)
		}
		return true, nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &ApplicationPool{pool}, nil
}

func openManagementDB(url string) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		return nil, errors.New("invalid database configuration")
	}
	return managementDB(cfg), nil
}

func managementDB(cfg *pgx.ConnConfig) *sql.DB {
	cfg = cfg.Copy()
	check := guardConnections(cfg)
	return stdlib.OpenDB(*cfg, stdlib.OptionResetSession(func(ctx context.Context, c *pgx.Conn) error {
		// database/sql ignores other reset errors. Discard the idle connection
		// and require any replacement to pass physical admission again.
		if err := check(ctx, c); err != nil {
			return driver.ErrBadConn
		}
		return nil
	}))
}
