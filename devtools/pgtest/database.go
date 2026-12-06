package pgtest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
)

// Database is a database created and owned by a fixture in an admitted cluster.
// It retains the checked maintenance connection description and its exact name.
type Database struct {
	admission *Admission
	name      string
	oid       uint32
}

func (d *Database) Name() string { return d.name }

func (d *Database) PoolConfig() (*pgxpool.Config, error) {
	cfg, err := d.admission.PoolConfig(d.admission.id.URL(d.name), d.name)
	if err != nil {
		return nil, err
	}
	checkInstance := cfg.ConnConfig.AfterConnect
	cfg.ConnConfig.AfterConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := checkInstance(ctx, conn); err != nil {
			return err
		}
		result := conn.ExecParams(ctx, "SELECT oid::text FROM pg_catalog.pg_database WHERE datname=current_database()", nil, nil, nil, nil).Read()
		if result.Err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 || string(result.Rows[0][0]) != strconv.FormatUint(uint64(d.oid), 10) {
			return ErrTarget
		}
		return nil
	}
	return cfg, nil
}

func (d *Database) ConnConfig() (*pgx.ConnConfig, error) {
	cfg, err := d.PoolConfig()
	if err != nil {
		return nil, err
	}
	return cfg.ConnConfig, nil
}

func (d *Database) Connect(ctx context.Context) (*pgx.Conn, error) {
	cfg, err := d.ConnConfig()
	if err != nil {
		return nil, err
	}
	return pgx.ConnectConfig(ctx, cfg)
}

func (d *Database) OpenDB() (*sql.DB, error) {
	cfg, err := d.ConnConfig()
	if err != nil {
		return nil, err
	}
	return stdlib.OpenDB(*cfg), nil
}

func (d *Database) OpenPool(ctx context.Context) (*pgxpool.Pool, error) {
	cfg, err := d.PoolConfig()
	if err != nil {
		return nil, err
	}
	return pgxpool.NewWithConfig(ctx, cfg)
}

func (a *Admission) Maintenance(ctx context.Context) (*pgx.Conn, error) {
	return a.Connect(ctx, a.id.URL(a.id.Database), a.id.Database)
}

// NewDatabase registers cleanup immediately after creation, before the
// caller can run migrations or seed fixtures.
func (a *Admission) NewDatabase(t testing.TB, prefix string) *Database {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	name := prefix + strings.ReplaceAll(uuid.NewString(), "-", "")
	d, err := a.CreateDatabase(ctx, name)
	if err != nil {
		t.Fatal("allocate private PostgreSQL database:", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := d.Drop(ctx); err != nil {
			t.Errorf("drop private PostgreSQL database: %v", err)
		}
	})
	return d
}

// CreateDatabase returns an allocation after verifying its catalog identity.
// The caller owns Drop; use NewDatabase when test cleanup can manage it.
func (a *Admission) CreateDatabase(ctx context.Context, name string) (*Database, error) {
	if !roleName.MatchString(name) {
		return nil, ErrTarget
	}
	admin, err := a.Maintenance(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = admin.Close(context.Background()) }()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()+" TEMPLATE template0"); err != nil {
		return nil, err
	}
	d := &Database{admission: a, name: name}
	d.oid, err = d.catalogOID(ctx, admin)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func (d *Database) catalogOID(ctx context.Context, conn *pgx.Conn) (uint32, error) {
	var oid uint32
	var owned bool
	err := conn.QueryRow(ctx, "SELECT oid, pg_catalog.pg_get_userbyid(datdba)=session_user FROM pg_catalog.pg_database WHERE datname=$1", d.name).Scan(&oid, &owned)
	if err == nil && !owned {
		return 0, ErrTarget
	}
	return oid, err
}

// Drop checks the admitted maintenance session and proves that the named
// database still denotes this fixture's allocation. DROP waits for ordinary
// client shutdown and never terminates unverified sessions.
func (d *Database) Drop(ctx context.Context) error {
	if d.oid == 0 {
		return ErrTarget
	}
	admin, err := d.admission.Maintenance(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = admin.Close(context.Background()) }()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		oid, err := d.catalogOID(ctx, admin)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if oid != d.oid {
			return ErrTarget
		}
		_, err = admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{d.name}.Sanitize())
		if err == nil {
			return nil
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55006" {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for private database sessions: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}
