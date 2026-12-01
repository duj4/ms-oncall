package pgmocktime

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Mocker struct {
	db     *pgxpool.Pool
	dbName string

	schema string
}

// New creates a new Mocker capable of manipulating time in a postgres database.
func New(ctx context.Context, dbURL string) (*Mocker, error) {
	cfg, err := pgxpool.ParseConfig(dbURL)
	if err != nil {
		return nil, fmt.Errorf("configure database: %w", err)
	}
	return NewWithConfig(ctx, cfg)
}

// NewWithConfig creates a Mocker using a caller-admitted connection pool.
func NewWithConfig(ctx context.Context, cfg *pgxpool.Config) (*Mocker, error) {
	cfg = cfg.Copy()
	if cfg.ConnConfig.ConnectTimeout == 0 || cfg.ConnConfig.ConnectTimeout > 5*time.Second {
		cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	}
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to database: %w", err)
	}

	var dbName string
	err = db.QueryRow(ctx, `SELECT current_database()`).Scan(&dbName)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("select current time: %w", err)
	}

	return &Mocker{db: db, dbName: dbName, schema: "pgmocktime"}, nil
}

func (m *Mocker) exec(ctx context.Context, queryFormat string, args ...interface{}) error {
	query := fmt.Sprintf(queryFormat, args...)
	_, err := m.db.Exec(ctx, query)
	return err
}

func (m *Mocker) safeSchema() string {
	return pgx.Identifier{m.schema}.Sanitize()
}

func (m *Mocker) safeDB() string {
	return pgx.Identifier{m.dbName}.Sanitize()
}

// Inject instruments the database for the manipulation of time.
func (m *Mocker) Inject(ctx context.Context) error {
	var execErr error
	exec := func(query string, args ...interface{}) {
		if execErr == nil {
			execErr = m.exec(ctx, query, args...)
		}
	}
	exec(`create schema if not exists %s`, m.safeSchema())

	exec(`
	create unlogged table if not exists %s.flux_capacitor (
		ok BOOL PRIMARY KEY,
		ref_time TIMESTAMPTZ NOT NULL DEFAULT transaction_timestamp(),
		base_time TIMESTAMPTZ NOT NULL DEFAULT transaction_timestamp(),
		speed FLOAT NOT NULL DEFAULT 1.0,
		CHECK(ok)
	)`, m.safeSchema())

	exec(`insert into %s.flux_capacitor (ok) values (true) on conflict do nothing`, m.safeSchema())

	exec(`
	create or replace function %s.now()
	RETURNS timestamptz
	AS $$
		DECLARE
			_ref_time timestamptz;
			_base_time timestamptz;
			_speed FLOAT;
		BEGIN
			SELECT ref_time, base_time, speed INTO _ref_time, _base_time, _speed FROM %s.flux_capacitor;
			RETURN _base_time + (current_timestamp - _ref_time) * _speed;
		end;
	$$ language plpgsql;
	`,
		m.safeSchema(),
		m.safeSchema(),
	)

	exec(`alter database %s set search_path = "$user", public, %s, pg_catalog`, m.safeDB(), m.safeSchema())
	if execErr != nil {
		return fmt.Errorf("inject: %w", execErr)
	}

	// update all columns from `pg_catalog.now()` to `schema.now()`
	rows, err := m.db.Query(ctx, `select table_name, column_name from information_schema.columns where column_default = 'pg_catalog.now()' or column_default = 'now()'`)
	if err != nil {
		return fmt.Errorf("update columns: %w", err)
	}
	defer rows.Close()

	type col struct {
		table string
		name  string
	}
	var cols []col

	for rows.Next() {
		var c col
		if err := rows.Scan(&c.table, &c.name); err != nil {
			return fmt.Errorf("scan columns: %w", err)
		}
		cols = append(cols, c)
	}

	if err := rows.Err(); err != nil {
		return fmt.Errorf("read columns: %w", err)
	}
	for _, c := range cols {
		exec(`alter table %s alter column %s set default %s.now()`,
			pgx.Identifier{c.table}.Sanitize(),
			pgx.Identifier{c.name}.Sanitize(),
			m.safeSchema(),
		)
	}

	return execErr
}

// Remove removes instrumentation from the database.
func (m *Mocker) Remove(ctx context.Context) error {
	if err := m.exec(ctx, `alter database %s reset search_path`, m.safeDB()); err != nil {
		return err
	}
	return m.exec(ctx, `drop schema if exists %s cascade`, m.safeSchema())
}

// Close closes the database connection.
func (m *Mocker) Close() { m.db.Close() }

// AdvanceTime advances the time by the given duration.
func (m *Mocker) AdvanceTime(ctx context.Context, d time.Duration) error {
	return m.exec(ctx, `update %s.flux_capacitor set ref_time = current_timestamp, base_time = %s.now() + '%d hours'::interval + '%d milliseconds'::interval`, m.safeSchema(), m.safeSchema(), d/time.Hour, (d % time.Hour).Milliseconds())
}

// SetTime sets the database time to the given time.
func (m *Mocker) SetTime(ctx context.Context, t time.Time) error {
	return m.exec(ctx, `update %s.flux_capacitor set ref_time = current_timestamp, base_time = '%s'::timestamptz`, m.safeSchema(), t.Format(time.RFC3339Nano))
}

// SetSpeed sets the speed of time, 1.0 is the normal flow of time.
func (m *Mocker) SetSpeed(ctx context.Context, speed float64) error {
	return m.exec(ctx, `update %s.flux_capacitor set speed = %f, ref_time = current_timestamp, base_time = %s.now()`, m.safeSchema(), speed, m.safeSchema())
}

// Reset sets the time to the current real time and resumes the normal flow of time.
func (m *Mocker) Reset(ctx context.Context) error {
	return m.exec(ctx, `update %s.flux_capacitor set speed = 1.0, ref_time = current_timestamp, base_time = current_timestamp`, m.safeSchema())
}
