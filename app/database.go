package app

import (
	"context"
	"database/sql"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/target/goalert/migrate"
)

// Standalone commands bypass application startup. Require a current schema
// once before running a command, without migrating or changing pool hooks.
func openManagementDB(ctx context.Context, url string) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		return nil, errors.New("invalid database configuration")
	}
	return currentSchemaDB(ctx, cfg)
}

func currentSchemaDB(ctx context.Context, cfg *pgx.ConnConfig) (*sql.DB, error) {
	verify := migrate.Connector(func(ctx context.Context) (*pgx.Conn, error) {
		return pgx.ConnectConfig(ctx, cfg)
	})
	if err := migrateStartup(ctx, true, verify); err != nil {
		return nil, err
	}
	return stdlib.OpenDB(*cfg), nil
}
