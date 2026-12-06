package smoke

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	pgdump "github.com/target/goalert/devtools/pgdump-lite"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/migrate"
)

func TestHumanSessionLifecycleMigration(t *testing.T) {
	const sessionMigration = "human-session-lifecycle"
	const sessionMigrationID = "20261204120702-human-session-lifecycle.sql"
	database := pgtest.Require(t).NewDatabase(t, "session_migration_")
	ctx := t.Context()
	migrations := migrate.Connector(database.Connect)
	count, err := migrations.Up(ctx, "product-audit-v1")
	require.NoError(t, err)
	require.Equal(t, 310, count)

	conn, err := database.Connect(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close(context.Background())) })
	legacyID := uuid.New()
	legacyAuditID := uuid.Nil
	require.NoError(t, conn.QueryRow(ctx, `
		insert into auth_user_sessions (id, created_at, last_access_at)
		values ($1, now() - interval '10 days', now() - interval '2 hours')
		returning audit_resource_id
	`, legacyID).Scan(&legacyAuditID))

	// Establish that constraint/SQL failure leaves the pre-upgrade database
	// and its migration history intact.
	_, err = conn.Exec(ctx, `create function public.human_session_clock() returns timestamptz language sql as 'select now()'`)
	require.NoError(t, err)
	_, err = migrations.Up(ctx, sessionMigration)
	require.Error(t, err)
	var newColumns int
	require.NoError(t, conn.QueryRow(ctx, `select count(*) from information_schema.columns where table_name = 'auth_user_sessions' and column_name = 'credential_hash'`).Scan(&newColumns))
	require.Zero(t, newColumns)
	_, err = conn.Exec(ctx, `drop function public.human_session_clock()`)
	require.NoError(t, err)

	count, err = migrations.Up(ctx, sessionMigration)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.ErrorContains(t, migrations.VerifyAll(ctx), "has not been applied")

	var migratedAuditID uuid.UUID
	var migratedCutoff, created, lastAccess, deadline time.Time
	var hash, previous []byte
	var lastRotation *time.Time
	require.NoError(t, conn.QueryRow(ctx, `
		select audit_resource_id, legacy_session_cutoff, created_at, last_access_at,
			credential_hash, previous_credential_hash, last_rotated_at,
			public.human_session_deadline(created_at, last_access_at, last_rotated_at,
				legacy_session_cutoff, false, legacy_session_cutoff)
		from auth_user_sessions where id = $1
	`, legacyID).Scan(&migratedAuditID, &migratedCutoff, &created, &lastAccess, &hash, &previous, &lastRotation, &deadline))
	require.Equal(t, legacyAuditID, migratedAuditID)
	require.Nil(t, hash)
	require.Nil(t, previous)
	require.Nil(t, lastRotation)
	require.True(t, deadline.Equal(lastAccess.Add(168*time.Hour)))
	require.True(t, created.Before(migratedCutoff) && lastAccess.Before(migratedCutoff))

	_, err = conn.Exec(ctx, `insert into auth_user_sessions(id) values ($1)`, uuid.New())
	require.NoError(t, err)
	require.NoError(t, conn.QueryRow(ctx, `select count(*) from auth_user_sessions where legacy_session_cutoff is not null`).Scan(&newColumns))
	require.Equal(t, 1, newColumns)

	canonical := canonicalSchemaThrough(t, conn, sessionMigrationID)

	_, err = conn.Exec(ctx, `update auth_user_sessions set credential_hash = decode(repeat('ab',32), 'hex') where id = $1`, legacyID)
	require.NoError(t, err)
	_, err = migrations.Down(ctx, "product-audit-v1")
	require.ErrorContains(t, err, "human session state prevents safe schema downgrade")
	require.ErrorContains(t, migrations.VerifyAll(ctx), "has not been applied")
	_, err = conn.Exec(ctx, `update auth_user_sessions set credential_hash = null where id = $1`, legacyID)
	require.NoError(t, err)

	// A row inserted without a digest after Up (the old writer shape)
	// has no authenticated life under 311 and must not be opened by Down.
	oldWriterSession, owner := uuid.New(), uuid.New()
	_, err = conn.Exec(ctx, `insert into users(id,name,email,role) values($1,'Synthetic session owner','','user')`, owner)
	require.NoError(t, err)
	_, err = conn.Exec(ctx, `insert into auth_user_sessions(id,user_id) values($1,$2)`, oldWriterSession, owner)
	require.NoError(t, err)
	_, err = migrations.Down(ctx, "product-audit-v1")
	require.ErrorContains(t, err, "human session state prevents safe schema downgrade")
	require.ErrorContains(t, migrations.VerifyAll(ctx), "has not been applied")
	_, err = conn.Exec(ctx, `delete from auth_user_sessions where id = $1`, oldWriterSession)
	require.NoError(t, err)

	count, err = migrations.Down(ctx, "product-audit-v1")
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.NoError(t, conn.QueryRow(ctx, `select audit_resource_id from auth_user_sessions where id = $1`, legacyID).Scan(&migratedAuditID))
	require.Equal(t, legacyAuditID, migratedAuditID)
	count, err = migrations.Up(ctx, sessionMigration)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.True(t, bytes.Equal(canonical, canonicalSchemaThrough(t, conn, sessionMigrationID)))
	count, err = migrations.Up(ctx, "")
	require.NoError(t, err)
	require.Equal(t, len(migrate.Names())-311, count)
	require.NoError(t, migrations.VerifyAll(ctx))
	expected, err := os.ReadFile("../../migrate/schema.sql")
	require.NoError(t, err)
	require.True(t, bytes.Equal(expected, canonicalSchemaThrough(t, conn, "")), "PostgreSQL-generated canonical schema differs")
}

func canonicalSchemaThrough(t *testing.T, conn *pgx.Conn, through string) []byte {
	t.Helper()
	entries, err := os.ReadDir("../../migrate/migrations")
	require.NoError(t, err)
	var disk, data []string
	for _, entry := range entries {
		if through != "" && entry.Name() > through {
			continue
		}
		path := "migrate/migrations/" + entry.Name()
		raw, err := os.ReadFile("../../" + path)
		require.NoError(t, err)
		disk = append(disk, entry.Name()+"\n")
		data = append(data, fmt.Sprintf("%x  %s\n", sha256.Sum256(raw), path))
	}
	sort.Strings(disk)
	sort.Strings(data)
	rows, err := conn.Query(t.Context(), `select id from gorp_migrations order by id`)
	require.NoError(t, err)
	defer rows.Close()
	var applied []string
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		applied = append(applied, id+"\n")
	}
	require.NoError(t, rows.Err())
	require.Equal(t, disk, applied)
	schema, err := pgdump.DumpSchema(t.Context(), conn)
	require.NoError(t, err)
	return []byte(fmt.Sprintf("-- This file is auto-generated by \"make db-schema\"; DO NOT EDIT\n-- DATA=%x  -\n-- DISK=%x  -\n-- PSQL=%x  -\n--\n-- pgdump-lite database dump\n--\n\n%s",
		sha256.Sum256([]byte(strings.Join(data, ""))), sha256.Sum256([]byte(strings.Join(disk, ""))),
		sha256.Sum256([]byte(strings.Join(applied, ""))), schema.String()))
}
