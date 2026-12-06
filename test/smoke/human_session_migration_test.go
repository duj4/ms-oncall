package smoke

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	pgdump "github.com/target/goalert/devtools/pgdump-lite"
	"github.com/target/goalert/test/smoke/harness"
	"github.com/target/goalert/util/sqlutil"
)

func TestHumanSessionLifecycleMigration(t *testing.T) {
	if !harness.Isolated() {
		t.Skip("requires the private pgtest runner")
	}
	ctx := t.Context()
	maintenance, err := harness.OpenDB("")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, maintenance.Close()) })

	name := "session_migration_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := sqlutil.QuoteID(name)
	_, err = maintenance.ExecContext(ctx, "CREATE DATABASE "+quoted)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := maintenance.ExecContext(ctx, "DROP DATABASE "+quoted)
		require.NoError(t, err)
	})

	migrations := harness.Migrations(name)
	count, err := migrations.Up(ctx, "product-audit-v1")
	require.NoError(t, err)
	require.Equal(t, 310, count)

	conn, err := harness.Connect(ctx, name)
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
	_, err = migrations.Up(ctx, "")
	require.Error(t, err)
	var newColumns int
	require.NoError(t, conn.QueryRow(ctx, `select count(*) from information_schema.columns where table_name = 'auth_user_sessions' and column_name = 'credential_hash'`).Scan(&newColumns))
	require.Zero(t, newColumns)
	_, err = conn.Exec(ctx, `drop function public.human_session_clock()`)
	require.NoError(t, err)

	count, err = migrations.Up(ctx, "")
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.NoError(t, migrations.VerifyAll(ctx))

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

	canonical := humanSessionCanonicalSchema(t, conn)
	if output := os.Getenv("HUMAN_SESSION_SCHEMA_OUT"); output != "" {
		require.True(t, filepath.IsAbs(output))
		f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		require.NoError(t, err)
		_, writeErr := f.Write(canonical)
		require.NoError(t, f.Close())
		require.NoError(t, writeErr)
	} else {
		expected, err := os.ReadFile("../../migrate/schema.sql")
		require.NoError(t, err)
		require.True(t, bytes.Equal(expected, canonical), "PostgreSQL-generated canonical schema differs")
	}
	_, err = conn.Exec(ctx, `update auth_user_sessions set credential_hash = decode(repeat('ab',32), 'hex') where id = $1`, legacyID)
	require.NoError(t, err)
	_, err = migrations.Down(ctx, "product-audit-v1")
	require.ErrorContains(t, err, "human session state prevents safe schema downgrade")
	require.NoError(t, migrations.VerifyAll(ctx))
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
	require.NoError(t, migrations.VerifyAll(ctx))
	_, err = conn.Exec(ctx, `delete from auth_user_sessions where id = $1`, oldWriterSession)
	require.NoError(t, err)

	count, err = migrations.Down(ctx, "product-audit-v1")
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.NoError(t, conn.QueryRow(ctx, `select audit_resource_id from auth_user_sessions where id = $1`, legacyID).Scan(&migratedAuditID))
	require.Equal(t, legacyAuditID, migratedAuditID)
	count, err = migrations.Up(ctx, "")
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.True(t, bytes.Equal(canonical, humanSessionCanonicalSchema(t, conn)))
}

func humanSessionCanonicalSchema(t *testing.T, conn *pgx.Conn) []byte {
	t.Helper()
	return canonicalSchemaThrough(t, conn, "")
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
