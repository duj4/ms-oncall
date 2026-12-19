package migrate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pkg/errors"
	"github.com/target/goalert/lock"
	"github.com/target/goalert/retry"
	"github.com/target/goalert/util/log"
	"github.com/target/goalert/util/sqlutil"
)

// LatestID will return the ID of the latest migration.
func LatestID() string {
	history := mustEmbeddedHistory()
	return history.latest().ID
}

// Names will return all migration names without the timestamps and extensions.
func Names() []string {
	history := mustEmbeddedHistory()
	names := make([]string, len(history.entries))
	for i, entry := range history.entries {
		names[i] = entry.Name
	}
	return names
}

// Connector opens a new dedicated migration session on each call. It must
// return a ready-to-use connection or an error. Migration owns and closes any
// successfully returned connection and retries temporary connection errors.
type Connector func(context.Context) (*pgx.Conn, error)

// ConnectURL constructs a dedicated session factory for the given database.
func ConnectURL(url string) Connector {
	return func(ctx context.Context) (*pgx.Conn, error) {
		return pgx.Connect(ctx, url)
	}
}

// VerifyIsLatest will verify the latest migration is the same as the latest available migration.
//
// This ensures the DB isn't newer than the currently running code.
func VerifyIsLatest(ctx context.Context, url string) error {
	return ConnectURL(url).VerifyIsLatest(ctx)
}

// VerifyIsLatest checks the latest migration using a dedicated session.
func (connect Connector) VerifyIsLatest(ctx context.Context) error {
	history, err := loadEmbeddedHistory()
	if err != nil {
		return err
	}
	conn, err := getConn(ctx, connect)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	if err := acquireLock(ctx, conn); err != nil {
		return err
	}

	resolved, err := loadAppliedHistory(ctx, conn, history)
	if err != nil {
		return fmt.Errorf("verify canonical migration history: %w", err)
	}
	appliedCount := resolvedAppliedCount(resolved)
	if appliedCount != len(history.entries) {
		dbLatest := ""
		if appliedCount > 0 {
			dbLatest = history.entries[appliedCount-1].ID
		}
		return errors.Errorf("latest migration in DB is '%s' but expected '%s'", dbLatest, history.latest().ID)
	}
	return nil
}

// VerifyAll will verify all migrations have already been applied.
func VerifyAll(ctx context.Context, url string) error {
	return ConnectURL(url).VerifyAll(ctx)
}

// VerifyAll checks that every migration has been applied.
func (connect Connector) VerifyAll(ctx context.Context) error {
	history, err := loadEmbeddedHistory()
	if err != nil {
		return err
	}
	conn, err := getConn(ctx, connect)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	if err := acquireLock(ctx, conn); err != nil {
		return err
	}

	resolved, err := loadAppliedHistory(ctx, conn, history)
	if err != nil {
		return fmt.Errorf("verify canonical migration history: %w", err)
	}
	if resolvedAppliedCount(resolved) == len(history.entries) {
		return nil
	}
	return errors.Errorf("latest migration '%s' has not been applied", history.latest().Name)
}

// ApplyAll advances to the tail. Each transactional migration commits separately.
func ApplyAll(ctx context.Context, url string) (int, error) {
	return ConnectURL(url).ApplyAll(ctx)
}

// ApplyAll advances a dedicated session to the latest canonical position.
func (connect Connector) ApplyAll(ctx context.Context) (int, error) {
	return connect.Up(ctx, "")
}

func getConn(ctx context.Context, connect Connector) (*pgx.Conn, error) {
	var conn *pgx.Conn
	err := retry.DoTemporaryError(func(int) error {
		var err error
		conn, err = connect(ctx)
		return err
	},
		retry.Limit(12),
		retry.FibBackoffContext(ctx, 100*time.Millisecond),
	)
	if ctx.Err() != nil {
		if conn != nil {
			_ = conn.Close(ctx)
		}
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}

	// Catalog comparisons use PostgreSQL's normal identifier quoting.
	// Normalize this dedicated session before inspecting or changing objects.
	_, err = conn.Exec(ctx, "set lock_timeout = 15000; set quote_all_identifiers = off")
	if err != nil {
		conn.Close(ctx)
		return nil, errors.Wrap(err, "configure migration session")
	}

	return conn, nil
}

func acquireLock(ctx context.Context, conn *pgx.Conn) error {
	// A blocking SELECT pg_advisory_lock holds a snapshot while it waits.
	// The owner may need that snapshot released for CREATE INDEX CONCURRENTLY.
	// Poll using short statements and hold the same session lock once acquired.
	retry := time.NewTicker(250 * time.Millisecond)
	defer retry.Stop()
	waiting := false
	for {
		if err := ctx.Err(); err != nil {
			return errors.Wrap(err, "get migration lock")
		}
		var acquired bool
		err := conn.QueryRow(ctx, "select pg_try_advisory_lock($1)", lock.GlobalMigrate).Scan(&acquired)
		if err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			return errors.Wrap(err, "get migration lock")
		}
		if acquired {
			return nil
		}
		if !waiting {
			log.Logf(ctx, "migration lock held by another session (will retry)")
			waiting = true
		}
		select {
		case <-ctx.Done():
			return errors.Wrap(ctx.Err(), "get migration lock")
		case <-retry.C:
		}
	}
}

func ensureMigrationTable(ctx context.Context, conn *pgx.Conn) error {
	_, err := conn.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS public.gorp_migrations (
			id text PRIMARY KEY,
			applied_at timestamp with time zone
		)
	`)
	if err != nil {
		return errors.Wrap(err, "ensure gorp_migrations table")
	}
	return nil
}

// Up will apply all migrations up to, and including, targetName.
// If targetName is empty, all available migrations are applied.
func Up(ctx context.Context, url, targetName string) (int, error) {
	return ConnectURL(url).Up(ctx, targetName)
}

var (
	ErrLowerTarget    = errors.New("migration target precedes the applied prefix")
	ErrUnknownTarget  = errors.New("unknown migration target")
	ErrInvalidHistory = errors.New("invalid migration history")
	ErrSchemaMismatch = errors.New("schema contradicts migration history")
)

// Only the immutable, fully parsed embedded catalog may supply executable SQL.
var embeddedPlan = sync.OnceValues(func() ([]migration, error) {
	history, err := loadEmbeddedHistory()
	if err != nil {
		return nil, err
	}
	return parseMigrations(history)
})

// ValidateTarget checks a forward request without connecting. Empty means tail.
func ValidateTarget(target string) error {
	_, err := targetIndex(target)
	return err
}

func targetIndex(target string) (int, error) {
	history, err := loadEmbeddedHistory()
	if err != nil {
		return 0, err
	}
	if target == "" {
		target = history.latest().Name
	}
	index, ok := history.indexByName(target)
	if !ok {
		return 0, ErrUnknownTarget
	}
	_, err = embeddedPlan()
	return index, err
}

// Up applies migrations on a dedicated session.
func (connect Connector) Up(ctx context.Context, targetName string) (int, error) {
	target, err := targetIndex(targetName)
	if err != nil {
		return 0, err
	}
	history := mustEmbeddedHistory()
	conn, err := getConn(ctx, connect)
	if err != nil {
		return 0, err
	}
	defer conn.Close(ctx)
	if err := acquireLock(ctx, conn); err != nil {
		return 0, err
	}
	resolved, err := loadAppliedHistory(ctx, conn, history)
	if err != nil {
		return 0, fmt.Errorf("validate canonical migration history before Up: %w", err)
	}
	applied := resolvedAppliedCount(resolved)
	switch {
	case target+1 < applied:
		return 0, ErrLowerTarget
	case target+1 == applied:
		return 0, ctx.Err()
	}
	migrations, err := embeddedPlan()
	if err != nil {
		return 0, err
	}
	return performMigrations(ctx, conn, history, planUpMigrations(migrations, applied, target))
}

func planUpMigrations(migrations []migration, appliedCount, targetIndex int) []migration {
	return migrations[appliedCount : targetIndex+1]
}

func readMigration(id string) ([]byte, error) {
	data, err := migrationFS.ReadFile("migrations/" + id)
	if err != nil {
		return nil, fmt.Errorf("read 'migrations/%s': %w", id, err)
	}
	return data, nil
}

// DumpMigrations writes the validated canonical migration files and history manifest.
func DumpMigrations(dest string) error {
	history, err := loadEmbeddedHistory()
	if err != nil {
		return err
	}
	for _, entry := range history.entries {
		fullPath := filepath.Join(dest, "migrations", entry.ID)
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
			return err
		}
		data, err := readMigration(entry.ID)
		if err != nil {
			return err
		}
		if err := os.WriteFile(fullPath, data, 0o644); err != nil {
			return errors.Wrapf(err, "write to %s", fullPath)
		}
	}
	manifestPath := filepath.Join(dest, "migration-history.json")
	if err := os.WriteFile(manifestPath, history.manifest, 0o644); err != nil {
		return errors.Wrapf(err, "write to %s", manifestPath)
	}
	return nil
}

const insertMigrationRecord = "insert into public.gorp_migrations (id, applied_at) values ($1, now())"

func (m migration) applyStatements(ctx context.Context, conn *pgx.Conn, history *canonicalHistory) error {
	// Position one is transactional. Initialize its ledger in that same transaction.
	if m.ID == history.entries[0].ID {
		if err := ensureMigrationTable(ctx, conn); err != nil {
			return err
		}
	}
	var position int
	if m.Up.disableTx {
		index, ok := history.indexByID(m.ID)
		if !ok {
			return errors.New("unknown nontransactional migration")
		}
		position = index + 1
		// A single Up can cross many boundaries. Recheck immediately before
		// historical statements which could replace committed objects.
		switch position {
		case 151, 152, 157, 158, 159, 160, 161, 164, 180:
			if err := checkNonTransactional(ctx, conn, position-1, position); err != nil {
				return err
			}
		}
	}
	for index, stmt := range m.Up.statements {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return errors.Wrapf(err, "statement #%d", index+1)
		}
		// An upgrade can start before the legacy objects even exist.
		// Revalidate after the first statement acquires both table locks.
		if m.Name == "retire-database-switchover" && index == 0 {
			if err := checkRetirement(ctx, conn, 322); err != nil {
				return err
			}
		}
	}
	if position == 215 || position == 216 {
		// Concurrent builds must run outside a transaction. The short table
		// locks block conflicting builds and drops, but not every index rename.
		// Use a fresh statement snapshot even if the session default is stricter.
		tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			return errors.Wrap(err, "begin index verification")
		}
		defer sqlutil.RollbackContext(ctx, "migrate: verify indexes", tx)
		lock := "LOCK TABLE public.schedule_on_call_users IN SHARE UPDATE EXCLUSIVE MODE"
		if position == 215 {
			lock = "LOCK TABLE public.alerts, public.escalation_policies, public.rotations, public.schedules, public.services, public.users IN SHARE UPDATE EXCLUSIVE MODE"
		}
		if _, err := tx.Exec(ctx, lock); err != nil {
			return errors.Wrap(err, "lock index targets")
		}
		if err := m.record(ctx, conn, history, position); err != nil {
			return err
		}
		// The ledger insert can wait after the first check. Roll it back if
		// a changed binding is now visible. External DDL must still be fenced
		// through commit, including after this last snapshot.
		if err := checkNonTransactional(ctx, conn, position, position); err != nil {
			return err
		}
		return errors.Wrap(tx.Commit(ctx), "commit index registration")
	}
	return m.record(ctx, conn, history, position)
}

func (m migration) record(ctx context.Context, conn *pgx.Conn, history *canonicalHistory, position int) error {
	if position != 0 {
		if err := checkNonTransactional(ctx, conn, position, position); err != nil {
			return err
		}
	}
	tag, err := conn.Exec(ctx, insertMigrationRecord, m.ID)
	if err != nil {
		return errors.Wrap(err, "update gorp_migrations")
	}
	if tag.RowsAffected() != 1 {
		return errors.New("migration record was not inserted")
	}
	return recordAppliedProvenance(ctx, conn, history, m.ID)
}

func (m migration) apply(ctx context.Context, conn *pgx.Conn, history *canonicalHistory) error {
	if m.Up.disableTx {
		return m.applyStatements(ctx, conn, history)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return errors.Wrap(err, "begin tx")
	}
	defer sqlutil.RollbackContext(ctx, "migrate: apply", tx)
	if err := m.applyStatements(ctx, conn, history); err != nil {
		return err
	}
	return errors.Wrap(tx.Commit(ctx), "commit")
}

func performMigrations(ctx context.Context, conn *pgx.Conn, history *canonicalHistory, migrations []migration) (int, error) {
	for index, m := range migrations {
		start := time.Now()
		if err := m.apply(ctx, conn, history); err != nil {
			return index, errors.Wrapf(err, "apply '%s'", m.Name)
		}
		log.Logf(ctx, "Applied UP migration '%s' in %s", m.Name, time.Since(start).Truncate(time.Millisecond))
	}
	return len(migrations), nil
}

func resolvedAppliedCount(resolved []resolvedCanonicalMigration) int {
	count := 0
	for _, entry := range resolved {
		if !entry.Applied {
			break
		}
		count++
	}
	return count
}
