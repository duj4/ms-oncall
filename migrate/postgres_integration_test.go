package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/target/goalert/devtools/pgtest"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresInterruptedFreshInstallDeterministicProvenance(t *testing.T) {
	admission := postgresIntegration(t)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	interruptionPoints := []struct {
		name   string
		prefix int
	}{
		{name: "zero historical migrations", prefix: 0},
		{name: "middle historical prefix", prefix: history.provenanceFoundationIndex / 2},
		{name: "immediately before Foundation", prefix: history.provenanceFoundationIndex},
	}
	var uninterrupted []provenanceSemanticRecord
	for _, point := range interruptionPoints {
		t.Run(point.name, func(t *testing.T) {
			testDB := newPostgresTestDatabase(t, admission)
			if point.prefix > 0 {
				count, err := Connector(testDB.Connect).Up(ctx, history.entries[point.prefix-1].Name)
				if err != nil {
					t.Fatal(err)
				}
				if count != point.prefix {
					t.Fatalf("initial prefix applied %d migrations, want %d", count, point.prefix)
				}
			}
			assertProvenanceTableAbsent(t, ctx, testDB)

			count, err := Connector(testDB.Connect).Up(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			if count != len(history.entries)-point.prefix {
				t.Fatalf("resumed Up applied %d migrations, want %d", count, len(history.entries)-point.prefix)
			}
			got := assertDeterministicProvenanceState(t, ctx, testDB, history)
			if err := Connector(testDB.Connect).VerifyAll(ctx); err != nil {
				t.Fatal(err)
			}
			if err := Connector(testDB.Connect).VerifyIsLatest(ctx); err != nil {
				t.Fatal(err)
			}
			if uninterrupted == nil {
				uninterrupted = append([]provenanceSemanticRecord(nil), got...)
			} else if !slices.Equal(got, uninterrupted) {
				t.Fatal("immutable provenance semantics depend on fresh-install interruption point")
			}

			count, err = Connector(testDB.Connect).Up(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatalf("second complete Up applied %d migrations, want 0", count)
			}
		})
	}
}

func TestPostgresExistingPreFoundationDatabaseBootstrapsDeterministically(t *testing.T) {
	admission := postgresIntegration(t)
	testDB := newPostgresTestDatabase(t, admission)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}
	preLedgerCount := history.provenanceFoundationIndex

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	count, err := Connector(testDB.Connect).Up(ctx, history.entries[preLedgerCount-1].Name)
	if err != nil {
		t.Fatal(err)
	}
	if count != preLedgerCount {
		t.Fatalf("existing pre-Foundation schema setup applied %d migrations, want %d", count, preLedgerCount)
	}
	assertProvenanceTableAbsent(t, ctx, testDB)

	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	preLedgerAppliedAt := make(map[string]time.Time, preLedgerCount)
	for index, entry := range history.entries[:preLedgerCount] {
		appliedAt := time.Date(2020, time.January, 1, 0, 0, index, 0, time.UTC)
		preLedgerAppliedAt[entry.ID] = appliedAt
		if _, err := conn.Exec(ctx, `update gorp_migrations set applied_at = $2 where id = $1`, entry.ID, appliedAt); err != nil {
			conn.Close(ctx)
			t.Fatal(err)
		}
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}

	count, err = Connector(testDB.Connect).Up(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	wantContinuation := len(history.entries) - preLedgerCount
	if count != wantContinuation {
		t.Fatalf("existing-database continuation applied %d migrations, want %d", count, wantContinuation)
	}
	assertDeterministicProvenanceState(t, ctx, testDB, history)
	assertAppliedTimes(t, ctx, testDB, preLedgerAppliedAt)

	count, err = Connector(testDB.Connect).Up(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("second existing-database continuation applied %d migrations, want 0", count)
	}
}

func TestPostgresFoundationRollbackReapplyPreservesProvenance(t *testing.T) {
	admission := postgresIntegration(t)
	testDB := newPostgresTestDatabase(t, admission)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if _, err := Connector(testDB.Connect).Up(ctx, ""); err != nil {
		t.Fatal(err)
	}
	before := assertDeterministicProvenanceState(t, ctx, testDB, history)
	historicalAppliedAt := readAppliedTimes(t, ctx, testDB, history.entries[:history.provenanceFoundationIndex])

	target := history.entries[history.provenanceFoundationIndex-1].Name
	count, err := Connector(testDB.Connect).Down(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	wantRollback := len(history.entries) - history.provenanceFoundationIndex
	if count != wantRollback {
		t.Fatalf("Foundation-plus-tail rollback count = %d, want %d", count, wantRollback)
	}
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var hasProvenance bool
	if err := conn.QueryRow(ctx, `select to_regclass(current_schema() || '.ms_oncall_migration_provenance') is not null`).Scan(&hasProvenance); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if hasProvenance {
		conn.Close(ctx)
		t.Fatal("provenance table still exists after foundation rollback")
	}
	var appliedCount int
	if err := conn.QueryRow(ctx, `select count(*) from gorp_migrations`).Scan(&appliedCount); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if appliedCount != history.provenanceFoundationIndex {
		conn.Close(ctx)
		t.Fatalf("gorp_migrations count after rollback = %d, want %d", appliedCount, history.provenanceFoundationIndex)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}

	count, err = Connector(testDB.Connect).Up(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if count != wantRollback {
		t.Fatalf("Foundation-plus-tail reapplication count = %d, want %d", count, wantRollback)
	}
	after := assertDeterministicProvenanceState(t, ctx, testDB, history)
	if !slices.Equal(after, before) {
		t.Fatal("Foundation rollback/reapply changed immutable provenance semantics")
	}
	assertAppliedTimes(t, ctx, testDB, historicalAppliedAt)
}

func TestPostgresFoundationInterruptionRollsBackAtomically(t *testing.T) {
	admission := postgresIntegration(t)
	testDB := newPostgresTestDatabase(t, admission)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := parseMigrations(history)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	count, err := Connector(testDB.Connect).Up(ctx, history.entries[history.provenanceFoundationIndex-1].Name)
	if err != nil {
		t.Fatal(err)
	}
	if count != history.provenanceFoundationIndex {
		t.Fatalf("pre-Foundation Up applied %d migrations, want %d", count, history.provenanceFoundationIndex)
	}

	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Begin(ctx); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	foundation := migrations[history.provenanceFoundationIndex]
	for _, stmt := range foundation.Up.statements {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			conn.Close(ctx)
			t.Fatal(err)
		}
	}
	if _, err := conn.Exec(ctx, insertMigrationRecord, foundation.ID); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	applied, err := readAppliedMigrationRecords(ctx, conn)
	if err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	_, appliedByID, err := validateAppliedPrefix(history, applied)
	if err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	partialCount := history.provenanceFoundationIndex / 2
	for index := 0; index < partialCount; index++ {
		origin, err := expectedRecordOrigin(history, index)
		if err != nil {
			conn.Close(ctx)
			t.Fatal(err)
		}
		entry := history.entries[index]
		if err := insertAppliedProvenance(ctx, conn, entry, appliedByID[entry.ID].AppliedAt, origin); err != nil {
			conn.Close(ctx)
			t.Fatal(err)
		}
	}
	// Closing the connection with the transaction open models a process/connection
	// interruption after Foundation DDL and a partial ledger bootstrap but before commit.
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}

	assertProvenanceTableAbsent(t, ctx, testDB)
	conn, err = testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var appliedCount int
	if err := conn.QueryRow(ctx, `select count(*) from gorp_migrations`).Scan(&appliedCount); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if appliedCount != history.provenanceFoundationIndex {
		t.Fatalf("applied count after interrupted Foundation = %d, want %d", appliedCount, history.provenanceFoundationIndex)
	}

	count, err = Connector(testDB.Connect).Up(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	wantRecovery := len(history.entries) - history.provenanceFoundationIndex
	if count != wantRecovery {
		t.Fatalf("Foundation recovery plus canonical tail applied %d migrations, want %d", count, wantRecovery)
	}
	assertDeterministicProvenanceState(t, ctx, testDB, history)
}

func TestPostgresUnsupportedPartialLedgerFailsClosed(t *testing.T) {
	admission := postgresIntegration(t)
	testDB := newPostgresTestDatabase(t, admission)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := parseMigrations(history)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if _, err := Connector(testDB.Connect).Up(ctx, history.entries[history.provenanceFoundationIndex-1].Name); err != nil {
		t.Fatal(err)
	}
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foundation := migrations[history.provenanceFoundationIndex]
	for _, stmt := range foundation.Up.statements {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			conn.Close(ctx)
			t.Fatal(err)
		}
	}
	var appliedAt sql.NullTime
	first := history.entries[0]
	if err := conn.QueryRow(ctx, `select applied_at from gorp_migrations where id = $1`, first.ID).Scan(&appliedAt); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := insertAppliedProvenance(ctx, conn, first, appliedAt, recordOriginPreLedgerBootstrap); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}

	_, err = Connector(testDB.Connect).Up(ctx, "")
	if err == nil || !strings.Contains(err.Error(), "provenance table exists before canonical migration") {
		t.Fatalf("Up error = %v, want fail-closed partial-ledger error", err)
	}
}

func TestPostgresProvenanceOriginAndLedgerCorruptionFailClosed(t *testing.T) {
	admission := postgresIntegration(t)
	testDB := newPostgresTestDatabase(t, admission)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if _, err := Connector(testDB.Connect).Up(ctx, ""); err != nil {
		t.Fatal(err)
	}
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	upstreamSourceBinding := history.entries[0].SourceBinding
	msOnCallSourceBinding := history.entries[history.provenanceFoundationIndex].SourceBinding

	tests := []struct {
		name    string
		mutate  func(context.Context, *pgx.Conn) error
		wantErr string
	}{
		{
			name: "pre-ledger origin changed to canonical execution",
			mutate: func(ctx context.Context, conn *pgx.Conn) error {
				_, err := conn.Exec(ctx, `update ms_oncall_migration_provenance set record_origin = $1 where migration_id = $2`, recordOriginCanonical, history.entries[0].ID)
				return err
			},
			wantErr: "field record_origin",
		},
		{
			name: "Foundation origin changed to pre-ledger bootstrap",
			mutate: func(ctx context.Context, conn *pgx.Conn) error {
				_, err := conn.Exec(ctx, `update ms_oncall_migration_provenance set record_origin = $1 where migration_id = $2`, recordOriginPreLedgerBootstrap, history.entries[history.provenanceFoundationIndex].ID)
				return err
			},
			wantErr: "field record_origin",
		},
		{
			name: "invalid origin enum",
			mutate: func(ctx context.Context, conn *pgx.Conn) error {
				if _, err := conn.Exec(ctx, `alter table ms_oncall_migration_provenance drop constraint ms_oncall_migration_provenance_record_origin_check`); err != nil {
					return err
				}
				_, err := conn.Exec(ctx, `update ms_oncall_migration_provenance set record_origin = 'UNKNOWN' where migration_id = $1`, history.entries[0].ID)
				return err
			},
			wantErr: "field record_origin",
		},
		{
			name: "upstream provenance paired with MS OnCall source",
			mutate: func(ctx context.Context, conn *pgx.Conn) error {
				_, err := conn.Exec(ctx, `update ms_oncall_migration_provenance set source_binding = $1 where migration_id = $2`, msOnCallSourceBinding, history.entries[0].ID)
				return err
			},
			wantErr: "incompatible provenance/source kind pairing",
		},
		{
			name: "MS OnCall provenance paired with upstream source",
			mutate: func(ctx context.Context, conn *pgx.Conn) error {
				_, err := conn.Exec(ctx, `update ms_oncall_migration_provenance set source_binding = $1 where migration_id = $2`, upstreamSourceBinding, history.entries[history.provenanceFoundationIndex].ID)
				return err
			},
			wantErr: "incompatible provenance/source kind pairing",
		},
		{
			name: "partial ledger",
			mutate: func(ctx context.Context, conn *pgx.Conn) error {
				_, err := conn.Exec(ctx, `truncate ms_oncall_migration_provenance`)
				return err
			},
			wantErr: "provenance count",
		},
		{
			name: "Foundation provenance missing",
			mutate: func(ctx context.Context, conn *pgx.Conn) error {
				_, err := conn.Exec(ctx, `
					delete from ms_oncall_migration_provenance
					where canonical_position >= $1
				`, history.entries[history.provenanceFoundationIndex].Position)
				return err
			},
			wantErr: "provenance count",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if mutationErr := test.mutate(ctx, conn); mutationErr != nil {
				if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
					t.Fatalf("mutate provenance: %v; roll back mutation: %v", mutationErr, rollbackErr)
				}
				t.Fatal(mutationErr)
			}
			_, err = loadAppliedHistory(ctx, conn, history)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
					t.Fatalf("unexpected validation result %v; roll back mutation: %v", err, rollbackErr)
				}
				t.Fatalf("loadAppliedHistory error = %v, want containing %q", err, test.wantErr)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := loadAppliedHistory(ctx, conn, history); err != nil {
				t.Fatalf("valid provenance did not recover after rollback: %v", err)
			}
		})
	}

	if _, err := conn.Exec(ctx, `drop table ms_oncall_migration_provenance`); err != nil {
		t.Fatal(err)
	}
	if err := Connector(testDB.Connect).VerifyAll(ctx); err == nil || !strings.Contains(err.Error(), "provenance table is missing") {
		t.Fatalf("VerifyAll error = %v, want missing-ledger failure", err)
	}
}

func TestPostgresFutureBundleOriginIntegrityFailsClosed(t *testing.T) {
	admission := postgresIntegration(t)
	testDB := newPostgresTestDatabase(t, admission)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if _, err := Connector(testDB.Connect).Up(ctx, ""); err != nil {
		t.Fatal(err)
	}

	futureHistory := &canonicalHistory{
		entries:                   append([]canonicalMigration(nil), history.entries...),
		byID:                      make(map[string]int, len(history.byID)+1),
		byName:                    make(map[string]int, len(history.byName)+1),
		provenanceFoundationIndex: history.provenanceFoundationIndex,
		manifest:                  append([]byte(nil), history.manifest...),
	}
	for id, index := range history.byID {
		futureHistory.byID[id] = index
	}
	for name, index := range history.byName {
		futureHistory.byName[name] = index
	}
	predecessor := history.latest()
	futureID := "20990101000000-ms-oncall-future-origin-integrity.sql"
	futureName, err := migrationNameFromID(futureID)
	if err != nil {
		t.Fatal(err)
	}
	futureSourceBinding := mustTestSourceBinding(t, historySourceSpec{
		Kind:                    sourceKindMSOnCallBase,
		Repository:              "https://example.invalid/ms-oncall",
		Checkpoint:              "future-origin-integrity-test",
		BaseCommit:              strings.Repeat("1", 40),
		BaseTree:                strings.Repeat("2", 40),
		AuthorizationRepository: "https://example.invalid/ms-oncall-project",
		AuthorizationCommit:     strings.Repeat("3", 40),
		AuthorizationTree:       strings.Repeat("4", 40),
	})
	future := canonicalMigration{
		Position:           predecessor.Position + 1,
		ID:                 futureID,
		Name:               futureName,
		Provenance:         provenanceMSOnCall,
		OriginalID:         futureID,
		SHA256:             strings.Repeat("a", 64),
		SourceBinding:      futureSourceBinding,
		BundleID:           "ms-oncall-test-future-origin-integrity",
		PredecessorID:      predecessor.ID,
		DependencyEvidence: fmt.Sprintf("BUNDLE_DEPENDENCY|bundle=%s|id=%s|sha256=%s|evidence=TEST_FUTURE_APPEND", predecessor.BundleID, predecessor.ID, predecessor.SHA256),
		AdaptationEvidence: "NOT_APPLICABLE_TEST_FUTURE_ORIGIN_INTEGRITY",
	}
	futureHistory.byID[future.ID] = len(futureHistory.entries)
	futureHistory.byName[future.Name] = len(futureHistory.entries)
	futureHistory.entries = append(futureHistory.entries, future)

	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, insertMigrationRecord, future.ID); err != nil {
		t.Fatal(err)
	}
	var appliedAt sql.NullTime
	if err := conn.QueryRow(ctx, `select applied_at from gorp_migrations where id = $1`, future.ID).Scan(&appliedAt); err != nil {
		t.Fatal(err)
	}
	if err := insertAppliedProvenance(ctx, conn, future, appliedAt, recordOriginCanonical); err != nil {
		t.Fatal(err)
	}
	resolved, err := loadAppliedHistory(ctx, conn, futureHistory)
	if err != nil {
		t.Fatal(err)
	}
	if got := resolvedAppliedCount(resolved); got != len(futureHistory.entries) {
		t.Fatalf("resolved future-bundle applied count = %d, want %d", got, len(futureHistory.entries))
	}

	if _, err := conn.Exec(ctx, `update ms_oncall_migration_provenance set record_origin = $1 where migration_id = $2`, recordOriginPreLedgerBootstrap, future.ID); err != nil {
		t.Fatal(err)
	}
	_, err = loadAppliedHistory(ctx, conn, futureHistory)
	if err == nil || !strings.Contains(err.Error(), "field record_origin") || !strings.Contains(err.Error(), "expected CANONICAL_EXECUTION") {
		t.Fatalf("loadAppliedHistory future-bundle error = %v, want canonical-origin mismatch", err)
	}
}

func TestPostgresDownRejectsDivergentHistory(t *testing.T) {
	admission := postgresIntegration(t)
	testDB := newPostgresTestDatabase(t, admission)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureMigrationTable(ctx, conn); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	for _, index := range []int{0, 2} {
		if _, err := conn.Exec(ctx, `insert into gorp_migrations (id, applied_at) values ($1, now())`, history.entries[index].ID); err != nil {
			conn.Close(ctx)
			t.Fatal(err)
		}
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}

	_, err = Connector(testDB.Connect).Down(ctx, history.entries[0].Name)
	if err == nil || !strings.Contains(err.Error(), "history has a gap") {
		t.Fatalf("Down error = %v, want canonical history gap", err)
	}
}

func TestPostgresOrganizationPersistenceFreshAndFoundationUpgrade(t *testing.T) {
	admission := postgresIntegration(t)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}
	foundation := history.entries[history.provenanceFoundationIndex]
	organizationFoundation := history.entries[276-1]
	if organizationFoundation.Position != 276 || organizationFoundation.ID != "20260901100808-ms-oncall-organization-persistence.sql" {
		t.Fatalf("unexpected Organization persistence entry: %#v", organizationFoundation)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	freshDB := newPostgresTestDatabase(t, admission)
	if count, err := Connector(freshDB.Connect).Up(ctx, ""); err != nil {
		t.Fatal(err)
	} else if count != len(history.entries) {
		t.Fatalf("fresh install applied %d migrations, want %d", count, len(history.entries))
	}
	freshDefault := readDefaultOrganizationIdentity(t, ctx, freshDB)
	assertOrganizationPersistenceProvenance(t, ctx, freshDB, organizationFoundation)

	upgradeDB := newPostgresTestDatabase(t, admission)
	if count, err := Connector(upgradeDB.Connect).Up(ctx, foundation.Name); err != nil {
		t.Fatal(err)
	} else if count != history.provenanceFoundationIndex+1 {
		t.Fatalf("Foundation-only setup applied %d migrations, want %d", count, history.provenanceFoundationIndex+1)
	}
	assertOrganizationTablesAbsent(t, ctx, upgradeDB)
	if count, err := Connector(upgradeDB.Connect).Up(ctx, ""); err != nil {
		t.Fatal(err)
	} else if count != len(history.entries)-history.provenanceFoundationIndex-1 {
		t.Fatalf("Foundation-only upgrade applied %d migrations, want %d", count, len(history.entries)-history.provenanceFoundationIndex-1)
	}
	upgradeDefault := readDefaultOrganizationIdentity(t, ctx, upgradeDB)
	assertOrganizationPersistenceProvenance(t, ctx, upgradeDB, organizationFoundation)

	if freshDefault != upgradeDefault {
		t.Fatalf("fresh and Foundation upgrade produced different Default identity: fresh=%#v upgrade=%#v", freshDefault, upgradeDefault)
	}
	if freshDefault.ID != "296e2656-7221-53fe-bd0a-832d24ccfd03" ||
		freshDefault.CanonicalName != "ms-oncall.default" ||
		freshDefault.Classification != "DEFAULT" || freshDefault.DisplayName != "Default Organization" {
		t.Fatalf("unexpected deterministic Default identity: %#v", freshDefault)
	}
}

func TestPostgresOrganizationPersistenceRollbackReapply(t *testing.T) {
	admission := postgresIntegration(t)
	testDB := newPostgresTestDatabase(t, admission)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}
	foundation := history.entries[history.provenanceFoundationIndex]
	organizationFoundation := history.entries[276-1]
	latest := history.latest()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if _, err := Connector(testDB.Connect).Up(ctx, ""); err != nil {
		t.Fatal(err)
	}
	before := readDefaultOrganizationIdentity(t, ctx, testDB)
	if count, err := Connector(testDB.Connect).Down(ctx, foundation.Name); err != nil {
		t.Fatal(err)
	} else if count != len(history.entries)-history.provenanceFoundationIndex-1 {
		t.Fatalf("Organization persistence rollback count = %d, want %d", count, len(history.entries)-history.provenanceFoundationIndex-1)
	}
	assertOrganizationTablesAbsent(t, ctx, testDB)

	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var latestMigrationCount, latestProvenanceCount int
	if err := conn.QueryRow(ctx, `select count(*) from gorp_migrations where id = $1`, latest.ID).Scan(&latestMigrationCount); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `select count(*) from ms_oncall_migration_provenance where migration_id = $1`, latest.ID).Scan(&latestProvenanceCount); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if latestMigrationCount != 0 || latestProvenanceCount != 0 {
		t.Fatalf("rollback left migration/provenance rows: %d/%d", latestMigrationCount, latestProvenanceCount)
	}

	if count, err := Connector(testDB.Connect).Up(ctx, ""); err != nil {
		t.Fatal(err)
	} else if count != len(history.entries)-history.provenanceFoundationIndex-1 {
		t.Fatalf("Organization persistence reapply count = %d, want %d", count, len(history.entries)-history.provenanceFoundationIndex-1)
	}
	after := readDefaultOrganizationIdentity(t, ctx, testDB)
	if after != before {
		t.Fatalf("Organization persistence rollback/reapply changed Default identity: before=%#v after=%#v", before, after)
	}
	assertOrganizationPersistenceProvenance(t, ctx, testDB, organizationFoundation)
}

func TestPostgresOrganizationPersistenceRejectsPartialSchema(t *testing.T) {
	admission := postgresIntegration(t)
	testDB := newPostgresTestDatabase(t, admission)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}
	foundation := history.entries[history.provenanceFoundationIndex]
	organizationFoundation := history.entries[276-1]

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if _, err := Connector(testDB.Connect).Up(ctx, foundation.Name); err != nil {
		t.Fatal(err)
	}
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `create table organizations (partial_state_marker text not null)`); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `insert into organizations (partial_state_marker) values ('preserve-me')`); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := Connector(testDB.Connect).Up(ctx, ""); err == nil || !strings.Contains(err.Error(), `relation "organizations" already exists`) {
		t.Fatalf("partial-schema Up error = %v, want fail-closed existing-relation error", err)
	}
	conn, err = testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var marker string
	if err := conn.QueryRow(ctx, `select partial_state_marker from organizations`).Scan(&marker); err != nil {
		t.Fatal(err)
	}
	if marker != "preserve-me" {
		t.Fatalf("partial state was rewritten to %q", marker)
	}
	var migrationCount, provenanceCount int
	if err := conn.QueryRow(ctx, `select count(*) from gorp_migrations where id = $1`, organizationFoundation.ID).Scan(&migrationCount); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `select count(*) from ms_oncall_migration_provenance where migration_id = $1`, organizationFoundation.ID).Scan(&provenanceCount); err != nil {
		t.Fatal(err)
	}
	if migrationCount != 0 || provenanceCount != 0 {
		t.Fatalf("failed partial-schema migration recorded execution/provenance: %d/%d", migrationCount, provenanceCount)
	}
	var classificationTypeExists bool
	if err := conn.QueryRow(ctx, `select to_regtype('ms_oncall_organization_classification') is not null`).Scan(&classificationTypeExists); err != nil {
		t.Fatal(err)
	}
	if classificationTypeExists {
		t.Fatal("failed partial-schema migration left its enum type behind")
	}
}

func TestPostgresUserOrganizationAssignmentFreshUpgradeRollbackReapply(t *testing.T) {
	admission := postgresIntegration(t)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}
	organizationFoundation := history.entries[276-1]
	assignmentFoundation := history.entries[277-1]
	if organizationFoundation.Position != 276 ||
		organizationFoundation.ID != "20260901100808-ms-oncall-organization-persistence.sql" ||
		assignmentFoundation.Position != 277 ||
		assignmentFoundation.ID != "20260901220323-ms-oncall-user-organization-assignment-persistence.sql" {
		t.Fatalf("unexpected assignment migration boundary: predecessor=%#v assignment=%#v", organizationFoundation, assignmentFoundation)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	freshDB := newPostgresTestDatabase(t, admission)
	if count, err := Connector(freshDB.Connect).Up(ctx, ""); err != nil {
		t.Fatal(err)
	} else if count != len(history.entries) {
		t.Fatalf("fresh install applied %d migrations, want %d", count, len(history.entries))
	}
	assertUserOrganizationAssignmentTable(t, ctx, freshDB, true, 0)
	assertAssignmentPersistenceProvenance(t, ctx, freshDB, assignmentFoundation)

	upgradeDB := newPostgresTestDatabase(t, admission)
	if count, err := Connector(upgradeDB.Connect).Up(ctx, organizationFoundation.Name); err != nil {
		t.Fatal(err)
	} else if count != int(organizationFoundation.Position) {
		t.Fatalf("position-276 setup applied %d migrations, want %d", count, organizationFoundation.Position)
	}
	assertUserOrganizationAssignmentTable(t, ctx, upgradeDB, false, 0)

	conn, err := upgradeDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	existingUserID := uuid.New()
	if _, err := conn.Exec(ctx, `
		INSERT INTO public.users (id, name, email)
		VALUES ($1, 'Existing User', 'existing-user@example.invalid')
	`, existingUserID); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}

	if count, err := Connector(upgradeDB.Connect).Up(ctx, assignmentFoundation.Name); err != nil {
		t.Fatal(err)
	} else if count != 1 {
		t.Fatalf("position-276 upgrade applied %d migrations, want 1", count)
	}
	assertUserOrganizationAssignmentTable(t, ctx, upgradeDB, true, 0)
	assertAssignmentPersistenceProvenance(t, ctx, upgradeDB, assignmentFoundation)

	conn, err = upgradeDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var existingUserCount int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.users WHERE id = $1`, existingUserID).Scan(&existingUserCount); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if existingUserCount != 1 {
		t.Fatalf("position-276 upgrade changed existing User count to %d", existingUserCount)
	}

	if count, err := Connector(upgradeDB.Connect).Down(ctx, organizationFoundation.Name); err != nil {
		t.Fatal(err)
	} else if count != 1 {
		t.Fatalf("assignment rollback count = %d, want 1", count)
	}
	assertUserOrganizationAssignmentTable(t, ctx, upgradeDB, false, 0)

	conn, err = upgradeDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var migrationCount, provenanceCount int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.gorp_migrations WHERE id = $1`, assignmentFoundation.ID).Scan(&migrationCount); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.ms_oncall_migration_provenance WHERE migration_id = $1`, assignmentFoundation.ID).Scan(&provenanceCount); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if migrationCount != 0 || provenanceCount != 0 {
		t.Fatalf("assignment rollback left migration/provenance rows: %d/%d", migrationCount, provenanceCount)
	}

	if count, err := Connector(upgradeDB.Connect).Up(ctx, assignmentFoundation.Name); err != nil {
		t.Fatal(err)
	} else if count != 1 {
		t.Fatalf("assignment reapply count = %d, want 1", count)
	}
	assertUserOrganizationAssignmentTable(t, ctx, upgradeDB, true, 0)
	assertAssignmentPersistenceProvenance(t, ctx, upgradeDB, assignmentFoundation)
}

func TestPostgresGenerationRetirementFreshUpgradeRollbackReapply(t *testing.T) {
	admission := postgresIntegration(t)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}
	position278 := history.entries[278-1]
	position279 := history.entries[279-1]
	if position278.Position != 278 ||
		position278.ID != "20260903184951-ms-oncall-human-security-generation-persistence.sql" ||
		position279.Position != 279 ||
		position279.ID != "20260905230921-ms-oncall-session-generation-binding-human-security-generation-retirement-cleanup-v1.sql" {
		t.Fatalf("unexpected generation retirement migration boundary: position278=%#v position279=%#v", position278, position279)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	freshDB := newPostgresTestDatabase(t, admission)
	if count, err := Connector(freshDB.Connect).Up(ctx, ""); err != nil {
		t.Fatal(err)
	} else if count != len(history.entries) {
		t.Fatalf("fresh install applied %d migrations, want %d", count, len(history.entries))
	}
	assertHumanSecurityGenerationCapability(t, ctx, freshDB, false, 0)
	assertHumanSecurityGenerationPersistenceProvenance(t, ctx, freshDB, position278)
	assertGenerationRetirementProvenance(t, ctx, freshDB, position279)
	assertRetainedOrganizationAssignmentObjects(t, ctx, freshDB)

	upgradeDB := newPostgresTestDatabase(t, admission)
	if count, err := Connector(upgradeDB.Connect).Up(ctx, position278.Name); err != nil {
		t.Fatal(err)
	} else if count != int(position278.Position) {
		t.Fatalf("position-278 setup applied %d migrations, want %d", count, position278.Position)
	}
	assertHumanSecurityGenerationCapability(t, ctx, upgradeDB, true, 0)
	assertHumanSecurityGenerationPersistenceProvenance(t, ctx, upgradeDB, position278)
	assertRetainedOrganizationAssignmentObjects(t, ctx, upgradeDB)

	conn, err := upgradeDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	existingUserID := uuid.New()
	if _, err := conn.Exec(ctx, `
		INSERT INTO public.users (id, name, email)
		VALUES ($1, 'Position 278 Existing User', '')
	`, existingUserID); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `
		INSERT INTO public.user_human_security_generations (user_id)
		VALUES ($1)
	`, existingUserID); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	assertHumanSecurityGenerationCapability(t, ctx, upgradeDB, true, 1)

	if count, err := Connector(upgradeDB.Connect).Up(ctx, position279.Name); err != nil {
		t.Fatal(err)
	} else if count != 1 {
		t.Fatalf("position-278 to position-279 upgrade applied %d migrations, want 1", count)
	}
	assertHumanSecurityGenerationCapability(t, ctx, upgradeDB, false, 0)
	assertHumanSecurityGenerationPersistenceProvenance(t, ctx, upgradeDB, position278)
	assertGenerationRetirementProvenance(t, ctx, upgradeDB, position279)
	assertRetainedOrganizationAssignmentObjects(t, ctx, upgradeDB)

	if count, err := Connector(upgradeDB.Connect).Down(ctx, position278.Name); err != nil {
		t.Fatal(err)
	} else if count != 1 {
		t.Fatalf("position-279 rollback count = %d, want 1", count)
	}
	assertHumanSecurityGenerationCapability(t, ctx, upgradeDB, true, 0)
	assertHumanSecurityGenerationPersistenceProvenance(t, ctx, upgradeDB, position278)
	assertGenerationRetirementProvenanceAbsent(t, ctx, upgradeDB, position279)
	assertRetainedOrganizationAssignmentObjects(t, ctx, upgradeDB)
	assertRestoredHumanSecurityGenerationBehavior(t, ctx, upgradeDB)

	if count, err := Connector(upgradeDB.Connect).Up(ctx, position279.Name); err != nil {
		t.Fatal(err)
	} else if count != 1 {
		t.Fatalf("position-279 reapply count = %d, want 1", count)
	}
	assertHumanSecurityGenerationCapability(t, ctx, upgradeDB, false, 0)
	assertHumanSecurityGenerationPersistenceProvenance(t, ctx, upgradeDB, position278)
	assertGenerationRetirementProvenance(t, ctx, upgradeDB, position279)
	assertRetainedOrganizationAssignmentObjects(t, ctx, upgradeDB)
}

func TestPostgresActiveFoundationReconciliationSafeRollbackAndPopulatedRefusal(t *testing.T) {
	admission := postgresIntegration(t)
	history, err := loadEmbeddedHistory()
	if err != nil {
		t.Fatal(err)
	}
	position279 := history.entries[279-1]
	position280 := history.entries[280-1]
	if position279.Position != 279 || position280.Position != 280 ||
		position280.ID != "20260907222039-ms-oncall-active-foundation-reconciliation-v1.sql" {
		t.Fatalf("unexpected active reconciliation boundary: position279=%#v position280=%#v", position279, position280)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	freshDB := newPostgresTestDatabase(t, admission)
	if count, err := Connector(freshDB.Connect).Up(ctx, position280.Name); err != nil {
		t.Fatal(err)
	} else if count != int(position280.Position) {
		t.Fatalf("position-280 fresh setup applied %d migrations, want %d", count, position280.Position)
	}
	assertActiveFoundationSchema(t, ctx, freshDB, true)
	assertActiveFoundationProvenance(t, ctx, freshDB, position280, true)
	if count, err := Connector(freshDB.Connect).Down(ctx, position279.Name); err != nil {
		t.Fatal(err)
	} else if count != 1 {
		t.Fatalf("safe position-280 rollback count = %d, want 1", count)
	}
	assertActiveFoundationSchema(t, ctx, freshDB, false)
	assertActiveFoundationSafeRollbackState(t, ctx, freshDB)
	assertActiveFoundationProvenance(t, ctx, freshDB, position280, false)
	if count, err := Connector(freshDB.Connect).Up(ctx, position280.Name); err != nil {
		t.Fatal(err)
	} else if count != 1 {
		t.Fatalf("position-280 reapply after safe rollback count = %d, want 1", count)
	}
	assertActiveFoundationSchema(t, ctx, freshDB, true)
	assertActiveFoundationProvenance(t, ctx, freshDB, position280, true)

	upgradeDB := newPostgresTestDatabase(t, admission)
	if count, err := Connector(upgradeDB.Connect).Up(ctx, position279.Name); err != nil {
		t.Fatal(err)
	} else if count != int(position279.Position) {
		t.Fatalf("position-279 setup applied %d migrations, want %d", count, position279.Position)
	}
	assertActiveFoundationSchema(t, ctx, upgradeDB, false)

	conn, err := upgradeDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	userID := uuid.New()
	organizationID := uuid.New()
	digest := make([]byte, 32)
	digest[0] = 1
	if _, err := conn.Exec(ctx, `
		INSERT INTO public.users (id, name, email)
		VALUES ($1, 'Position 279 Existing User', '')
	`, userID); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `
		INSERT INTO public.organizations (
			id, classification, display_name, canonical_name, lifecycle
		) VALUES ($1, 'NORMAL', 'Position 279 Organization', 'position-279.organization', 'ACTIVE')
	`, organizationID); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `
		INSERT INTO public.normal_organizations (
			organization_id, organization_classification, corporate_mapping_key, iana_time_zone
		) VALUES ($1, 'NORMAL', 'position-279:mapping', 'Asia/Shanghai')
	`, organizationID); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `
		INSERT INTO public.user_organization_assignments (
			user_id, effective_organization_id, effective_organization_classification,
			effective_normal_organization_id, state, organization_role,
			assignment_generation, mapping_outcome, authoritative_evaluated_at,
			source_config_version, matched_count, evidence_digest, pending_transfer_id
		) VALUES ($1, $2, 'NORMAL', $2, 'ACTIVE', 'ORG_MEMBER', 7,
			'EXACTLY_ONE', '2026-09-07 12:00:00+00', 'position-279-v1', 1, $3, NULL)
	`, userID, organizationID, digest); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}

	if count, err := Connector(upgradeDB.Connect).Up(ctx, position280.Name); err != nil {
		t.Fatal(err)
	} else if count != 1 {
		t.Fatalf("position-279 to position-280 upgrade applied %d migrations, want 1", count)
	}
	assertActiveFoundationSchema(t, ctx, upgradeDB, true)
	assertActiveFoundationRows(t, ctx, upgradeDB, userID, organizationID)
	assertActiveFoundationProvenance(t, ctx, upgradeDB, position280, true)

	count, err := Connector(upgradeDB.Connect).Down(ctx, position279.Name)
	if count != 0 || err == nil {
		t.Fatalf("populated position-280 rollback = (%d, %v), want zero applied and refusal", count, err)
	}
	var databaseError *pgconn.PgError
	if !errors.As(err, &databaseError) || databaseError.Code != "55000" ||
		databaseError.Message != "position-280 downgrade refused: current Organization or assignment rows require discarded authority state" {
		t.Fatalf("populated position-280 rollback error = %#v / %v", databaseError, err)
	}

	// The guard is the first Down action and the migration runner wraps every
	// direction in one transaction, so refusal leaves schema, rows, and both
	// migration ledgers at position 280.
	assertActiveFoundationSchema(t, ctx, upgradeDB, true)
	assertActiveFoundationRows(t, ctx, upgradeDB, userID, organizationID)
	assertActiveFoundationProvenance(t, ctx, upgradeDB, position280, true)
	// A no-op Up through position 280 revalidates the canonical applied prefix
	// without incorrectly requiring the later position-281 ownership migration.
	if count, err := Connector(upgradeDB.Connect).Up(ctx, position280.Name); err != nil {
		t.Fatal(err)
	} else if count != 0 {
		t.Fatalf("position-280 Up after refused rollback applied %d migrations, want 0", count)
	}
}

func assertActiveFoundationSchema(t *testing.T, ctx context.Context, testDB *pgtest.Database, reconciled bool) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var lifecycleColumn, stateColumn, generationColumn, digestColumn, pendingColumn bool
	var lifecycleType, stateType, organizationTrigger, assignmentTrigger bool
	if err := conn.QueryRow(ctx, `
		SELECT
			exists (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'organizations' AND column_name = 'lifecycle'),
			exists (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user_organization_assignments' AND column_name = 'state'),
			exists (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user_organization_assignments' AND column_name = 'assignment_generation'),
			exists (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user_organization_assignments' AND column_name = 'evidence_digest'),
			exists (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user_organization_assignments' AND column_name = 'pending_transfer_id'),
			to_regtype('public.ms_oncall_organization_lifecycle') IS NOT NULL,
			to_regtype('public.ms_oncall_user_organization_assignment_state') IS NOT NULL,
			exists (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgname = 'organizations_enforce_invariants' AND NOT tgisinternal),
			exists (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgname = 'user_organization_assignments_enforce_invariants' AND NOT tgisinternal)
	`).Scan(&lifecycleColumn, &stateColumn, &generationColumn, &digestColumn, &pendingColumn,
		&lifecycleType, &stateType, &organizationTrigger, &assignmentTrigger); err != nil {
		t.Fatal(err)
	}
	wantLegacy := !reconciled
	if lifecycleColumn != wantLegacy || stateColumn != wantLegacy || generationColumn != wantLegacy ||
		digestColumn != wantLegacy || pendingColumn != wantLegacy || lifecycleType != wantLegacy || stateType != wantLegacy {
		t.Fatalf("active reconciliation schema legacy fields/types = %v/%v/%v/%v/%v/%v/%v, want %v",
			lifecycleColumn, stateColumn, generationColumn, digestColumn, pendingColumn, lifecycleType, stateType, wantLegacy)
	}
	if !organizationTrigger || !assignmentTrigger {
		t.Fatalf("retained invariant triggers = Organization:%v assignment:%v", organizationTrigger, assignmentTrigger)
	}
}

func assertActiveFoundationRows(t *testing.T, ctx context.Context, testDB *pgtest.Database, userID, organizationID uuid.UUID) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var canonicalName, role, outcome, sourceVersion string
	var matchedCount int
	var effectiveID uuid.UUID
	if err := conn.QueryRow(ctx, `
		SELECT o.canonical_name, a.effective_organization_id, a.organization_role::text,
			a.mapping_outcome::text, a.source_config_version, a.matched_count
		FROM public.organizations o
		JOIN public.user_organization_assignments a ON a.effective_organization_id = o.id
		WHERE o.id = $1 AND a.user_id = $2
	`, organizationID, userID).Scan(&canonicalName, &effectiveID, &role, &outcome, &sourceVersion, &matchedCount); err != nil {
		t.Fatal(err)
	}
	if canonicalName != "position-279.organization" || effectiveID != organizationID || role != "ORG_MEMBER" ||
		outcome != "EXACTLY_ONE" || sourceVersion != "position-279-v1" || matchedCount != 1 {
		t.Fatalf("reconciled durable row = %q/%s/%q/%q/%q/%d", canonicalName, effectiveID, role, outcome, sourceVersion, matchedCount)
	}
}

func assertActiveFoundationSafeRollbackState(t *testing.T, ctx context.Context, testDB *pgtest.Database) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var organizationCount, normalCount, assignmentCount int
	var id uuid.UUID
	var classification, canonicalName, lifecycle string
	if err := conn.QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM public.organizations),
			(SELECT count(*) FROM public.normal_organizations),
			(SELECT count(*) FROM public.user_organization_assignments),
			o.id, o.classification::text, o.canonical_name, o.lifecycle::text
		FROM public.organizations o
	`).Scan(&organizationCount, &normalCount, &assignmentCount, &id, &classification, &canonicalName, &lifecycle); err != nil {
		t.Fatal(err)
	}
	if organizationCount != 1 || normalCount != 0 || assignmentCount != 0 ||
		id.String() != "296e2656-7221-53fe-bd0a-832d24ccfd03" || classification != "DEFAULT" ||
		canonicalName != "ms-oncall.default" || lifecycle != "ACTIVE" {
		t.Fatalf("safe rollback state = counts %d/%d/%d, Default %s/%q/%q/%q",
			organizationCount, normalCount, assignmentCount, id, classification, canonicalName, lifecycle)
	}
}

func assertActiveFoundationProvenance(t *testing.T, ctx context.Context, testDB *pgtest.Database, entry canonicalMigration, want bool) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var migrationCount, provenanceCount int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.gorp_migrations WHERE id = $1`, entry.ID).Scan(&migrationCount); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.ms_oncall_migration_provenance WHERE migration_id = $1`, entry.ID).Scan(&provenanceCount); err != nil {
		t.Fatal(err)
	}
	wantCount := 0
	if want {
		wantCount = 1
	}
	if migrationCount != wantCount || provenanceCount != wantCount {
		t.Fatalf("active reconciliation migration/provenance rows = %d/%d, want %d/%d", migrationCount, provenanceCount, wantCount, wantCount)
	}
	if want {
		var position int64
		var dependency string
		if err := conn.QueryRow(ctx, `
			SELECT canonical_position, dependency_evidence
			FROM public.ms_oncall_migration_provenance
			WHERE migration_id = $1
		`, entry.ID).Scan(&position, &dependency); err != nil {
			t.Fatal(err)
		}
		if position != 280 || dependency != entry.DependencyEvidence {
			t.Fatalf("active reconciliation provenance = position %d dependency %q", position, dependency)
		}
	}
}

func assertHumanSecurityGenerationCapability(t *testing.T, ctx context.Context, testDB *pgtest.Database, wantExists bool, wantRows int) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var tableExists, primaryKeyIndexExists, functionExists, triggerExists bool
	if err := conn.QueryRow(ctx, `
		SELECT
			to_regclass('public.user_human_security_generations') IS NOT NULL,
			to_regclass('public.user_human_security_generations_pkey') IS NOT NULL,
			to_regprocedure('public.ms_oncall_enforce_user_human_security_generation_invariants()') IS NOT NULL,
			EXISTS (
				SELECT 1
				FROM pg_catalog.pg_trigger trigger
				JOIN pg_catalog.pg_class relation ON relation.oid = trigger.tgrelid
				JOIN pg_catalog.pg_namespace namespace ON namespace.oid = relation.relnamespace
				WHERE namespace.nspname = 'public'
					AND relation.relname = 'user_human_security_generations'
					AND trigger.tgname = 'user_human_security_generations_enforce_invariants'
					AND NOT trigger.tgisinternal
			)
	`).Scan(&tableExists, &primaryKeyIndexExists, &functionExists, &triggerExists); err != nil {
		t.Fatal(err)
	}
	if tableExists != wantExists || primaryKeyIndexExists != wantExists || functionExists != wantExists || triggerExists != wantExists {
		t.Fatalf("human security generation objects table/index/function/trigger = %v/%v/%v/%v, want all %v",
			tableExists, primaryKeyIndexExists, functionExists, triggerExists, wantExists)
	}
	if !tableExists {
		var ownedConstraintCount int
		if err := conn.QueryRow(ctx, `
			SELECT count(*)
			FROM pg_catalog.pg_constraint
			WHERE conname = ANY($1::text[])
		`, []string{
			"user_human_security_generations_pkey",
			"user_human_security_generations_user_id_non_nil",
			"user_human_security_generations_generation_positive",
			"user_human_security_generations_user_id_fkey",
		}).Scan(&ownedConstraintCount); err != nil {
			t.Fatal(err)
		}
		if ownedConstraintCount != 0 {
			t.Fatalf("retired human security generation constraints remain = %d", ownedConstraintCount)
		}
		return
	}

	type columnDefinition struct {
		name       string
		dataType   string
		notNull    bool
		defaultSQL string
	}
	rows, err := conn.Query(ctx, `
		SELECT attribute.attname,
			pg_catalog.format_type(attribute.atttypid, attribute.atttypmod),
			attribute.attnotnull,
			COALESCE(pg_catalog.pg_get_expr(default_value.adbin, default_value.adrelid), '')
		FROM pg_catalog.pg_attribute attribute
		LEFT JOIN pg_catalog.pg_attrdef default_value
			ON default_value.adrelid = attribute.attrelid
			AND default_value.adnum = attribute.attnum
		WHERE attribute.attrelid = 'public.user_human_security_generations'::regclass
			AND attribute.attnum > 0
			AND NOT attribute.attisdropped
		ORDER BY attribute.attnum
	`)
	if err != nil {
		t.Fatal(err)
	}
	var columns []columnDefinition
	for rows.Next() {
		var column columnDefinition
		if err := rows.Scan(&column.name, &column.dataType, &column.notNull, &column.defaultSQL); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		columns = append(columns, column)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	if len(columns) != 2 ||
		columns[0] != (columnDefinition{name: "user_id", dataType: "uuid", notNull: true}) ||
		columns[1].name != "human_security_generation" || columns[1].dataType != "bigint" ||
		!columns[1].notNull || columns[1].defaultSQL != "1" {
		t.Fatalf("restored human security generation columns = %#v", columns)
	}

	type constraintDefinition struct {
		kind       string
		updateRule string
		deleteRule string
	}
	constraints := make(map[string]constraintDefinition)
	rows, err = conn.Query(ctx, `
		SELECT conname, contype::text, confupdtype::text, confdeltype::text
		FROM pg_catalog.pg_constraint
		WHERE conrelid = 'public.user_human_security_generations'::regclass
	`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name string
		var definition constraintDefinition
		if err := rows.Scan(&name, &definition.kind, &definition.updateRule, &definition.deleteRule); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		constraints[name] = definition
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	if len(constraints) != 4 ||
		constraints["user_human_security_generations_pkey"].kind != "p" ||
		constraints["user_human_security_generations_user_id_non_nil"].kind != "c" ||
		constraints["user_human_security_generations_generation_positive"].kind != "c" ||
		constraints["user_human_security_generations_user_id_fkey"] != (constraintDefinition{kind: "f", updateRule: "r", deleteRule: "c"}) {
		t.Fatalf("restored human security generation constraints = %#v", constraints)
	}

	var functionConfig string
	var securityDefiner bool
	if err := conn.QueryRow(ctx, `
		SELECT config, procedure.prosecdef
		FROM pg_catalog.pg_proc procedure
		JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
		CROSS JOIN LATERAL unnest(procedure.proconfig) AS config
		WHERE namespace.nspname = 'public'
			AND procedure.proname = 'ms_oncall_enforce_user_human_security_generation_invariants'
			AND config LIKE 'search_path=%'
	`).Scan(&functionConfig, &securityDefiner); err != nil {
		t.Fatal(err)
	}
	if functionConfig != "search_path=pg_catalog, pg_temp" || securityDefiner {
		t.Fatalf("restored trigger function hardening = config %q security-definer %v", functionConfig, securityDefiner)
	}

	var rowCount int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.user_human_security_generations`).Scan(&rowCount); err != nil {
		t.Fatal(err)
	}
	if rowCount != wantRows {
		t.Fatalf("human security generation row count = %d, want %d", rowCount, wantRows)
	}
}

func assertRestoredHumanSecurityGenerationBehavior(t *testing.T, ctx context.Context, testDB *pgtest.Database) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)

	validUserID := uuid.New()
	otherUserID := uuid.New()
	maxUserID := uuid.New()
	cascadeUserID := uuid.New()
	for name, id := range map[string]uuid.UUID{
		"Restored Valid Generation":   validUserID,
		"Restored Other User":         otherUserID,
		"Restored Maximum Generation": maxUserID,
		"Restored Cascade Generation": cascadeUserID,
	} {
		if _, err := conn.Exec(ctx, `INSERT INTO public.users (id, name, email) VALUES ($1, $2, '')`, id, name); err != nil {
			t.Fatal(err)
		}
	}

	var generation int64
	if err := conn.QueryRow(ctx, `
		INSERT INTO public.user_human_security_generations (user_id)
		VALUES ($1)
		RETURNING human_security_generation
	`, validUserID).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	if generation != 1 {
		t.Fatalf("restored initial generation = %d, want 1", generation)
	}

	_, err = conn.Exec(ctx, `
		INSERT INTO public.user_human_security_generations (user_id, human_security_generation)
		VALUES ($1, 1)
	`, uuid.Nil)
	assertHumanSecurityGenerationPGError(t, err, humanSecurityGenerationPGErrorExpectation{
		SQLState: "23514", ConstraintName: "user_human_security_generations_user_id_non_nil",
		SchemaName: "public", TableName: "user_human_security_generations",
	})
	for _, invalid := range []int64{0, -1, 2} {
		userID := uuid.New()
		if _, err := conn.Exec(ctx, `INSERT INTO public.users (id, name, email) VALUES ($1, $2, '')`, userID, fmt.Sprintf("Restored Invalid Initial %d", invalid)); err != nil {
			t.Fatal(err)
		}
		_, err := conn.Exec(ctx, `
			INSERT INTO public.user_human_security_generations (user_id, human_security_generation)
			VALUES ($1, $2)
		`, userID, invalid)
		assertHumanSecurityGenerationPGError(t, err, humanSecurityGenerationPGErrorExpectation{
			SQLState: "23514", ConstraintName: "user_human_security_generations_initial_generation",
			SchemaName: "public", TableName: "user_human_security_generations", ColumnName: "human_security_generation",
		})
	}
	_, err = conn.Exec(ctx, `
		INSERT INTO public.user_human_security_generations (user_id)
		VALUES ($1)
	`, uuid.New())
	assertHumanSecurityGenerationPGError(t, err, humanSecurityGenerationPGErrorExpectation{
		SQLState: "23503", ConstraintName: "user_human_security_generations_user_id_fkey",
		SchemaName: "public", TableName: "user_human_security_generations",
	})

	if err := conn.QueryRow(ctx, `
		UPDATE public.user_human_security_generations
		SET human_security_generation = 2
		WHERE user_id = $1
		RETURNING human_security_generation
	`, validUserID).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	if generation != 2 {
		t.Fatalf("restored exact generation advancement = %d, want 2", generation)
	}
	for _, invalid := range []int64{2, 1, 4} {
		_, err := conn.Exec(ctx, `
			UPDATE public.user_human_security_generations
			SET human_security_generation = $2
			WHERE user_id = $1
		`, validUserID, invalid)
		assertHumanSecurityGenerationPGError(t, err, humanSecurityGenerationPGErrorExpectation{
			SQLState: "23514", ConstraintName: "user_human_security_generations_generation_step",
			SchemaName: "public", TableName: "user_human_security_generations", ColumnName: "human_security_generation",
		})
	}
	_, err = conn.Exec(ctx, `
		UPDATE public.user_human_security_generations
		SET user_id = $2, human_security_generation = 3
		WHERE user_id = $1
	`, validUserID, otherUserID)
	assertHumanSecurityGenerationPGError(t, err, humanSecurityGenerationPGErrorExpectation{
		SQLState: "23514", ConstraintName: "user_human_security_generations_user_id_immutable",
		SchemaName: "public", TableName: "user_human_security_generations", ColumnName: "user_id",
	})

	if _, err := conn.Exec(ctx, `INSERT INTO public.user_human_security_generations (user_id) VALUES ($1)`, maxUserID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `ALTER TABLE public.user_human_security_generations DISABLE TRIGGER user_human_security_generations_enforce_invariants`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `
		UPDATE public.user_human_security_generations
		SET human_security_generation = $2
		WHERE user_id = $1
	`, maxUserID, int64(math.MaxInt64)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `ALTER TABLE public.user_human_security_generations ENABLE TRIGGER user_human_security_generations_enforce_invariants`); err != nil {
		t.Fatal(err)
	}
	_, err = conn.Exec(ctx, `
		UPDATE public.user_human_security_generations
		SET human_security_generation = human_security_generation
		WHERE user_id = $1
	`, maxUserID)
	assertHumanSecurityGenerationPGError(t, err, humanSecurityGenerationPGErrorExpectation{
		SQLState: "23514", ConstraintName: "user_human_security_generations_generation_step",
		SchemaName: "public", TableName: "user_human_security_generations", ColumnName: "human_security_generation",
	})

	if _, err := conn.Exec(ctx, `INSERT INTO public.user_human_security_generations (user_id) VALUES ($1)`, cascadeUserID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `DELETE FROM public.users WHERE id = $1`, cascadeUserID); err != nil {
		t.Fatal(err)
	}
	var cascadeRows int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.user_human_security_generations WHERE user_id = $1`, cascadeUserID).Scan(&cascadeRows); err != nil {
		t.Fatal(err)
	}
	if cascadeRows != 0 {
		t.Fatalf("restored delete cascade left %d rows", cascadeRows)
	}
}

type humanSecurityGenerationPGErrorExpectation struct {
	SQLState       string
	ConstraintName string
	SchemaName     string
	TableName      string
	ColumnName     string
}

func assertHumanSecurityGenerationPGError(t *testing.T, err error, expected humanSecurityGenerationPGErrorExpectation) {
	t.Helper()
	if err == nil {
		t.Fatal("database operation unexpectedly succeeded")
	}
	var dbErr *pgconn.PgError
	if !errors.As(err, &dbErr) {
		t.Fatalf("database operation returned non-PostgreSQL error: %v", err)
	}
	if dbErr.Code != expected.SQLState || dbErr.ConstraintName != expected.ConstraintName ||
		dbErr.SchemaName != expected.SchemaName || dbErr.TableName != expected.TableName ||
		dbErr.ColumnName != expected.ColumnName {
		t.Fatalf("PostgreSQL error metadata = code=%q constraint=%q schema=%q table=%q column=%q; want code=%q constraint=%q schema=%q table=%q column=%q: %v",
			dbErr.Code, dbErr.ConstraintName, dbErr.SchemaName, dbErr.TableName, dbErr.ColumnName,
			expected.SQLState, expected.ConstraintName, expected.SchemaName, expected.TableName, expected.ColumnName, err)
	}
}

func assertHumanSecurityGenerationPersistenceProvenance(t *testing.T, ctx context.Context, testDB *pgtest.Database, entry canonicalMigration) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var position int64
	var origin, dependency string
	if err := conn.QueryRow(ctx, `
		SELECT canonical_position, record_origin, dependency_evidence
		FROM public.ms_oncall_migration_provenance
		WHERE migration_id = $1
	`, entry.ID).Scan(&position, &origin, &dependency); err != nil {
		t.Fatal(err)
	}
	if position != 278 || origin != recordOriginCanonical || dependency != entry.DependencyEvidence {
		t.Fatalf("human security generation provenance = position %d, origin %q, dependency %q", position, origin, dependency)
	}
}

func assertGenerationRetirementProvenance(t *testing.T, ctx context.Context, testDB *pgtest.Database, entry canonicalMigration) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var position int64
	var origin, dependency string
	if err := conn.QueryRow(ctx, `
		SELECT canonical_position, record_origin, dependency_evidence
		FROM public.ms_oncall_migration_provenance
		WHERE migration_id = $1
	`, entry.ID).Scan(&position, &origin, &dependency); err != nil {
		t.Fatal(err)
	}
	if position != 279 || origin != recordOriginCanonical || dependency != entry.DependencyEvidence {
		t.Fatalf("generation retirement provenance = position %d, origin %q, dependency %q", position, origin, dependency)
	}
}

func assertGenerationRetirementProvenanceAbsent(t *testing.T, ctx context.Context, testDB *pgtest.Database, entry canonicalMigration) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var migrationCount, provenanceCount int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.gorp_migrations WHERE id = $1`, entry.ID).Scan(&migrationCount); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.ms_oncall_migration_provenance WHERE migration_id = $1`, entry.ID).Scan(&provenanceCount); err != nil {
		t.Fatal(err)
	}
	if migrationCount != 0 || provenanceCount != 0 {
		t.Fatalf("generation retirement rollback left migration/provenance rows: %d/%d", migrationCount, provenanceCount)
	}
}

func assertRetainedOrganizationAssignmentObjects(t *testing.T, ctx context.Context, testDB *pgtest.Database) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var organizations, normalOrganizations, assignments bool
	var migrationCount, provenanceCount int
	if err := conn.QueryRow(ctx, `
		SELECT
			to_regclass('public.organizations') IS NOT NULL,
			to_regclass('public.normal_organizations') IS NOT NULL,
			to_regclass('public.user_organization_assignments') IS NOT NULL,
			(SELECT count(*) FROM public.gorp_migrations
				WHERE id IN (
					'20260901100808-ms-oncall-organization-persistence.sql',
					'20260901220323-ms-oncall-user-organization-assignment-persistence.sql'
				)),
			(SELECT count(*) FROM public.ms_oncall_migration_provenance
				WHERE canonical_position IN (276, 277))
	`).Scan(&organizations, &normalOrganizations, &assignments, &migrationCount, &provenanceCount); err != nil {
		t.Fatal(err)
	}
	if !organizations || !normalOrganizations || !assignments || migrationCount != 2 || provenanceCount != 2 {
		t.Fatalf("retained Organization/assignment objects = %v/%v/%v migrations/provenance=%d/%d",
			organizations, normalOrganizations, assignments, migrationCount, provenanceCount)
	}
}

func assertUserOrganizationAssignmentTable(t *testing.T, ctx context.Context, testDB *pgtest.Database, wantExists bool, wantRows int) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('public.user_organization_assignments') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists != wantExists {
		t.Fatalf("UserOrganizationAssignment table exists = %v, want %v", exists, wantExists)
	}
	if !exists {
		return
	}
	var rows int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.user_organization_assignments`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != wantRows {
		t.Fatalf("UserOrganizationAssignment row count = %d, want %d", rows, wantRows)
	}
}

func assertAssignmentPersistenceProvenance(t *testing.T, ctx context.Context, testDB *pgtest.Database, entry canonicalMigration) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var position int64
	var origin, dependency string
	if err := conn.QueryRow(ctx, `
		SELECT canonical_position, record_origin, dependency_evidence
		FROM public.ms_oncall_migration_provenance
		WHERE migration_id = $1
	`, entry.ID).Scan(&position, &origin, &dependency); err != nil {
		t.Fatal(err)
	}
	if position != 277 || origin != recordOriginCanonical || dependency != entry.DependencyEvidence {
		t.Fatalf("assignment persistence provenance = position %d, origin %q, dependency %q", position, origin, dependency)
	}
}

type defaultOrganizationIdentity struct {
	ID             string
	Classification string
	DisplayName    string
	CanonicalName  string
}

func readDefaultOrganizationIdentity(t *testing.T, ctx context.Context, testDB *pgtest.Database) defaultOrganizationIdentity {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var identity defaultOrganizationIdentity
	if err := conn.QueryRow(ctx, `
		select id::text, classification::text, display_name, canonical_name
		from organizations
		where classification = 'DEFAULT'
	`).Scan(&identity.ID, &identity.Classification, &identity.DisplayName, &identity.CanonicalName); err != nil {
		t.Fatal(err)
	}
	var defaultCount, subtypeCount int
	if err := conn.QueryRow(ctx, `select count(*) from organizations where classification = 'DEFAULT'`).Scan(&defaultCount); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `select count(*) from normal_organizations where organization_id = $1`, identity.ID).Scan(&subtypeCount); err != nil {
		t.Fatal(err)
	}
	if defaultCount != 1 || subtypeCount != 0 {
		t.Fatalf("Default cardinality/subtype count = %d/%d, want 1/0", defaultCount, subtypeCount)
	}
	return identity
}

func assertOrganizationPersistenceProvenance(t *testing.T, ctx context.Context, testDB *pgtest.Database, entry canonicalMigration) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var position int64
	var origin, dependency string
	if err := conn.QueryRow(ctx, `
		select canonical_position, record_origin, dependency_evidence
		from ms_oncall_migration_provenance
		where migration_id = $1
	`, entry.ID).Scan(&position, &origin, &dependency); err != nil {
		t.Fatal(err)
	}
	if position != entry.Position || origin != recordOriginCanonical || dependency != entry.DependencyEvidence {
		t.Fatalf("Organization persistence provenance = position %d, origin %q, dependency %q", position, origin, dependency)
	}
}

func assertOrganizationTablesAbsent(t *testing.T, ctx context.Context, testDB *pgtest.Database) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var organizationsExist, normalOrganizationsExist bool
	if err := conn.QueryRow(ctx, `
		select
			to_regclass(current_schema() || '.organizations') is not null,
			to_regclass(current_schema() || '.normal_organizations') is not null
	`).Scan(&organizationsExist, &normalOrganizationsExist); err != nil {
		t.Fatal(err)
	}
	if organizationsExist || normalOrganizationsExist {
		t.Fatalf("Organization tables unexpectedly exist: organizations=%v normal_organizations=%v", organizationsExist, normalOrganizationsExist)
	}
}

func TestPostgresTestDatabaseCleanupWaitsForSessionsToDrain(t *testing.T) {
	admission := postgresIntegration(t)
	dbName, testDB := newPostgresTestDatabaseDetails(t, admission)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	heldConn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer heldConn.Close(context.Background())

	dropResult := make(chan error, 1)
	go func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		dropResult <- testDB.Drop(cleanupCtx)
	}()

	select {
	case err := <-dropResult:
		if closeErr := heldConn.Close(ctx); closeErr != nil {
			t.Fatalf("cleanup returned early with %v; close held session: %v", err, closeErr)
		}
		t.Fatalf("cleanup returned before the held database session drained: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	if err := heldConn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-dropResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatalf("cleanup did not finish after the held database session drained: %v", ctx.Err())
	}

	admin, err := admission.Maintenance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	var exists bool
	if err := admin.QueryRow(ctx, `select exists (select 1 from pg_database where datname = $1)`, dbName).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatalf("PostgreSQL integration database %q still exists after cleanup", dbName)
	}
}

type provenanceSemanticRecord struct {
	CanonicalPosition   int64
	MigrationID         string
	MigrationName       string
	ProvenanceClass     string
	OriginalMigrationID string
	ContentSHA256       string
	SourceBinding       string
	BundleID            string
	PredecessorID       sql.NullString
	DependencyEvidence  string
	AdaptationEvidence  string
	RecordOrigin        string
}

func assertDeterministicProvenanceState(t *testing.T, ctx context.Context, testDB *pgtest.Database, history *canonicalHistory) []provenanceSemanticRecord {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	resolved, err := loadAppliedHistory(ctx, conn, history)
	if err != nil {
		t.Fatal(err)
	}
	if got := resolvedAppliedCount(resolved); got != len(history.entries) {
		t.Fatalf("resolved applied count = %d, want %d", got, len(history.entries))
	}
	var preLedgerCount, canonicalCount int
	if err := conn.QueryRow(ctx, `
		select
			count(*) filter (where record_origin = $1),
			count(*) filter (where record_origin = $2)
		from ms_oncall_migration_provenance
	`, recordOriginPreLedgerBootstrap, recordOriginCanonical).Scan(&preLedgerCount, &canonicalCount); err != nil {
		t.Fatal(err)
	}
	if preLedgerCount != history.provenanceFoundationIndex || canonicalCount != len(history.entries)-history.provenanceFoundationIndex {
		t.Fatalf("provenance origins = pre-ledger:%d canonical:%d, want pre-ledger:%d canonical:%d", preLedgerCount, canonicalCount, history.provenanceFoundationIndex, len(history.entries)-history.provenanceFoundationIndex)
	}
	var timestampMismatchCount int
	if err := conn.QueryRow(ctx, `
		select count(*)
		from ms_oncall_migration_provenance p
		join gorp_migrations g on g.id = p.migration_id
		where p.applied_at is distinct from g.applied_at
	`).Scan(&timestampMismatchCount); err != nil {
		t.Fatal(err)
	}
	if timestampMismatchCount != 0 {
		t.Fatalf("provenance has %d applied_at values different from gorp_migrations", timestampMismatchCount)
	}

	rows, err := conn.Query(ctx, `
		select canonical_position, migration_id, migration_name, provenance_class,
			original_migration_id, content_sha256, source_binding, bundle_id,
			predecessor_migration_id, dependency_evidence, adaptation_evidence,
			record_origin
		from ms_oncall_migration_provenance
		order by canonical_position
	`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var snapshot []provenanceSemanticRecord
	for rows.Next() {
		var record provenanceSemanticRecord
		if err := rows.Scan(
			&record.CanonicalPosition,
			&record.MigrationID,
			&record.MigrationName,
			&record.ProvenanceClass,
			&record.OriginalMigrationID,
			&record.ContentSHA256,
			&record.SourceBinding,
			&record.BundleID,
			&record.PredecessorID,
			&record.DependencyEvidence,
			&record.AdaptationEvidence,
			&record.RecordOrigin,
		); err != nil {
			t.Fatal(err)
		}
		snapshot = append(snapshot, record)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(snapshot) != len(history.entries) {
		t.Fatalf("provenance snapshot length = %d, want %d", len(snapshot), len(history.entries))
	}
	return snapshot
}

func assertProvenanceTableAbsent(t *testing.T, ctx context.Context, testDB *pgtest.Database) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var exists bool
	if err := conn.QueryRow(ctx, `select to_regclass(current_schema() || '.ms_oncall_migration_provenance') is not null`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("provenance table exists before the Foundation migration is durably applied")
	}
}

func readAppliedTimes(t *testing.T, ctx context.Context, testDB *pgtest.Database, entries []canonicalMigration) map[string]time.Time {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	times := make(map[string]time.Time, len(entries))
	for _, entry := range entries {
		var appliedAt time.Time
		if err := conn.QueryRow(ctx, `select applied_at from gorp_migrations where id = $1`, entry.ID).Scan(&appliedAt); err != nil {
			t.Fatal(err)
		}
		times[entry.ID] = appliedAt
	}
	return times
}

func assertAppliedTimes(t *testing.T, ctx context.Context, testDB *pgtest.Database, want map[string]time.Time) {
	t.Helper()
	conn, err := testDB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	for id, expected := range want {
		var got time.Time
		if err := conn.QueryRow(ctx, `select applied_at from gorp_migrations where id = $1`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if !got.Equal(expected) {
			t.Fatalf("gorp_migrations timestamp for %q changed from %s to %s", id, expected, got)
		}
	}
}

func postgresIntegration(t *testing.T) *pgtest.Admission {
	t.Helper()
	return pgtest.Require(t)
}

func newPostgresTestDatabase(t *testing.T, admission *pgtest.Admission) *pgtest.Database {
	t.Helper()
	return admission.NewDatabase(t, "msoc_migrate_provenance_")
}

func newPostgresTestDatabaseDetails(t *testing.T, admission *pgtest.Admission) (string, *pgtest.Database) {
	t.Helper()
	database := newPostgresTestDatabase(t, admission)
	return database.Name(), database
}
