package migratetest

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/target/goalert/devtools/pgdump-lite"
)

// Snapshot is a snapshot of a database's schema and data.
type Snapshot struct {
	Schema    *pgdump.Schema
	TableData []TableSnapshot
}

var snapshotBuf bytes.Buffer
var mx sync.Mutex

// NewSnapshotURL will create a new Snapshot from a database URL.
func NewSnapshotURL(ctx context.Context, dbURL string) (*Snapshot, error) {
	cfg, err := pgxpool.ParseConfig(dbURL)
	if err != nil {
		return nil, err
	}

	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	return NewSnapshot(ctx, db)
}

// NewSnapshot will create a new Snapshot from a database connection.
func NewSnapshot(ctx context.Context, db *pgxpool.Pool) (*Snapshot, error) {
	return takeSnapshot(ctx, db, nil)
}

// NewSnapshotTables captures schema and data from only the named fixture tables.
func NewSnapshotTables(ctx context.Context, db *pgxpool.Pool, tables ...string) (*Snapshot, error) {
	if len(tables) == 0 {
		return nil, errors.New("a bounded snapshot requires at least one table")
	}
	return takeSnapshot(ctx, db, tables)
}

func takeSnapshot(ctx context.Context, db *pgxpool.Pool, tables []string) (*Snapshot, error) {
	mx.Lock()
	defer mx.Unlock()

	schema, err := pgdump.DumpSchema(ctx, db)
	if err != nil {
		return nil, err
	}

	snapshotBuf.Reset()
	if tables == nil {
		err = pgdump.DumpDataWithSchemaParallel(ctx, db, &snapshotBuf, nil, schema)
	} else {
		selected := *schema
		selected.Tables = nil
		for _, table := range schema.Tables {
			if slices.Contains(tables, table.Name) {
				selected.Tables = append(selected.Tables, table)
			}
		}
		if len(selected.Tables) != len(tables) {
			return nil, errors.New("bounded snapshot has missing or duplicate tables")
		}
		err = pgdump.DumpDataWithSchema(ctx, db, &snapshotBuf, nil, &selected)
	}
	if err != nil {
		return nil, err
	}

	scan := NewCopyScanner(&snapshotBuf)
	var data []TableSnapshot
	for scan.Scan() {
		data = append(data, scan.Table())
	}
	if scan.Err() != nil {
		return nil, scan.Err()
	}

	return &Snapshot{
		Schema:    schema,
		TableData: data,
	}, nil
}
