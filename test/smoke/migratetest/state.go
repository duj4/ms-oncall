package migratetest

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// State compares two observations of the same database. OIDs identify objects
// within that database only. Digest individual rows to keep private values out
// of test diagnostics. Sorted slices preserve duplicates, including NULLs.
type State map[string][][sha256.Size]byte

var catalog = map[string]string{
	"relations": `SELECT c.oid,c.relname,c.relkind,c.relpersistence,c.relowner,c.relacl,c.relrowsecurity,c.reloptions,
        CASE WHEN relkind IN ('v','m') THEN pg_get_viewdef(c.oid) END
        FROM pg_class c WHERE relnamespace='public'::regnamespace`,
	"columns": `SELECT a.attrelid,a.attnum,a.attname,a.atttypid,a.atttypmod,a.attnotnull,a.attidentity,a.attgenerated,a.attcollation,a.attacl,d.adbin
        FROM pg_attribute a JOIN pg_class c ON a.attrelid=c.oid
        LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
        WHERE c.relnamespace='public'::regnamespace AND a.attnum>0 AND NOT a.attisdropped`,
	"constraints": `SELECT * FROM pg_constraint WHERE connamespace='public'::regnamespace`,
	"indexes":     `SELECT i.* FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE c.relnamespace='public'::regnamespace`,
	"triggers":    `SELECT t.* FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace='public'::regnamespace`,
	"functions":   `SELECT * FROM pg_proc WHERE pronamespace='public'::regnamespace`,
	"types":       `SELECT * FROM pg_type WHERE typnamespace='public'::regnamespace`,
	"enums":       `SELECT e.* FROM pg_enum e JOIN pg_type t ON t.oid=e.enumtypid WHERE t.typnamespace='public'::regnamespace`,
}

// Capture reads row values in PostgreSQL wire format, without CSV conversion,
// JSON decoding or floating-point conversion. Each field is length framed.
func Capture(t testing.TB, ctx context.Context, conn *pgx.Conn) State {
	t.Helper()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT relname FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind IN ('r','S','m') ORDER BY relname`)
	require.NoError(t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	var names []string
	batch := new(pgx.Batch)
	add := func(name, q string) {
		names = append(names, name)
		batch.Queue(q)
	}
	for k, q := range catalog {
		add(k, q)
	}
	for _, name := range tables {
		add("public."+name, "SELECT * FROM ONLY "+pgx.Identifier{"public", name}.Sanitize())
	}
	results := tx.SendBatch(ctx, batch)
	defer func() { _ = results.Close() }()
	state := make(State, len(names))
	for _, name := range names {
		rows, err := results.Query()
		require.NoError(t, err, name)
		state[name] = ReadRows(t, rows)
	}
	require.NoError(t, results.Close())
	require.NoError(t, tx.Commit(ctx))
	return state
}

func (s State) RequireEqual(t testing.TB, other State) {
	t.Helper()
	require.Len(t, other, len(s))
	for name, rows := range s {
		got, ok := other[name]
		require.True(t, ok, "missing object %s", name)
		require.Equal(t, rows, got, name)
	}
}

// ReadRows consumes one typed multiset. Compare results within one database
// or select only stable built-in types across databases. Type modifiers carry
// precision and length. Field framing preserves NULL, order and empty values.
func ReadRows(t testing.TB, rows pgx.Rows) [][sha256.Size]byte {
	t.Helper()
	defer rows.Close()
	header := binary.BigEndian.AppendUint32(nil, uint32(len(rows.FieldDescriptions())))
	for _, f := range rows.FieldDescriptions() {
		header = binary.BigEndian.AppendUint32(header, f.DataTypeOID)
		header = binary.BigEndian.AppendUint32(header, uint32(f.TypeModifier))
		header = binary.BigEndian.AppendUint16(header, uint16(f.Format))
	}
	var values [][sha256.Size]byte
	for rows.Next() {
		tuple := header[:len(header):len(header)]
		for _, v := range rows.RawValues() {
			if v == nil {
				tuple = binary.BigEndian.AppendUint32(tuple, 0)
				continue
			}
			tuple = binary.BigEndian.AppendUint32(tuple, uint32(len(v))+1)
			tuple = append(tuple, v...)
		}
		values = append(values, sha256.Sum256(tuple))
	}
	require.NoError(t, rows.Err())
	sort.Slice(values, func(i, j int) bool { return string(values[i][:]) < string(values[j][:]) })
	return values
}
