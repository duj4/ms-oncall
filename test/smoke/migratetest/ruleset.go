package migratetest

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// IgnoreRule is a rule to ignore differences in a snapshot.
type IgnoreRule struct {
	// MigrationName is the name of the migration this rule applies to.
	MigrationName string
	TableName     string
	ColumnName    string
}

// RuleSet is a set of IgnoreRules.
type RuleSet []IgnoreRule

type tableRules struct {
	IgnoreColumns []string
}

func (rs RuleSet) rulesForTable(t *testing.T, tableName string) tableRules {
	t.Helper()

	var r tableRules
	migrationName := strings.Split(t.Name(), "/")[1]
	for _, rule := range rs {
		if rule.MigrationName != "" && rule.MigrationName != migrationName {
			continue
		}
		if rule.TableName != tableName {
			continue
		}

		if rule.ColumnName != "" {
			r.IgnoreColumns = append(r.IgnoreColumns, rule.ColumnName)
		}
	}

	return r
}

type stringNameable interface {
	String() string
	nameable
}

func requireSameEntities[T stringNameable](t *testing.T, expected, actual []T, typeName string) {
	t.Helper()

	requireSameEntitiesWith(t, expected, actual, typeName, func(t *testing.T, e, act T) {
		t.Helper()

		require.Equalf(t, e.String(), act.String(), "%s %s has wrong definition", typeName, e.EntityName())
	})
}

func requireSameEntitiesWith[T nameable](t *testing.T, expected, actual []T, typeName string, compare func(*testing.T, T, T)) {
	t.Helper()

	require.Equal(t, names(expected), names(actual), typeName+" mismatch")

	for _, e := range expected {
		act, ok := byName(actual, e.EntityName())
		if !ok {
			t.Fatalf("%s %s was removed and should not have been", typeName, e.EntityName())
		}

		compare(t, e, act)
	}
}

type nameable interface {
	EntityName() string
}

func byName[T nameable](items []T, name string) (value T, ok bool) {
	for _, i := range items {
		if i.EntityName() == name {
			return i, true
		}
	}
	return value, false
}

func names[T nameable](items []T) []string {
	var out []string
	for _, i := range items {
		out = append(out, i.EntityName())
	}
	return out
}

// RequireEqualUp will compare two snapshots and ignore any differences based on the rules in the RuleSet after the second Up migration.
func (rs RuleSet) RequireEqualUp(t *testing.T, expected, actual *Snapshot) {
	t.Helper()

	// schema should be identical once re-applied
	requireSameEntities(t, expected.Schema.Functions, actual.Schema.Functions, "Functions")
	requireSameEntities(t, expected.Schema.Sequences, actual.Schema.Sequences, "Sequences")
	requireSameEntities(t, expected.Schema.Tables, actual.Schema.Tables, "Tables")
	requireSameEntities(t, expected.Schema.Extensions, actual.Schema.Extensions, "Extensions")
	requireSameEntities(t, expected.Schema.Enums, actual.Schema.Enums, "Enums")

	requireSameEntitiesWith(t, expected.TableData, actual.TableData, "Table Data", rs.makeRequireTableDataMatch())
}

func (rs RuleSet) makeRequireTableDataMatch() func(*testing.T, TableSnapshot, TableSnapshot) {
	return func(t *testing.T, exp, act TableSnapshot) {
		t.Helper()

		// ensure we're comparing apples to apples
		require.Equalf(t, exp.Columns, act.Columns, "Table %s has wrong columns", exp.Name)

		rules := rs.rulesForTable(t, exp.Name)
		ignoreColIdx := make([]int, len(rules.IgnoreColumns))
		for i, col := range rules.IgnoreColumns {
			ignoreColIdx[i] = slices.Index(exp.Columns, col)
		}

		var hasErr bool
		// find any missing expected rows
		for _, row := range exp.Rows {
			if !containsRow(act.Rows, row, ignoreColIdx) {
				t.Errorf("Table %s missing row: %v", exp.Name, row)
				hasErr = true
			}
		}
		// find any extra rows in actual
		for _, row := range act.Rows {
			if !containsRow(exp.Rows, row, ignoreColIdx) {
				t.Errorf("Table %s has extra row: %v", exp.Name, row)
				hasErr = true
			}
		}

		if hasErr {
			t.FailNow()
		}
	}
}

func containsRow(rows [][]string, row []string, ignoreCols []int) bool {
	for _, r := range rows {
		if rowsMatch(r, row, ignoreCols) {
			return true
		}
	}
	return false
}

func rowsMatch(a, b []string, ignoreCols []int) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if slices.Contains(ignoreCols, i) {
			continue
		}
		if a[i] != b[i] {
			return false
		}
	}

	return true
}
