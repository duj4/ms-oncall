package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/migrate/migratecli"
)

func TestResetFlags(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, arg := range []string{"--down", "-down", "--down=opaque"} {
		_, err := parseOptions([]string{arg})
		require.ErrorIs(t, err, migratecli.ErrInvalidInput)
		require.NotContains(t, err.Error(), "opaque")
	}
	for _, name := range []string{"-db-url", "--admin-db-url", "-admin-id"} {
		for _, arg := range []string{"--down=opaque", "-down", "down"} {
			_, err := parseOptions([]string{name, arg, name, "local", "init"})
			require.ErrorIs(t, err, migratecli.ErrInvalidInput)
			require.NotContains(t, err.Error(), "opaque")
		}
		for _, args := range [][]string{{name}, {name, "--up="}, {name, "-v"}, {name, "--"}} {
			_, err := parseOptions(args)
			require.ErrorIs(t, err, migratecli.ErrInvalidInput)
		}
	}
	opts, err := parseOptions([]string{"-db-url", "x--down=example", "-admin-db-url=local", "-v", "init"})
	require.NoError(t, err)
	require.Equal(t, "init", opts.target)
	require.True(t, opts.verbose)
	require.Equal(t, "x--down=example", opts.dbURL)
}

func TestResetModes(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, mode := range []string{"check", "no-migrate", "skip-drop", "with-rand-data"} {
		for _, args := range [][]string{{"-" + mode, "--" + mode + "=false"}, {"--" + mode + "=0", "-" + mode + "=t"}} {
			_, err := parseOptions(args)
			require.ErrorIs(t, err, migratecli.ErrInvalidInput)
		}
		_, err := parseOptions([]string{"-" + mode, "--" + mode + "=1"})
		require.NoError(t, err)
		opts, err := parseOptions([]string{"-" + mode + "=false", "--" + mode + "=0", "init"})
		require.NoError(t, err)
		require.Equal(t, "init", opts.target)
		require.False(t, opts.skipMigrate || opts.skipDrop || opts.check || opts.genData)
	}
}

func TestResetPositionalTarget(t *testing.T) {
	t.Chdir(t.TempDir())
	const admin = "00000000-0000-0000-0000-000000000001"
	for _, target := range migrate.Names() {
		for _, name := range []string{"-admin-id", "-db-url", "--admin-db-url"} {
			value := "dbname=" + target
			if name == "-admin-id" {
				value = admin
			}
			// A later valid assignment must not hide the missing value.
			for _, args := range [][]string{
				{"-with-rand-data", name, target},
				{name, target, name + "=" + value},
			} {
				_, err := parseOptions(args)
				require.ErrorIs(t, err, migratecli.ErrInvalidInput)
			}
			opts, err := parseOptions([]string{name, value, target})
			require.NoError(t, err)
			require.Equal(t, target, opts.target)
		}
	}
	for _, id := range []string{"", "invalid"} {
		_, err := parseOptions([]string{"-admin-id", id, "-admin-id", admin})
		require.ErrorIs(t, err, migratecli.ErrInvalidInput)
	}
}
