package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/migrate/migratecli"
)

func TestMigrationToolFlags(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("GOALERT_DB_URL", "inherited")
	for _, args := range [][]string{{"-check", "--check=false"}, {"--check=0", "-check"}} {
		_, _, err := parseOptions(args)
		require.ErrorIs(t, err, migratecli.ErrInvalidInput)
	}
	_, check, err := parseOptions([]string{"-check", "--check=t", "up"})
	require.NoError(t, err)
	require.True(t, check)
	_, check, err = parseOptions([]string{"-check=false", "up"})
	require.NoError(t, err)
	require.False(t, check)
	for _, args := range [][]string{nil, {"up"}, {"-db-url", "other--down", "up"}} {
		db, check, err := parseOptions(args)
		require.NoError(t, err)
		require.False(t, check)
		if len(args) > 1 {
			require.Equal(t, "other--down", db)
		} else {
			require.Equal(t, "inherited", db)
		}
	}
	for _, args := range [][]string{{"--down"}, {"-down"}, {"--down=opaque", "up"}, {"down"}, {"--db-url", "-down=opaque"}, {"-db-url", "--down=", "up"}, {"-db-url", "down"}} {
		_, _, err := parseOptions(args)
		require.ErrorIs(t, err, migratecli.ErrInvalidInput)
		require.NotContains(t, err.Error(), "opaque")
	}
	for _, args := range [][]string{{"-db-url"}, {"-db-url="}, {"-db-url", "--check"}, {"-db-url", "up"}, {"--db-url", "--up=init", "--db-url=local"}, {"--", "up", "extra"}} {
		_, _, err := parseOptions(args)
		require.ErrorIs(t, err, migratecli.ErrInvalidInput)
	}
}
