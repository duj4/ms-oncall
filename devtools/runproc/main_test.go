package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/migrate/migratecli"
)

func TestRunprocFlags(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, args := range [][]string{
		{"-f", "Procfile.integration", "down"},
		{"-f", "Procfile.cypress", "--", "--down"},
		{"-f", "Procfile.cypress", "extra"},
		{"-f", "Procfile.swo", "--", "down", "init"},
		{"-f", "Procfile", "-unknown"},
		{"-f", "-l", "Procfile.local"},
		{"-f", "Procfile", "-l", "--up=init"},
		{"extra", "-f", "Procfile"},
		{"-f="},
	} {
		_, _, err := parseFiles(args)
		require.ErrorIs(t, err, migratecli.ErrInvalidInput)
	}
	file, local, err := parseFiles([]string{"-f", "Procfile.swo", "-l", "local--down"})
	require.NoError(t, err)
	require.Equal(t, "Procfile.swo", file)
	require.Equal(t, "local--down", local)
	t.Setenv("GOALERT_DOWN", "")
	_, _, err = parseFiles([]string{"-f", "Procfile.integration"})
	require.ErrorIs(t, err, migrate.ErrDownRetired)
}
