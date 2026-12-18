package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/migrate/migratecli"
)

func TestRunprocFlags(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, args := range [][]string{
		{"-f", "Procfile.integration", "down"},
		{"-f", "Procfile.cypress", "--", "--down"},
		{"-f", "Procfile.cypress", "extra"},
		{"-f", "Procfile.prod", "--", "down", "init"},
		{"-f", "Procfile", "-unknown"},
		{"-f", "-l", "Procfile.local"},
		{"-f", "Procfile", "-l", "--up=init"},
		{"-f", "--down=opaque", "-f", "Procfile"},
		{"-f", "Procfile", "-l", "--down"},
		{"extra", "-f", "Procfile"},
		{"-f="},
		{"-f=", "-f", "Procfile"},
		{"-f", "Procfile", "-l=", "-l", "local"},
		{"-f", "Procfile", "-l", "--down=init", "-l", "local"},
	} {
		_, _, err := parseFiles(args)
		require.ErrorIs(t, err, migratecli.ErrInvalidInput)
	}
	file, local, err := parseFiles([]string{"-f", "Procfile.prod", "-l", "local--down"})
	require.NoError(t, err)
	require.Equal(t, "Procfile.prod", file)
	require.Equal(t, "local--down", local)
	// Unknown words in filename slots are literal names. The standard
	// flag package accepts repeated filenames and uses the final one.
	_, local, err = parseFiles([]string{"-f", "Procfile", "-l", "--not-an-option", "-l", "local"})
	require.NoError(t, err)
	require.Equal(t, "local", local)
	t.Setenv("GOALERT_DOWN", "")
	for _, file := range []string{"Procfile.integration", "custom-tasks"} {
		_, _, err = parseFiles([]string{"-f", file})
		require.ErrorIs(t, err, migratecli.ErrInvalidInput)
	}
}
