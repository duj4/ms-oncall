package main

import (
	"os"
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
		{"-f", "Procfile.swo", "--", "down", "init"},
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
	file, local, err := parseFiles([]string{"-f", "Procfile.swo", "-l", "local--down"})
	require.NoError(t, err)
	require.Equal(t, "Procfile.swo", file)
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

func TestFixedRoles(t *testing.T) {
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile("Procfile.swo", nil, 0600))
	require.NoError(t, os.Link("Procfile.swo", "alias"))
	require.NoError(t, os.Mkdir("repo", 0700))
	require.NoError(t, os.WriteFile("repo/Procfile.swo", nil, 0600))
	require.NoError(t, os.Link("repo/Procfile.swo", "repo/alias"))
	t.Setenv("GOALERT_API_ONLY", "false")
	for _, args := range [][]string{
		{"-f", "./Procfile.swo"},
		{"-f", "alias"},
		{"-f", "repo/Procfile.swo"},
		{"-f", "repo/alias"},
		{"-f", "custom", "-l", "repo/Procfile.swo"},
		{"-f", "custom", "-l", "Procfile.swo"},
	} {
		_, _, err := parseFiles(args)
		require.ErrorIs(t, err, migratecli.ErrInvalidInput)
	}

	_, _, err := parseFiles([]string{"-f", "Procfile.swo", "-f", "custom", "-l", "--not-an-option"})
	require.NoError(t, err)
	t.Setenv("GOALERT_API_ONLY", "1")
	_, _, err = parseFiles([]string{"-f", "Procfile.swo"})
	require.NoError(t, err)
}
