package main

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Run the actual parse-time check. Stop at the generated include, before
// Make can build dependencies or run any service or database command.
func TestMakeMigrationCheck(t *testing.T) {
	if os.Getenv("GOALERT_MAKE_TEST") == "child" {
		_, check, err := parseOptions(flag.Args())
		require.NoError(t, err)
		require.True(t, check)
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("requires GNU Make and Bash")
	}
	exe, err := os.Executable()
	require.NoError(t, err)
	const tool = `#!/bin/sh
test "$1 $2 $3" = 'tool goalert-migrate -check' || exit 1
shift 2
exec "$TEST_EXE" -test.run='^TestMakeMigrationCheck$' -- "$@" >&2
`
	for _, tc := range []struct {
		name, env, dot string
		args           []string
		allow          bool
	}{
		{"omitted", "", "", []string{"start-swo"}, true},
		{"CI role", "0", "", []string{"check-test-input", "CI=1"}, false},
		{"default", "", "", []string{".DEFAULT_GOAL=./start-swo", "GOALERT_API_ONLY=0"}, false},
		{"late default", "", "", []string{"MAKEFLAGS=.DEFAULT_GOAL=start-swo", "GOALERT_API_ONLY=0"}, false},
		{"explicit goal", "false", "", []string{".DEFAULT_GOAL=start-swo", "reset-integration"}, true},
		{"late whitespace", "0", "", []string{"GNUMAKEFLAGS=.DEFAULT_GOAL=\vstart-swo"}, false},
		{"deferred goal", "0", "", []string{"MAKEFLAGS=$(CHOICE)", "CHOICE=.DEFAULT_GOAL=start-swo"}, false},
		{"deferred flags", "", "", []string{"reset-integration", "MAKEFLAGS=$(CHOICE)", "CHOICE=GOALERT_API_ONLY=bad"}, false},
		{"deferred name", "", "", []string{"NAME=GOALERT_API_ONLY", "$(NAME)=bad", "GOALERT_API_ONLY=1", "start-swo"}, false},
		{"escaped text", "1", "", []string{"MFLAGS=NOTE=demo\\ GOALERT_API_ONLY=0", "cy-wide-prod-run"}, true},
		{"quoted text", "1", "", []string{`MFLAGS=NOTE="demo GOALERT_API_ONLY=0"`, "cy-wide-prod-run"}, true},
		{"empty then append", "0", "", []string{"MAKEFLAGS=.DEFAULT_GOAL= .DEFAULT_GOAL+=start-swo"}, false},
		{"append goal", "bad", "", []string{".DEFAULT_GOAL=", "GNUMAKEFLAGS=.DEFAULT_GOAL+=reset-integration"}, false},
		{"combined mode", "", "", []string{"MAKEFLAGS=GOALERT_API_ONLY=1 GOALERT_API_ONLY+=true", "start-swo"}, false},
		{"recursive append", "", "", []string{"MAKEFLAGS=GOALERT_API_ONLY+=1", "postgres-reset"}, false},
		{"replacement", "", "", []string{"MAKEFLAGS=GOALERT_API_ONLY+=true GOALERT_API_ONLY=1", "cy-wide-prod-run"}, true},
		{"combined path", "", "", []string{"MAKEOVERRIDES=PROD_CY_PROC=free PROD_CY_PROC+=sample", "cy-wide-prod-run"}, false},
		{"empty append", "0", "", []string{"MAKEFLAGS=.DEFAULT_GOAL=start-swo .DEFAULT_GOAL+="}, false},
		{"empty append across flags", "bad", "", []string{"GNUMAKEFLAGS=.DEFAULT_GOAL=reset-integration", "MAKEFLAGS=.DEFAULT_GOAL+=\\ "}, false},
		{"override append", "", "", []string{"MAKEOVERRIDES=GOALERT_API_ONLY+=true", "postgres-reset"}, true},
		{"override with initial value", "", "", []string{"MAKEOVERRIDES=GOALERT_API_ONLY+=true", "GNUMAKEFLAGS=GOALERT_API_ONLY=true", "postgres-reset"}, false},
		{"inherited initial", "", "", []string{"MAKEOVERRIDES=GOALERT_API_ONLY+=true", "postgres-reset"}, false},
		{"replaced propagation", "", "", []string{"MAKEOVERRIDES=GOALERT_API_ONLY+=true", "MAKEFLAGS=NOTE=here", "cy-wide-prod-run"}, true},
		{"inherited automatic", "", "", []string{"cy-wide-prod-run"}, true},
		{"nested default", "0", "", []string{"GNUMAKEFLAGS=MAKEFLAGS=.DEFAULT_GOAL=start-swo"}, false},
		{"nested late", "", "", []string{"MAKEFLAGS=GOALERT_API_ONLY=true MAKEOVERRIDES=GOALERT_API_ONLY+=true", "postgres-reset"}, false},
		{"nested initial", "1", "", []string{"MAKEOVERRIDES=MAKEOVERRIDES=GOALERT_API_ONLY+=true", "cy-wide-prod-run"}, false},
		{"nested alone", "", "", []string{"GNUMAKEFLAGS=MAKEOVERRIDES=GOALERT_API_ONLY+=true", "postgres-reset"}, true},
		{"nested replacement", "1", "", []string{"MAKEFLAGS=MAKEOVERRIDES=GOALERT_API_ONLY=true", "postgres"}, true},
		{"options only", "1", "", []string{"MAKEFLAGS=-s", "MAKEOVERRIDES=GOALERT_API_ONLY+=true", "reset-integration"}, false},
		{"replaced flags", "1", "", []string{"MAKEOVERRIDES=GOALERT_API_ONLY+=true", "MAKEFLAGS=NOTE=plain", "GNUMAKEFLAGS=MAKEFLAGS=-s", "reset-integration"}, false},
		{"conditional flags", "1", "", []string{"MAKEOVERRIDES=GOALERT_API_ONLY+=true", "GNUMAKEFLAGS=MAKEFLAGS?=NOTE=plain", "MAKEFLAGS=-s", "start-swo"}, false},
		{"nested mode and flags", "", "", []string{"MAKEOVERRIDES=GOALERT_API_ONLY+=false", "MAKEFLAGS=NOTE=value", "GNUMAKEFLAGS=GOALERT_API_ONLY=false MAKEFLAGS:=-s", "reset-integration"}, false},
		{"replaced options", "1", "", []string{"MAKEOVERRIDES=GOALERT_API_ONLY+=true", "MAKEFLAGS=-s", "GNUMAKEFLAGS=MAKEFLAGS=NOTE=plain", "start-swo"}, true},
		{"forwarded options", "1", "", []string{"MAKEOVERRIDES=GOALERT_API_ONLY+=true", "MAKEFLAGS=NOTE=text MAKEFLAGS=-s", "reset-integration"}, false},
		{"forwarded assignment", "1", "", []string{"MAKEOVERRIDES=GOALERT_API_ONLY+=true", "MAKEFLAGS=-s MAKEFLAGS=NOTE=text", "reset-integration"}, true},
		{"extra goal", "false", "", []string{"MFLAGS=start-swo", "cy-mobile-prod-run"}, false},
		{"recursive conflict", "false", "", []string{"MFLAGS='GOALERT_API_ONLY=true'", "cy-wide-prod-run"}, false},
		{"ordinary task", "false", "", []string{"MFLAGS=PROD_CY_PROC=Procfile.swo", "start-prod"}, true},
		{"masked goal", "", "", []string{"MAKECMDGOALS=help", "GOALERT_API_ONLY=bad", "start-swo"}, false},
		{"flags", "", "", []string{"MAKEFLAGS=GOALERT_API_ONLY=bad", "reset-integration"}, false},
		{"flags role", "", "", []string{"GNUMAKEFLAGS=GOALERT_API_ONLY=0", "start-swo"}, false},
		{"override", "", "", []string{"MAKEOVERRIDES=GOALERT_DOWN=init", "postgres-reset"}, false},
		{"append", "", "", []string{"GOALERT_API_ONLY+=0", "GOALERT_API_ONLY=1", "start-swo"}, false},
		{"line break", "", "", []string{"\nGOALERT_API_ONLY=0", "GOALERT_API_ONLY=true", "start-swo"}, false},
		{"form feed", "", "", []string{"\fGOALERT_API_ONLY=bad", "GOALERT_API_ONLY=true", "reset-swo"}, false},
		{"leading value space", "", "", []string{"GOALERT_API_ONLY=\v0", "reset-swo"}, true},
		{"other name", "", "", []string{"GOALERT_API_ONLY\r=bad", "reset-swo"}, true},
		{"conditional", "", "", []string{" GOALERT_API_ONLY?=bad", "GOALERT_API_ONLY=True", "test-all"}, false},
		{"empty", "", "", []string{"GOALERT_API_ONLY=", "reset-integration"}, false},
		{"invalid", "", "", []string{"GOALERT_API_ONLY=bad", "playwright-ui"}, false},
		{"literal", "", "", []string{"GOALERT_API_ONLY=$(file >unexpected)true", "test-all"}, false},
		{"mixed", "", "true", []string{"GOALERT_API_ONLY=0", "start-integration", "test-all"}, false},
		{"inherited", "1", "", []string{"GOALERT_API_ONLY=false", "cy-wide-prod-run"}, false},
		{"fixed", "false", "", []string{"start-swo"}, false},
		{"file", "", "F", []string{"reset-swo", "start-swo"}, false},
		{"compatible", "1", "T", []string{"GOALERT_API_ONLY=True", "start-swo"}, true},
		{"independent", "", "false", []string{"GOALERT_API_ONLY=0", "reset-swo"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "devtools/scripts"), 0700))
			for _, path := range []string{"Makefile", "devtools/scripts/check-migration.sh"} {
				b, err := os.ReadFile(filepath.Join("../../..", path))
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(dir, path), b, 0600))
			}
			require.NoError(t, os.WriteFile(filepath.Join(dir, "go"), []byte(tool), 0700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "Makefile.binaries.mk"), []byte("$(error reached generated rules)\n"), 0600))
			if tc.dot != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, ".env"), []byte("GOALERT_API_ONLY="+tc.dot), 0600))
			}
			cmd := exec.CommandContext(t.Context(), "make", append([]string{"-j2"}, tc.args...)...)
			cmd.Dir = dir
			for _, entry := range cmd.Environ() {
				key, _, _ := strings.Cut(entry, "=")
				switch key {
				case "GOALERT_API_ONLY", "GOALERT_UP", "GOALERT_DOWN", "MAKEFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKEOVERRIDES", "MFLAGS", "MAKECMDGOALS":
					continue
				}
				cmd.Env = append(cmd.Env, entry)
			}
			cmd.Env = append(cmd.Env, "PATH="+dir+":"+os.Getenv("PATH"), "GOALERT_MAKE_TEST=child", "TEST_EXE="+exe)
			if tc.name == "inherited initial" || tc.name == "replaced propagation" || tc.name == "inherited automatic" {
				cmd.Env = append(cmd.Env, "MAKEFLAGS=GOALERT_API_ONLY=true")
			}
			if tc.name == "inherited automatic" {
				cmd.Env = append(cmd.Env, "MAKEOVERRIDES=GOALERT_API_ONLY+=true")
			}
			if tc.name == "CI role" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "Procfile.swo"), nil, 0600))
				cmd.Env = append(cmd.Env, "MAKEFLAGS=-e", "PROD_CY_PROC=Procfile.swo")
			}
			if tc.env != "" {
				cmd.Env = append(cmd.Env, "GOALERT_API_ONLY="+tc.env)
			}
			out, err := cmd.CombinedOutput()
			require.Error(t, err)
			require.NoFileExists(t, filepath.Join(dir, "unexpected"))
			if tc.allow {
				require.Contains(t, string(out), "reached generated rules")
			} else {
				require.Contains(t, string(out), "Invalid automatic migration input")
				require.NotContains(t, string(out), "reached generated rules")
			}
		})
	}
}
