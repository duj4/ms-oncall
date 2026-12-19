package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/keyring"
)

// Exercise the real command, including Cobra, logging and process exit.
// No server, inherited database configuration or application secrets are needed.
func TestCommandProcess(t *testing.T) {
	if os.Getenv("TEST_COMMAND_CHILD") != "yes" {
		return
	}
	if file := os.Getenv("TEST_COMMAND_FILE"); file != "" {
		viper.SetConfigFile(file)
	}
	os.Args = append([]string{"goalert"}, os.Args[3:]...)
	main()
	os.Exit(0)
}

func command(t *testing.T, dir string, args, env []string, want int, markers ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestCommandProcess$", "--"}, args...)...)
	child.Dir = dir
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "GOALERT_") && !strings.HasPrefix(v, "TEST_COMMAND_") && !strings.HasPrefix(v, "PG") && !strings.HasPrefix(v, "DB_URL=") {
			child.Env = append(child.Env, v)
		}
	}
	child.Env = append(child.Env, "TEST_COMMAND_CHILD=yes")
	child.Env = append(child.Env, env...)
	var out, diag bytes.Buffer
	child.Stdout = &out
	child.Stderr = &diag
	err := child.Run()
	require.NoError(t, ctx.Err())
	if want == 0 {
		require.NoError(t, err)
	} else {
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit)
		require.Equal(t, want, exit.ExitCode())
	}
	for _, stream := range []string{out.String(), diag.String()} {
		for _, marker := range markers {
			b := []byte(marker)
			decimal := fmt.Sprintf("%v", b)
			for _, pattern := range []string{
				marker, decimal, fmt.Sprintf("%#v", b), strings.ReplaceAll(decimal, " ", ","),
				hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)),
				base64.RawStdEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b),
			} {
				if strings.Contains(stream, pattern) {
					t.Fatal("sensitive command output")
				}
			}
		}
	}
	return out.String() + diag.String()
}

func TestReEncryptDiagnostics(t *testing.T) {
	const old = "syntheticFallback-7xK2Lw"
	const active = "syntheticCurrent-3Pz9fB"
	for _, tc := range []struct {
		name, key, fallback string
		allow               bool
	}{
		{"fallback only", "", old, false}, {"both", active, old, false}, {"empty", "", "", false}, {"allowed", "", old, true}, {"allowed empty", "", "", true},
	} {
		for _, mode := range []string{"", "--verbose", "--json", "--stack-traces"} {
			t.Run(tc.name+mode, func(t *testing.T) {
				// A deliberately invalid port stops admitted inputs before dialing.
				args := []string{"re-encrypt", "--db-url=postgres://localhost:invalid/test", "--data-encryption-key=" + tc.key, "--data-encryption-key-old=" + tc.fallback}
				if tc.allow {
					args = append(args, "--allow-empty-data-encryption-key")
				}
				if mode != "" {
					args = append(args, mode)
				}
				output := command(t, t.TempDir(), args, nil, 1, old, active)
				if tc.key == "" && !tc.allow {
					require.Contains(t, output, "Must not be empty")
					require.Contains(t, output, "--allow-empty-data-encryption-key")
					require.NotContains(t, output, "connect to postgres")
				} else {
					require.Contains(t, output, "connect to postgres")
				}
			})
		}
	}
	prior := keyring.Keys{[]byte(old)}
	keys := keyring.Keys{[]byte(active), []byte(old)}
	data := []byte("synthetic payload")
	cipher, err := prior.Encrypt("TEST", data)
	require.NoError(t, err)
	plain, label, err := keys.Decrypt(cipher)
	require.NoError(t, err)
	require.Equal(t, data, plain)
	rotated, err := keys.Encrypt(label, plain)
	require.NoError(t, err)
	got, _, err := keys[:1].Decrypt(rotated)
	require.NoError(t, err)
	require.Equal(t, data, got)
}

func TestSecondaryDatabaseRejected(t *testing.T) {
	sentinel, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer sentinel.Close()
	const secret = "syntheticAddress-Zp7Lq"
	address := "postgres://fixture:" + secret + "@" + sentinel.Addr().String() + "/fixture?sslmode=disable"
	mainFlag := "--db-url=" + address
	next := "--db-url-next=" + address
	// An occupied monitoring port distinguishes early rejection from any
	// attempt to initialize the auxiliary listeners.
	port := "--listen-prometheus=" + sentinel.Addr().String()
	for _, tc := range []struct {
		name       string
		args, env  []string
		file, data string
	}{
		{"root", []string{port, next}, nil, "", ""},
		{"empty", []string{"--db-url-next=", "--api-only"}, nil, "", ""},
		{"split", []string{"migrate", "--db-url-next", address, "--up=init"}, nil, "", ""},
		{"masked", []string{"--region-name", next, "--region-name=ok"}, nil, "", ""},
		{"repeated", []string{next, "--db-url-next=", "migrate"}, nil, "", ""},
		{"after separator", []string{"add-user", "--", next}, nil, "", ""},
		{"mixed", []string{next, "migrate", "--down"}, []string{"GOALERT_DB_URL_NEXT="}, "", ""},
		{"masked file", []string{"migrate", "--up=init"}, []string{"GOALERT_DB_URL=" + address}, "config.json", `{"db-url-next":"first","db-url-next":null}`},
		{"monitor", []string{"monitor"}, []string{"GOALERT_DB_URL_NEXT="}, "", ""},
		{"export", []string{"export-migrations", next}, nil, "", ""},
		{"get", []string{"get-config"}, []string{"GOALERT_DB_URL_NEXT=" + address}, "", ""},
		{"set", []string{"set-config", "--data", next}, nil, "", ""},
		{"api", []string{"--api-only", port}, []string{"GOALERT_DB_URL_NEXT="}, "", ""},
		{"re-encrypt", []string{"re-encrypt"}, []string{"GOALERT_DB_URL_NEXT="}, "", ""},
		{"dotenv", []string{"self-test", "--offline"}, nil, ".env", "GOALERT_DB_URL_NEXT=" + address + "\nGOALERT_DB_URL_NEXT=\n"},
		{"json", []string{"migrate"}, nil, "config.json", `{"DB-URL-NEXT":null,"db-url-next":""}`},
		{"yaml", []string{port}, nil, "config.yaml", "db-url-next: " + address + "\n"},
		{"toml", []string{"add-user"}, nil, "config.toml", `db-url-next = ""`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.file != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.data), 0600))
				if tc.file != ".env" {
					tc.env = append(tc.env, "TEST_COMMAND_FILE="+tc.file)
				}
			}
			output := command(t, dir, append([]string{mainFlag}, tc.args...), tc.env, 1, secret, address)
			require.Contains(t, output, "secondary database configuration is no longer supported")
		})
	}
	require.NoError(t, sentinel.(*net.TCPListener).SetDeadline(time.Now().Add(100*time.Millisecond)))
	c, err := sentinel.Accept()
	if c != nil {
		c.Close()
		t.Fatal("database dial before rejection")
	}
	var timeout net.Error
	require.ErrorAs(t, err, &timeout)
	require.True(t, timeout.Timeout())
	for _, value := range []string{"literal--db-url-next=value", "-db-url-next=value", "--db-url-next=value"} {
		output := command(t, t.TempDir(), []string{"version", "--data-encryption-key=" + value}, nil, 0)
		require.NotContains(t, output, "no longer supported")
	}
}
