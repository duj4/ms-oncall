//go:build linux

package pgtest

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestPrivatePostgresRunGrant(t *testing.T) {
	dir, err := os.MkdirTemp("", "pgtest-proof-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	dir, err = filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	id := Identity{
		SocketDir: dir, Port: 5432, User: "synthetic", Database: "postgres",
		SystemID: "123456789", Marker: "pgtest_0123456789abcdef0123456789abcdef",
	}
	// This Unix listener is a connection probe. It has no PostgreSQL server
	// and does not send protocol messages or forward connections.
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: id.socketAddr(), Net: "unix"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	raw := id.URL(id.Database)
	t.Setenv("DB_URL", raw)
	a, err := AdmitTestProcess()
	require.NoError(t, err)
	require.Nil(t, a, "DB_URL alone cannot admit the test process")

	t.Setenv(LegacyOptIn, "1")
	_, err = AdmitTestProcess()
	require.ErrorIs(t, err, ErrRun)
	t.Setenv(ModeEnv, Isolated)
	data, err := json.Marshal(id)
	require.NoError(t, err)
	t.Setenv(IdentityEnv, string(data))
	_, err = AdmitTestProcess()
	require.ErrorIs(t, err, ErrRun, "syntactically valid but forged identity")

	t.Setenv("DB_URL", raw+"&dbname=other_db")
	_, err = AdmitTestProcess()
	require.ErrorIs(t, err, ErrTarget)
	t.Setenv("DB_URL", raw)
	t.Setenv("PGHOST", "/synthetic/default")
	_, err = AdmitTestProcess()
	require.ErrorIs(t, err, ErrEnv)
	require.NoError(t, os.Unsetenv("PGHOST"))

	a, err = Admit(raw, string(data))
	require.NoError(t, err)
	group, err := unix.Getpgid(0)
	require.NoError(t, err)
	cwd, err := os.Getwd()
	require.NoError(t, err)
	lease, err := a.PublishRun("^TestDifferent$", cwd, group)
	require.NoError(t, err)
	_, err = AdmitTestProcess()
	require.ErrorIs(t, err, ErrRun, "a stand-alone process cannot publish its own usable grant")

	_, err = (&Admission{runPattern: "^TestDifferent$"}).CheckSelection(t.Name())
	require.ErrorIs(t, err, ErrRun, "the actual test flags must match the grant")
	require.NoError(t, lease.Close())
	_, err = AdmitTestProcess()
	require.ErrorIs(t, err, ErrRun, "a closed grant has expired")

	a.runPattern = "^TestDifferent$"
	expired := &Database{admission: a, name: "not_an_owned_database", oid: 123}
	// Even cleanup goes through the same grant check before a dial.
	require.ErrorIs(t, expired.Drop(t.Context()), ErrRun)
	require.NoError(t, listener.SetDeadline(time.Now().Add(20*time.Millisecond)))
	_, err = listener.AcceptUnix()
	var netErr net.Error
	require.ErrorAs(t, err, &netErr)
	require.True(t, netErr.Timeout(), "negative controls reached the listener")
}
