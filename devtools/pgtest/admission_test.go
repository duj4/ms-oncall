package pgtest

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestPrivatePostgresURI(t *testing.T) {
	id := Identity{
		SocketDir: "/synthetic/socket space +%&",
		Port:      5432, User: "pgtest_user", Database: "postgres",
		SystemID: "123456789", Marker: "pgtest_0123456789abcdef0123456789abcdef",
	}
	admission := &Admission{id: id}
	for _, name := range []string{id.Database, "space name", "slash/name", "percent%+name?"} {
		raw := id.URL(name)
		require.True(t, strings.HasPrefix(raw, "postgresql:///") && !strings.HasPrefix(raw, "postgresql:////"))
		uri, err := ParseURI(raw)
		require.NoError(t, err)
		require.Empty(t, uri.Host)
		require.Equal(t, "/"+name, uri.Path)
		require.Equal(t, id.SocketDir, uri.Query().Get("host"))

		pool, err := admission.parse(raw, name)
		require.NoError(t, err)
		config := pool.ConnConfig
		network, address := pgconn.NetworkAddress(config.Host, config.Port)
		require.Equal(t, "unix", network)
		require.Equal(t, filepath.Join(id.SocketDir, ".s.PGSQL.5432"), address)
		require.Equal(t, id.User, config.User)
		require.Equal(t, name, config.Database)
		require.Empty(t, config.Password)
		require.Empty(t, config.Fallbacks)
		require.Nil(t, config.TLSConfig)
	}

	_, err := ParseURI("postgresql://postgres@?client_encoding=UTF8&sslmode=disable")
	require.NoError(t, err, "CI uses an explicit user with no authority host")
	_, err = ParseURI("postgresql:///?user=postgres&sslmode=disable")
	require.NoError(t, err, "legacy development URLs can specify user in the query")
	_, err = ParseURI("postgresql:/postgres?host=%2Fsynthetic%2Fsocket")
	require.ErrorIs(t, err, ErrURI)
}

func TestPrivatePostgresSocketReplacement(t *testing.T) {
	// Create the actual Unix socket so both the parsed and physical target pass.
	dir, err := os.MkdirTemp("", "pgtest-wire-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	socketDir, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	id := Identity{
		SocketDir: socketDir, Port: 5432, User: "pgtest_user", Database: "postgres",
		SystemID: "123456789", Marker: "pgtest_0123456789abcdef0123456789abcdef",
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: id.socketAddr(), Net: "unix"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	raw := id.URL(id.Database)
	encoded, err := json.Marshal(id)
	require.NoError(t, err)
	admission, err := Admit(raw, string(encoded))
	require.NoError(t, err)
	pool, err := admission.PoolConfig(raw, id.Database)
	require.NoError(t, err)
	_, err = pool.ConnConfig.DialFunc(t.Context(), "tcp", "127.0.0.1:5432")
	require.ErrorIs(t, err, ErrTarget)

	// A fresh socket at the same path is a different instance candidate.
	// Keep the old inode alive to make replacement unambiguous.
	require.NoError(t, os.Rename(id.socketAddr(), id.socketAddr()+".old"))
	replacement, err := net.ListenUnix("unix", &net.UnixAddr{Name: id.socketAddr(), Net: "unix"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = replacement.Close() })
	_, err = pool.ConnConfig.DialFunc(t.Context(), "unix", id.socketAddr())
	require.ErrorIs(t, err, ErrSocket)
	_, err = admission.Connect(t.Context(), raw, id.Database)
	require.ErrorIs(t, err, ErrSocket)
}
