// Package pgtest defines the connection boundary for task-owned PostgreSQL
// smoke tests. It is shared by the private cluster runner and the smoke harness.
package pgtest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	ModeEnv     = "GOALERT_PGTEST_MODE"
	IdentityEnv = "GOALERT_PGTEST_IDENTITY"
	MailpitEnv  = "GOALERT_PGTEST_MAILPIT"
	Isolated    = "isolated"
)

var (
	ErrURI      = errors.New("invalid PostgreSQL connection configuration")
	ErrIdentity = errors.New("invalid or missing private PostgreSQL task identity")
	ErrTarget   = errors.New("PostgreSQL connection does not match the private task target")
	ErrEnv      = errors.New("inherited PostgreSQL settings are forbidden in isolated mode")
	ErrSocket   = errors.New("private PostgreSQL socket unavailable or changed")
	ErrInstance = errors.New("private PostgreSQL instance identity did not match")
)

// Identity is recorded independently of DB_URL by the process that owns the
// socket and initializes the cluster.
type Identity struct {
	SocketDir string
	Port      uint16
	User      string
	Database  string
	SystemID  string
	Marker    string
}

var roleName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
var clusterMarker = regexp.MustCompile(`^pgtest_[a-f0-9]{32}$`)

func (id Identity) valid() bool {
	systemID, err := strconv.ParseUint(id.SystemID, 10, 64)
	return err == nil && systemID != 0 && id.Port != 0 && roleName.MatchString(id.User) &&
		validDBName(id.Database) && clusterMarker.MatchString(id.Marker) &&
		filepath.IsAbs(id.SocketDir) && filepath.Clean(id.SocketDir) == id.SocketDir &&
		id.SocketDir != "/" && !strings.ContainsAny(id.SocketDir, ",\x00\n\r") &&
		len(id.socketAddr()) < 104
}

func validDBName(name string) bool {
	return name != "" && len(name) <= 63 && !strings.ContainsAny(name, "\x00\n\r") && !strings.HasPrefix(name, "/")
}

func (id Identity) socketAddr() string {
	_, address := pgconn.NetworkAddress(id.SocketDir, id.Port)
	return address
}

func (id Identity) parameters() url.Values {
	return url.Values{
		"host":            {id.SocketDir},
		"port":            {strconv.FormatUint(uint64(id.Port), 10)},
		"user":            {id.User},
		"sslmode":         {"disable"}, // The only permitted transport is a private Unix socket.
		"require_auth":    {"none"},    // Peer authentication sends no client credentials.
		"passfile":        {""},        // Override pgx's default; opening an empty path cannot read a file.
		"connect_timeout": {"5"},
	}
}

// URL constructs a PostgreSQL URL with an explicit empty authority.
func (id Identity) URL(database string) string {
	return "postgresql:///" + url.PathEscape(database) + "?" + id.parameters().Encode()
}

// ParseURI accepts the URL form supported by pgx, including the legacy CI URL
// with an empty host. A malformed URL never reaches pgx's keyword/value parser.
func ParseURI(raw string) (*url.URL, error) {
	if !strings.HasPrefix(raw, "postgres://") && !strings.HasPrefix(raw, "postgresql://") {
		return nil, ErrURI
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || strings.Contains(raw, "#") {
		return nil, ErrURI
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || (u.Host == "" && u.User == nil && strings.Trim(u.Path, "/") == "" && len(query) == 0) {
		return nil, ErrURI
	}
	return u, nil
}

// Admission fixes the identity and pins the private directory and socket
// entries for the lifetime of one runner or test process.
type Admission struct {
	id         Identity
	directory  os.FileInfo
	socket     os.FileInfo
	runPattern string
}

// Admit checks the exact input with the same pgx parser used by the harness,
// before pinning the socket. It does not connect.
func Admit(raw, encodedIdentity string) (*Admission, error) {
	a, err := prepareAdmission(raw, encodedIdentity)
	if err != nil {
		return nil, err
	}
	if _, err := a.parse(raw, a.id.Database); err != nil {
		return nil, err
	}
	return a, nil
}

// Prepare the filesystem-bound target without running the driver parser.
// Test processes must first verify a live Runner grant.
func prepareAdmission(raw, encodedIdentity string) (*Admission, error) {

	if raw == "" {
		return nil, ErrURI
	}
	var id Identity
	decoder := json.NewDecoder(strings.NewReader(encodedIdentity))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&id) != nil || decoder.Decode(new(any)) != io.EOF || !id.valid() {
		return nil, ErrIdentity
	}
	a := &Admission{id: id}
	if _, err := a.validateURI(raw, id.Database); err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(id.SocketDir)
	if err != nil || resolved != id.SocketDir {
		return nil, ErrSocket
	}
	a.directory, err = os.Lstat(id.SocketDir)
	if err != nil || !a.directory.IsDir() || a.directory.Mode().Perm()&0077 != 0 {
		return nil, ErrSocket
	}
	a.socket, err = os.Lstat(id.socketAddr())
	if err != nil || a.socket.Mode()&os.ModeSocket == 0 {
		return nil, ErrSocket
	}
	return a, nil
}

func (a *Admission) Database() string { return a.id.Database }

func rejectInheritedSettings() error {
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "PG") {
			return ErrEnv
		}
	}
	return nil
}

func (a *Admission) validateURI(raw, expectedDatabase string) (string, error) {
	u, err := ParseURI(raw)
	if err != nil {
		return "", err
	}
	database := strings.TrimPrefix(u.Path, "/")
	if u.Host != "" || u.User != nil || !validDBName(database) ||
		(expectedDatabase != "" && expectedDatabase != database) {
		return "", ErrTarget
	}
	query := u.Query() // ParseURI already checked the encoding.
	expected := a.id.parameters()
	if len(query) != len(expected) {
		return "", ErrTarget
	}
	for key, values := range expected {
		actual := query[key]
		if len(actual) != 1 || actual[0] != values[0] {
			return "", ErrTarget
		}
	}
	if err := rejectInheritedSettings(); err != nil {
		return "", err
	}

	return database, nil
}

func (a *Admission) parse(raw, expectedDatabase string) (*pgxpool.Config, error) {
	database, err := a.validateURI(raw, expectedDatabase)
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.ParseConfig(raw)
	if err != nil {
		return nil, ErrURI
	}
	cfg := pool.ConnConfig
	network, address := pgconn.NetworkAddress(cfg.Host, cfg.Port)
	if network != "unix" || address != a.id.socketAddr() || cfg.Host != a.id.SocketDir ||
		cfg.Port != a.id.Port || cfg.User != a.id.User || cfg.Database != database ||
		cfg.Password != "" || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 ||
		cfg.ValidateConnect != nil || cfg.RequireAuth != "none" || len(cfg.RuntimeParams) != 0 {
		return nil, ErrTarget
	}
	return pool, nil
}

func (a *Admission) checkSocket() error {
	dir, err := os.Lstat(a.id.SocketDir)
	if err != nil || !os.SameFile(a.directory, dir) || dir.Mode().Perm()&0077 != 0 {
		return ErrSocket
	}
	socket, err := os.Lstat(a.id.socketAddr())
	if err != nil || !os.SameFile(a.socket, socket) {
		return ErrSocket
	}
	return nil
}

func (a *Admission) PoolConfig(raw, database string) (*pgxpool.Config, error) {
	pool, err := a.parse(raw, database)
	if err != nil {
		return nil, err
	}
	if err := a.checkSocket(); err != nil {
		return nil, err
	}
	cfg := pool.ConnConfig
	dial := cfg.DialFunc
	cfg.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "unix" || address != a.id.socketAddr() {
			return nil, ErrTarget
		}
		if err := a.checkSocket(); err != nil {
			return nil, err
		}
		if a.runPattern != "" {
			if pattern, err := a.testRun(); err != nil || pattern != a.runPattern {
				return nil, ErrRun
			}
		}
		return dial(ctx, network, address)
	}
	expectedDB := cfg.Database
	cfg.AfterConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		return a.verify(ctx, conn, expectedDB)
	}
	return pool, nil
}

func (a *Admission) Connect(ctx context.Context, raw, database string) (*pgx.Conn, error) {
	cfg, err := a.PoolConfig(raw, database)
	if err != nil {
		return nil, err
	}
	return pgx.ConnectConfig(ctx, cfg.ConnConfig)
}

func (a *Admission) Derive(database string) (string, error) {
	if database == "" {
		database = a.id.Database
	}
	raw := a.id.URL(database)
	if _, err := a.PoolConfig(raw, database); err != nil {
		return "", err
	}
	return raw, nil
}

func (a *Admission) verify(ctx context.Context, conn *pgconn.PgConn, database string) error {
	results, err := conn.Exec(ctx, `SELECT system_identifier::text, current_setting('cluster_name'),
		current_database(), session_user::text,
		inet_server_addr() IS NULL AND current_setting('listen_addresses') = ''
		FROM pg_catalog.pg_control_system()`).ReadAll()
	if err != nil || len(results) != 1 || len(results[0].Rows) != 1 {
		return ErrInstance
	}
	row := results[0].Rows[0]
	if len(row) != 5 || string(row[0]) != a.id.SystemID || string(row[1]) != a.id.Marker ||
		string(row[2]) != database || string(row[3]) != a.id.User || string(row[4]) != "t" {
		return ErrInstance
	}
	return nil
}
