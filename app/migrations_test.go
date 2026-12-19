package app

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/joho/godotenv"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/migrate/migratecli"
	"github.com/target/goalert/test/smoke/migratetest"
)

func TestMigrationInput(t *testing.T) {
	invalid := migratecli.ErrInvalidInput
	for _, tc := range []struct {
		name, config, dotenv string
		args, env            []string
		want                 string
		cause                error
	}{
		{name: "automatic"},
		{name: "up", args: []string{"--up", "init"}, want: "init"},
		{name: "env", env: []string{"GOALERT_UP", "init"}, want: "init"},
		{name: "file", config: "up: users-table", want: "users-table"},
		{name: "empty", args: []string{"--up="}, cause: invalid},
		{name: "empty-env", env: []string{"GOALERT_UP", ""}, cause: invalid},
		{name: "empty-dotenv", dotenv: "GOALERT_UP=", cause: invalid},
		{name: "empty-file", config: "up: ''", cause: invalid},
		{name: "empty-map", config: "up: {}", cause: invalid},
		{name: "down-map", config: "down: {}", cause: invalid},
		{name: "null-file", config: "up: null", cause: invalid},
		{name: "null-down", config: "down: null", cause: invalid},
		{name: "wrong-type", config: "up: true", cause: invalid},
		{name: "dot-duplicate", dotenv: "GOALERT_UP=\nexport GOALERT_UP=init", cause: invalid},
		{name: "env-masked", env: []string{"GOALERT_DOWN", "init"}, dotenv: "GOALERT_UP=init", cause: invalid},
		{name: "dot-conflict", dotenv: "GOALERT_UP=init", env: []string{"GOALERT_UP", "users-table"}, cause: invalid},
		{name: "masked", config: "down: init", args: []string{"--up=users-table"}, cause: invalid},
		{name: "env-down", env: []string{"GOALERT_DOWN", ""}, args: []string{"--up=init"}, cause: invalid},
		{name: "dot-down", dotenv: "GOALERT_DOWN=\nGOALERT_UP=init", cause: invalid},
		{name: "repeated-up", args: []string{"--up=", "--up=init"}, cause: invalid},
		{name: "sources", config: "up: init", args: []string{"--up=users-table"}, cause: invalid},
		{name: "extra", args: []string{"down", "init"}, cause: invalid},
		{name: "unknown", args: []string{"--up=none"}, cause: migrate.ErrUnknownTarget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			cfg := viper.New()
			if tc.config != "" {
				require.NoError(t, os.WriteFile("config.yaml", []byte(tc.config), 0600))
				cfg.SetConfigFile("config.yaml")
			}
			if tc.dotenv != "" {
				require.NoError(t, os.WriteFile(".env", []byte(tc.dotenv), 0600))
			}
			if tc.env != nil {
				t.Setenv(tc.env[0], tc.env[1])
			}
			cmd := new(cobra.Command)
			registerMigrationFlags(new(cobra.Command), cmd)
			require.NoError(t, cmd.ParseFlags(tc.args))
			got, err := migrationTarget(cfg, cmd, cmd.Flags().Args(), false)
			require.ErrorIs(t, err, tc.cause)
			require.Equal(t, tc.want, got)
			if tc.want != "" {
				_, err = migrationTarget(cfg, cmd, cmd.Flags().Args(), true)
				if len(tc.args) == 0 {
					require.ErrorIs(t, err, invalid)
				}
			}
		})
	}
}

// Exercise the same autoload and file decoders as startup, without a
// database or a command callback. Never use a later value to mask an error.
func TestMigrationSources(t *testing.T) {
	for _, tc := range []struct {
		name, file, data, target string
		invalid                  bool
	}{
		{"bare-up", ".env", "GOALERT_UP", "", true},
		{"bare-down", ".env", "export GOALERT_DOWN", "", true},
		{"masked-bare", ".env", "GOALERT_UP=init\r\nGOALERT_DOWN", "", true},
		{"missing-assignment", ".env", "GOALERT_UP unknown", "", true},
		{"missing-delimiter", ".env", "GOALERT_DOWN other=value", "", true},
		{"valid-bare-text", ".env", "NOTE='a\nGOALERT_DOWN'\r\n# GOALERT_UP", "", false},
		{"same-line-empty", ".env", "GOALERT_UP='' GOALERT_UP=init", "", true},
		{"same-line-unknown", ".env", "GOALERT_UP=\"unknown\"GOALERT_UP=init", "", true},
		{"vertical-space", ".env", "GOALERT_UP=unknown\n\vGOALERT_UP=init", "", true},
		{"colon", ".env", "GOALERT_UP: 'init'\nexport GOALERT_UP: init", "", true},
		{"masked-down", ".env", "GOALERT_DOWN='' GOALERT_UP=init", "", true},
		{"valid-literal", ".env", "TEXT='down\nGOALERT_UP=ignored\nGOALERT_UP=ignored'", "", false},
		{"expansion", ".env", "V=init\nGOALERT_UP=$V\nNOTE=$GOALERT_UP\n# GOALERT_UP=ignored", "init", false},
		{"literal-and-key", ".env", "T='\\'down\nGOALERT_UP=ignored' GOALERT_UP=init", "init", false},
		{"similar-keys", ".env", "GOALERT_UP_1_=x\nGOALERT_UP=init\nXGOALERT_UP=init", "init", false},
		{"duplicate", "config.json", "{\"up\":\"\",\"up\":\"init\"}", "", true},
		{"escaped", "config.json", "{\"\\u0075p\":null,\"UP\":\"init\"}", "", true},
		{"nested", "config.json", "{\"nested\":{\"up\":\"down\"},\"up\":\"init\"}", "init", false},
		{"null", "config.json", "{\"DOWN\":null}", "", true},
		{"mixed", "config.yaml", "UP: ''\nup: init", "", true},
		{"dotted", "config.yaml", "Up.bad: init", "", true},
		{"toml", "config.toml", "UP='init'\nup='init'", "", true},
		{"toml-valid", "config.toml", "UP='init'\ntext='down'", "init", false},
		{"viper-up-eof", "config.env", "UP", "", true},
		{"viper-down-eof", "config.env", "DOWN", "", true},
		{"viper-dotenv", "config.env", "UP=\nUP=init", "", true},
		{"viper-literal", "config.env", "TEXT='down UP='\nUP=init", "init", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			require.NoError(t, os.WriteFile(tc.file, []byte(tc.data), 0600))
			cfg := viper.New()
			if tc.file == ".env" {
				// Load only the migration keys, never unrelated fixture values.
				values, err := godotenv.Read()
				require.NoError(t, err)
				for _, key := range []string{"GOALERT_UP", "GOALERT_DOWN"} {
					if v, ok := values[key]; ok {
						t.Setenv(key, v)
					}
				}
			} else {
				cfg.SetConfigFile(tc.file)
			}
			sub := new(cobra.Command)
			registerMigrationFlags(new(cobra.Command), sub)
			got, err := migrationTarget(cfg, sub, nil, false)
			if tc.invalid {
				require.ErrorIs(t, err, migratecli.ErrInvalidInput)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.target, got)
		})
	}
}

func TestMigrationOptions(t *testing.T) {
	// Inspect the real flag sets, including hidden options.
	for _, cmd := range []*cobra.Command{RootCmd, migrateCmd} {
		require.Nil(t, cmd.Flags().Lookup("down"))
		require.Nil(t, cmd.PersistentFlags().Lookup("down"))
		require.NotContains(t, cmd.UsageString(), "--down")
	}
	require.NotNil(t, migrateCmd.Flags().Lookup("up"))
	require.Contains(t, migrateCmd.UsageString(), "--up")

	// Every old target must fail at flag parsing, before configuration or execution.
	for _, name := range append(migrate.Names(), "", "unknown") {
		root, sub := new(cobra.Command), new(cobra.Command)
		registerMigrationFlags(root, sub)
		err := sub.ParseFlags([]string{"--down=" + name})
		require.ErrorContains(t, err, "unknown flag: --down")
	}
}

func TestMigrationExecutionSources(t *testing.T) {
	for _, tc := range []struct {
		name, dot, config   string
		env                 []string
		args                []string
		export, bad, verify bool
		wantDir             string
	}{
		{name: "first-true", dot: "GOALERT_API_ONLY=true\nGOALERT_API_ONLY=false", bad: true},
		{name: "last-true", dot: "GOALERT_API_ONLY=false\r\nGOALERT_API_ONLY=true", bad: true},
		{name: "middle", dot: "GOALERT_API_ONLY=1\nGOALERT_API_ONLY=0\nGOALERT_API_ONLY=T", bad: true},
		{name: "same-line", dot: "GOALERT_API_ONLY='invalid' GOALERT_API_ONLY=false", bad: true},
		{name: "empty", env: []string{"GOALERT_API_ONLY", ""}, bad: true},
		{name: "inherited", dot: "GOALERT_API_ONLY=true", env: []string{"GOALERT_API_ONLY", "false"}, bad: true},
		{name: "flag", dot: "GOALERT_API_ONLY=true", args: []string{"--api-only=false"}, bad: true},
		{name: "source-ref", dot: "V=0\nGOALERT_API_ONLY=$V\nGOALERT_API_ONLY=$GOALERT_API_ONLY", args: []string{"--api-only=false"}},
		{name: "equivalent", dot: "GOALERT_API_ONLY='1'\nGOALERT_API_ONLY=true", args: []string{"--api-only"}, verify: true},
		{name: "literal", dot: "NOTE='down\nGOALERT_API_ONLY=0'\nGOALERT_API_ONLY=T", verify: true},
		{name: "config", config: `{"api-only":true,"API-ONLY":0}`, bad: true},
		{name: "config-equivalent", config: `{"api-only":true,"api-only":"1"}`, verify: true},
		{name: "config-flag", config: `{"api-only":true}`, args: []string{"--api-only=0"}, bad: true},
		{name: "export-default", export: true, wantDir: "migrations"},
		{name: "export-ref", export: true, dot: "D=ordinary-down\nGOALERT_EXPORT_DIR=$D", wantDir: "ordinary-down"},
		{name: "export-empty", export: true, dot: "GOALERT_EXPORT_DIR=", bad: true},
		{name: "export-config-nul", export: true, config: "{\"export-dir\":\"copy\\u0000dir\"}", bad: true},
		{name: "export-masked", export: true, dot: "GOALERT_EXPORT_DIR=one\nGOALERT_EXPORT_DIR=two", bad: true},
		{name: "export-cli", export: true, env: []string{"GOALERT_EXPORT_DIR", "first"}, args: []string{"--export-dir=copy"}, bad: true},
		{name: "export-config", export: true, config: `{"export-dir":"","export-dir":"copy"}`, bad: true},
		{name: "export-path", export: true, config: `{"export-dir":"copy-down"}`, wantDir: "copy-down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			cmd := new(cobra.Command)
			if tc.export {
				registerExportFlags(new(cobra.Command), cmd)
			} else {
				cmd.Flags().Bool("api-only", false, "")
				registerMigrationFlags(cmd, new(cobra.Command))
			}
			cfg := viper.New()
			require.NoError(t, cfg.BindPFlags(cmd.Flags()))
			cfg.SetEnvPrefix("GOALERT")
			cfg.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
			cfg.AutomaticEnv()
			if tc.config != "" {
				require.NoError(t, os.WriteFile("config.json", []byte(tc.config), 0600))
				cfg.SetConfigFile("config.json")
			}
			if tc.dot != "" {
				require.NoError(t, os.WriteFile(".env", []byte(tc.dot), 0600))
				values, err := godotenv.Read()
				require.NoError(t, err)
				for _, name := range []string{"GOALERT_API_ONLY", "GOALERT_EXPORT_DIR"} {
					if value, ok := values[name]; ok {
						t.Setenv(name, value)
					}
				}
			}
			if tc.env != nil {
				t.Setenv(tc.env[0], tc.env[1])
			}
			require.NoError(t, cmd.ParseFlags(tc.args))
			_, err := migrationTarget(cfg, cmd, nil, true)
			if tc.bad {
				require.ErrorIs(t, err, migratecli.ErrInvalidInput)
				return
			}
			require.NoError(t, err)
			if tc.export {
				require.Equal(t, tc.wantDir, cfg.GetString("export-dir"))
			} else {
				require.Equal(t, tc.verify, cfg.GetBool("api-only"))
			}
		})
	}
}

func TestExportDirectoryResolution(t *testing.T) {
	for _, tc := range []struct{ name, file string }{
		{"nul", "GOALERT_EXPORT_DIR=copy\x00"},
		{"quoted", "GOALERT_EXPORT_DIR=\"a\x00b\""},
		{"reference", "DIR=copy\x00\nGOALERT_EXPORT_DIR=$DIR"},
		{"different-resolution", "GOALERT_EXPORT_DIR=copy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			require.NoError(t, os.WriteFile(".env", []byte(tc.file), 0600))
			// Restore the environment even if a future loader accepts the value.
			for _, key := range []string{"GOALERT_EXPORT_DIR", "DIR"} {
				t.Setenv(key, "")
				require.NoError(t, os.Unsetenv(key))
			}
			require.NoError(t, godotenv.Load())
			cmd := new(cobra.Command)
			registerExportFlags(new(cobra.Command), cmd)
			cfg := viper.New()
			require.NoError(t, cfg.BindPFlags(cmd.Flags()))
			cfg.SetEnvPrefix("GOALERT")
			cfg.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
			cfg.AutomaticEnv()
			if tc.name == "different-resolution" {
				cfg.Set("export-dir", "other")
			}
			_, err := migrationTarget(cfg, cmd, nil, true)
			require.ErrorIs(t, err, migratecli.ErrInvalidInput)
		})
	}
}

func TestExportFlags(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "migrations"},
		{[]string{"--export-dir", "ordinary-down-copy"}, "ordinary-down-copy"},
		{[]string{"--export-dir=down"}, "down"},
		{[]string{"--export-dir"}, ""},
		{[]string{"--export-dir="}, ""},
		{[]string{"--export-dir", "--down"}, ""},
		{[]string{"--export-dir", "--down=init", "--export-dir", "copy"}, ""},
		{[]string{"--export-dir", "copy", "--export-dir=other"}, ""},
		{[]string{"--export-dir", "--export-dir=copy"}, ""},
		{[]string{"--export-dir", "--", "extra"}, ""},
		{[]string{"--export-dir", "copy", "--", "--down=init"}, ""},
		{[]string{"--export-dir", "copy", "extra"}, ""},
	} {
		root, cmd := new(cobra.Command), new(cobra.Command)
		registerExportFlags(root, cmd)
		err := cmd.ParseFlags(tc.args)
		if err == nil {
			cfg := viper.New()
			require.NoError(t, cfg.BindPFlags(cmd.Flags()))
			_, err = migrationTarget(cfg, cmd, cmd.Flags().Args(), true)
		}
		if tc.want == "" {
			require.Error(t, err)
			continue
		}
		require.NoError(t, err)
		dir, err := cmd.Flags().GetString("export-dir")
		require.NoError(t, err)
		require.Equal(t, tc.want, dir)
	}
}

func TestMigrationStartup(t *testing.T) {
	admission := pgtest.Require(t)
	ctx := t.Context()
	mainDB := admission.NewDatabase(t, "startup_main_")
	main := migrate.Connector(mainDB.Connect)
	n, err := main.Up(ctx, "init")
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.ErrorContains(t, migrateStartup(ctx, true, main), "verify migrations")
	n, err = main.Up(ctx, "init")
	require.NoError(t, err)
	require.Zero(t, n)
	require.NoError(t, migrateStartup(ctx, false, main))
	require.NoError(t, migrateStartup(ctx, true, main))
	broken := admission.NewDatabase(t, "startup_broken_")
	c, err := broken.Connect(ctx)
	require.NoError(t, err)
	defer c.Close(ctx)
	_, err = c.Exec(ctx, "CREATE TABLE orphan(i int)")
	require.NoError(t, err)
	require.ErrorIs(t, migrateStartup(ctx, false, broken.Connect), migrate.ErrSchemaMismatch)
	require.ErrorIs(t, migrateStartup(ctx, true, broken.Connect), migrate.ErrSchemaMismatch)
	require.NoError(t, main.VerifyAll(ctx))
	var absent bool
	require.NoError(t, c.QueryRow(ctx, "SELECT to_regclass('gorp_migrations') IS NULL").Scan(&absent))
	require.True(t, absent)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, migrateStartup(cancelled, false, main), context.Canceled)

	t.Run("cancel independent latest check", func(t *testing.T) {
		observer, err := main(ctx)
		require.NoError(t, err)
		defer observer.Close(ctx)
		before := migratetest.Capture(t, ctx, observer)
		request, stop := context.WithCancel(t.Context())
		defer stop()
		var interrupted *pgx.Conn
		calls := 0
		interrupt := migrate.Connector(func(ctx context.Context) (*pgx.Conn, error) {
			calls++
			c, err := main(ctx)
			require.NoError(t, err)
			interrupted = c
			stop()
			return c, nil
		})
		require.ErrorIs(t, interrupt.VerifyIsLatest(request), context.Canceled)
		require.Equal(t, 1, calls)
		require.True(t, interrupted.IsClosed())
		before.RequireEqual(t, migratetest.Capture(t, ctx, observer))
		require.NoError(t, main.VerifyIsLatest(ctx))
		require.NoError(t, main.VerifyAll(ctx))
	})

	t.Run("rollback preserves committed prefix", func(t *testing.T) {
		ctx := t.Context()
		db := admission.NewDatabase(t, "startup_retry_")
		m := migrate.Connector(db.Connect)
		n, err := m.Up(ctx, migrate.Names()[273])
		require.NoError(t, err)
		require.Equal(t, 274, n)
		primary, err := main(ctx)
		require.NoError(t, err)
		defer primary.Close(ctx)
		stable := migratetest.Capture(t, ctx, primary)
		c, err := db.Connect(ctx)
		require.NoError(t, err)
		defer c.Close(ctx)
		_, err = c.Exec(ctx, "INSERT INTO users(id,name,email,role) VALUES (gen_random_uuid(),'prefix witness','','user')")
		require.NoError(t, err)
		_, err = c.Exec(ctx, "ALTER TABLE gorp_migrations ADD CONSTRAINT stop_registration CHECK(id<>'20260901100808-ms-oncall-organization-persistence.sql')")
		require.NoError(t, err)
		err = migrateStartup(ctx, false, m)
		require.ErrorContains(t, err, "apply migrations")
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "23514", pgErr.Code)
		require.Equal(t, "stop_registration", pgErr.ConstraintName)
		stable.RequireEqual(t, migratetest.Capture(t, ctx, primary))
		var valid bool
		require.NoError(t, c.QueryRow(ctx, `SELECT (SELECT count(*) FROM gorp_migrations)=275
			AND (SELECT count(*) FROM ms_oncall_migration_provenance)=275 AND (SELECT count(*) FROM users WHERE name='prefix witness')=1
			AND to_regclass('public.organizations') IS NULL
			AND to_regtype('public.ms_oncall_organization_lifecycle') IS NULL
			AND to_regtype('public.ms_oncall_organization_classification') IS NULL
			AND NOT EXISTS (SELECT FROM gorp_migrations WHERE id='20260901100808-ms-oncall-organization-persistence.sql')
			AND NOT EXISTS (SELECT FROM ms_oncall_migration_provenance WHERE canonical_position>275)`).Scan(&valid))
		require.True(t, valid)
		_, err = c.Exec(ctx, "ALTER TABLE gorp_migrations DROP CONSTRAINT stop_registration")
		require.NoError(t, err)
		require.NoError(t, main.VerifyAll(ctx))
		n, err = m.Up(ctx, migrate.Names()[274])
		require.NoError(t, err)
		require.Zero(t, n)
		require.NoError(t, migrateStartup(ctx, false, m))
		require.NoError(t, migrateStartup(ctx, true, m))
		require.NoError(t, m.VerifyIsLatest(ctx))
		require.NoError(t, c.QueryRow(ctx, `SELECT (SELECT count(*) FROM users WHERE name='prefix witness')=1
    AND EXISTS (SELECT FROM ms_oncall_migration_provenance WHERE canonical_position=276)
    AND to_regclass('public.organizations') IS NOT NULL`).Scan(&valid))
		require.True(t, valid)
		stable.RequireEqual(t, migratetest.Capture(t, ctx, primary))
	})

	t.Run("interrupted enum", func(t *testing.T) {
		ctx := t.Context()
		db := admission.NewDatabase(t, "startup_enum_")
		m := migrate.Connector(db.Connect)
		n, err := m.Up(ctx, migrate.Names()[68])
		require.NoError(t, err)
		require.Equal(t, 69, n)
		c, err := db.Connect(ctx)
		require.NoError(t, err)
		defer c.Close(ctx)
		_, err = c.Exec(ctx, "ALTER TYPE public.enum_alert_source ADD VALUE 'email'")
		require.NoError(t, err)
		before := migratetest.Capture(t, ctx, c)
		for _, apiOnly := range []bool{true, false} {
			require.ErrorIs(t, migrateStartup(ctx, apiOnly, m), migrate.ErrSchemaMismatch)
			before.RequireEqual(t, migratetest.Capture(t, ctx, c))
		}
	})

}

// Use fresh Cobra commands with the application's flag names and shorthands.
// The only code reachable after validation is a counter, even on bad input.
func TestMigrationFlags(t *testing.T) {
	t.Chdir(t.TempDir())
	invalid := migratecli.ErrInvalidInput
	for _, tc := range []struct {
		name  string
		args  []string
		cause error
		want  string
	}{
		{"root", []string{"--api-only", "-l", "local", "--experimental", "one,two"}, nil, ""},
		{"api-conflict", []string{"--api-only", "--api-only=false"}, invalid, ""},
		{"api-reverse", []string{"--api-only=0", "--api-only"}, invalid, ""},
		{"api-same", []string{"--api-only=0", "--api-only=false"}, nil, ""},
		{"unsupported", []string{"migrate", "--down=opaque"}, invalid, ""},
		{"unsupported-empty", []string{"migrate", "--down="}, invalid, ""},
		{"unsupported-root", []string{"--down", "migrate"}, invalid, ""},
		{"unsupported-mixed", []string{"migrate", "--down=init", "--down=", "--up=users-table"}, invalid, ""},
		{"ordinary-unknown", []string{"migrate", "--unknown=opaque"}, invalid, ""},
		{"root-short", []string{"-t", "--down=init"}, invalid, ""},
		{"root-slice", []string{"--experimental", "--up=init"}, invalid, ""},
		{"root-separator", []string{"--", "opaque"}, invalid, ""},
		{"root-extra", []string{"opaque"}, invalid, ""},
		{"root-missing", []string{"--data-encryption-key"}, invalid, ""},
		{"root-masked", []string{"--region-name", "--down", "--region-name", "test"}, invalid, ""},
		{"before", []string{"--data-encryption-key", "--down=opaque", "migrate"}, invalid, ""},
		{"after", []string{"migrate", "--data-encryption-key-old", "--down"}, invalid, ""},
		{"mixed", []string{"migrate", "--up=init", "--data-encryption-key", "--down="}, invalid, ""},
		{"short", []string{"-p", "--down", "migrate", "--up=init"}, invalid, ""},
		{"short-missing", []string{"migrate", "-p", "-v"}, invalid, ""},
		{"separator", []string{"migrate", "-p", "--"}, invalid, ""},
		{"extra", []string{"migrate", "--", "opaque"}, invalid, ""},
		{"missing", []string{"migrate", "--data-encryption-key", "--up=init"}, invalid, ""},
		{"repeated", []string{"migrate", "--up=init", "--up="}, invalid, ""},
		{"down", []string{"migrate", "--up", "-down=init"}, invalid, ""},
		{"main-masked", []string{"--db-url", "--down=opaque", "migrate", "--db-url=local"}, invalid, ""},
		{"command-as-address", []string{"--db-url", "migrate"}, invalid, ""},
		{"main-missing", []string{"migrate", "--db-url", "--up=init"}, invalid, ""},
		{"next-mixed", []string{"migrate", "--db-url-next", "--down=", "--up=init"}, invalid, ""},
		{"early", []string{"--db-url-next", "--down=init", "migrate", "--up=users-table"}, invalid, ""},
		{"303", []string{"migrate", "--db-url", "--down=user-delete-audit", "--up=auth-subject-delete-audit"}, invalid, ""},
		{"304", []string{"-p", "--down=auth-subject-delete-audit", "migrate", "--up=user-session-revoke-audit"}, invalid, ""},
		{"next-root", []string{"--db-url-next", "-down"}, invalid, ""},
		{"empty", []string{"--db-url=", "migrate"}, invalid, ""},
		{"empty-next", []string{"migrate", "--db-url-next="}, invalid, ""},
		{"default", []string{"migrate"}, nil, ""},
		{"literal", []string{"--data-encryption-key", "x--down=opaque", "migrate", "-p", "up-down", "--up=init"}, nil, "init"},
		{"addresses", []string{"--db-url=local--up", "migrate", "--db-url-next", "next--down=opaque", "--up", "users-table"}, invalid, ""},
		{"literal-address", []string{"--db-url=local--up--db-url-next--down=opaque", "migrate", "--up", "users-table"}, nil, "users-table"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := &cobra.Command{Use: "goalert", SilenceUsage: true, SilenceErrors: true}
			sub := &cobra.Command{Use: "migrate"}
			root.AddCommand(sub)
			// Clone declarations only, never the live command or flag values.
			for src, dst := range map[*pflag.FlagSet]*pflag.FlagSet{
				RootCmd.LocalNonPersistentFlags(): root.Flags(), RootCmd.PersistentFlags(): root.PersistentFlags(),
			} {
				src.VisitAll(func(f *pflag.Flag) {
					switch f.Value.Type() {
					case "string":
						dst.StringP(f.Name, f.Shorthand, "", "")
					case "stringSlice":
						dst.StringSliceP(f.Name, f.Shorthand, nil, "")
					case "bool":
						dst.BoolP(f.Name, f.Shorthand, false, "")
					}
				})
			}
			registerMigrationFlags(root, sub)
			var calls int
			root.RunE = func(cmd *cobra.Command, args []string) error {
				target, err := migrationTarget(viper.New(), cmd, args, cmd == root)
				if err != nil {
					return err
				}
				calls++
				require.Equal(t, tc.want, target)
				return nil
			}
			sub.RunE = root.RunE
			root.SetArgs(tc.args)
			err := root.Execute()
			require.ErrorIs(t, err, tc.cause)
			if tc.cause == nil {
				require.Equal(t, 1, calls)
			} else {
				require.NotContains(t, err.Error(), "opaque")
				require.Zero(t, calls)
			}
		})
	}
}
