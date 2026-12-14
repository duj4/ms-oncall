package app

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/joho/godotenv"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/migrate/migratecli"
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

func TestMigrationStartup(t *testing.T) {
	admission := pgtest.Require(t)
	ctx := t.Context()
	mainDB := admission.NewDatabase(t, "startup_main_")
	nextDB := admission.NewDatabase(t, "startup_next_")
	main, next := migrate.Connector(mainDB.Connect), migrate.Connector(nextDB.Connect)
	fail := migrate.Connector(func(context.Context) (*pgx.Conn, error) { t.Fatal("unexpected NextDB access"); return nil, nil })
	n, err := main.Up(ctx, "init")
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.ErrorContains(t, migrateStartup(ctx, true, main, fail), "verify migrations")
	n, err = main.Up(ctx, "init")
	require.NoError(t, err)
	require.Zero(t, n)
	n, err = next.Up(ctx, "users-table")
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.NoError(t, migrateStartup(ctx, false, main, nil))
	require.ErrorContains(t, migrateStartup(ctx, true, main, next), "nextdb")
	n, err = next.Up(ctx, "users-table")
	require.NoError(t, err)
	require.Zero(t, n)
	require.NoError(t, migrateStartup(ctx, false, main, next))
	require.NoError(t, migrateStartup(ctx, true, main, next))
	broken := admission.NewDatabase(t, "startup_broken_")
	c, err := broken.Connect(ctx)
	require.NoError(t, err)
	defer c.Close(ctx)
	_, err = c.Exec(ctx, "CREATE TABLE orphan(i int)")
	require.NoError(t, err)
	require.ErrorIs(t, migrateStartup(ctx, false, broken.Connect, fail), migrate.ErrSchemaMismatch)
	other := admission.NewDatabase(t, "startup_partial_")
	err = migrateStartup(ctx, false, other.Connect, broken.Connect)
	require.ErrorIs(t, err, migrate.ErrSchemaMismatch)
	require.ErrorContains(t, err, "nextdb")
	require.NoError(t, migrate.Connector(other.Connect).VerifyAll(ctx))
	var absent bool
	require.NoError(t, c.QueryRow(ctx, "SELECT to_regclass('gorp_migrations') IS NULL").Scan(&absent))
	require.True(t, absent)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, migrateStartup(cancelled, false, main, fail), context.Canceled)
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
		{"addresses", []string{"--db-url=local--up", "migrate", "--db-url-next", "next--down=opaque", "--up", "users-table"}, nil, "users-table"},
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
