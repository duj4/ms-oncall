package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/migrate/migratecli"
	"github.com/target/goalert/util/log"
)

// pflag consumes the next word for a required string even when that word
// is itself a flag. Check each occurrence at Set time, before Viper resolves
// precedence or a subsequent assignment replaces the value.
type migrationString struct {
	pflag.Value
	name string
	root *cobra.Command
}

func (s migrationString) Set(value string) error {
	err := migratecli.CheckValue(s.name, value, func(option string) bool {
		if strings.HasPrefix(option, "--") {
			name := strings.TrimPrefix(option, "--")
			return name == "help" || s.root.Flags().Lookup(name) != nil || s.root.PersistentFlags().Lookup(name) != nil
		}
		if len(option) != 2 {
			return false
		}
		return option == "-h" || s.root.Flags().ShorthandLookup(option[1:]) != nil || s.root.PersistentFlags().ShorthandLookup(option[1:]) != nil
	})
	if err != nil {
		return err
	}
	return s.Value.Set(value)
}

func registerMigrationFlags(root, sub *cobra.Command) {
	sub.Flags().StringArray("up", nil, "Single forward target (default latest).")
	sub.Flags().String("down", "", "Retired. Database downgrades are unsupported.")
	// Let migrationTarget reject extra words without Cobra echoing them.
	root.Args = cobra.ArbitraryArgs
	for _, fs := range []*pflag.FlagSet{root.Flags(), root.PersistentFlags()} {
		fs.VisitAll(func(f *pflag.Flag) {
			switch f.Value.Type() {
			case "string", "stringSlice":
				f.Value = migrationString{f.Value, f.Name, root}
			}
		})
	}
	// Do not include pflag's raw input in migration errors.
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		if cmd != root && cmd != sub && !errors.Is(err, migrate.ErrDownRetired) && !errors.Is(err, migratecli.ErrInvalidInput) {
			return err
		}
		var named interface{ GetSpecifiedName() string }
		if errors.Is(err, migrate.ErrDownRetired) || errors.As(err, &named) && named.GetSpecifiedName() == "down" {
			return migrate.ErrDownRetired
		}
		return migratecli.ErrInvalidInput
	})
}

// Read file keys without flag or environment overlays. Viper.InConfig alone
// cannot distinguish an explicit null from an omitted key.
func migrationTarget(cfg *viper.Viper, cmd *cobra.Command, args []string, automatic bool) (string, error) {
	input := migratecli.Input{Down: cmd.Flags().Changed("down")}
	if !automatic {
		// GetStringArray round-trips through CSV and drops a single
		// explicit empty value. Read the original occurrences directly.
		values, ok := cmd.Flags().Lookup("up").Value.(pflag.SliceValue)
		if !ok {
			return "", migratecli.ErrInvalidInput
		}
		input.Up = values.GetSlice()
	}
	if input.Down {
		return "", migrate.ErrDownRetired
	}
	if len(args) != 0 {
		return "", migratecli.ErrInvalidInput
	}
	if err := cfg.ReadInConfig(); err != nil && !isCfgNotFound(err) {
		return "", migratecli.ErrInvalidInput
	}
	if path := cfg.ConfigFileUsed(); path != "" {
		file := viper.New()
		file.SetConfigFile(path)
		if err := file.ReadInConfig(); err != nil {
			return "", migratecli.ErrInvalidInput
		}
		if file.InConfig("down") {
			input.Down = true
		}
		if file.InConfig("up") {
			if _, ok := file.Get("up").(string); !ok {
				return "", migratecli.ErrInvalidInput
			}
		}
		for _, key := range file.AllKeys() {
			key, _, _ = strings.Cut(key, ".")
			switch key {
			case "down":
				input.Down = true
			case "up":
				target, _ := file.Get("up").(string)
				input.Up = append(input.Up, target)
			}
		}
	}
	target, err := input.Target()
	if err == nil && automatic && target != "" {
		return "", migratecli.ErrInvalidInput
	}
	return target, err
}

func migrateStartup(ctx context.Context, apiOnly bool, main, next migrate.Connector) error {
	advance := func(db migrate.Connector) error {
		if apiOnly {
			if err := db.VerifyAll(ctx); err != nil {
				return fmt.Errorf("verify migrations: %w", err)
			}
			return nil
		}
		start := time.Now()
		n, err := db.ApplyAll(ctx)
		if err != nil {
			return fmt.Errorf("apply migrations: %w", err)
		}
		if n > 0 {
			log.Logf(ctx, "Applied %d migrations in %s.", n, time.Since(start))
		}
		return nil
	}
	if err := advance(main); err != nil {
		return err
	}
	if next == nil {
		return nil
	}
	if err := main.VerifyIsLatest(ctx); err != nil {
		return fmt.Errorf("verify db: %w", err)
	}
	if err := advance(next); err != nil {
		return fmt.Errorf("nextdb: %w", err)
	}
	return nil
}
