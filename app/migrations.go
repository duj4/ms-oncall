package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
		if cmd != root && cmd != sub && !errors.Is(err, migratecli.ErrInvalidInput) {
			return err
		}
		return migratecli.ErrInvalidInput
	})
}

// JSON accepts duplicate keys, including escaped spellings. Its decoder
// calls UnmarshalJSON for every occurrence before the map loses that fact.
type configUpSeen bool

func (seen *configUpSeen) UnmarshalJSON([]byte) error {
	if *seen {
		return migratecli.ErrInvalidInput
	}
	*seen = true
	return nil
}

// Use the file codec before Viper lowercases keys or overlays the environment.
// This preserves explicit nulls and case variants of the same option.
func migrationFile(input *migratecli.Input, path string) error {
	format := strings.ToLower(strings.TrimPrefix(filepath.Ext(path), "."))
	codec, err := viper.NewCodecRegistry().Decoder(format)
	if err != nil {
		return migratecli.ErrInvalidInput
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return migratecli.ErrInvalidInput
	}
	decode := func(b []byte) (map[string]any, error) {
		values := make(map[string]any)
		err := codec.Decode(b, values)
		return values, err
	}
	values, err := decode(data)
	if err != nil {
		return migratecli.ErrInvalidInput
	}
	for key, value := range values {
		name, _, nested := strings.Cut(strings.ToLower(key), ".")
		switch name {
		case "down":
			return migratecli.ErrInvalidInput
		case "up":
			target, ok := value.(string)
			if !ok || nested {
				return migratecli.ErrInvalidInput
			}
			switch format {
			case "json":
				var fields struct{ Up configUpSeen }
				if json.Unmarshal(data, &fields) != nil {
					return migratecli.ErrInvalidInput
				}
			case "env", "dotenv":
				if err := migratecli.CheckUniqueEnvKey(data, key, decode); err != nil {
					return err
				}
			}
			input.Up = append(input.Up, target)
		}
	}
	return nil
}

func migrationTarget(cfg *viper.Viper, cmd *cobra.Command, args []string, automatic bool) (string, error) {
	var input migratecli.Input
	if !automatic {
		// GetStringArray round-trips through CSV and drops a single
		// explicit empty value. Read the original occurrences directly.
		values, ok := cmd.Flags().Lookup("up").Value.(pflag.SliceValue)
		if !ok {
			return "", migratecli.ErrInvalidInput
		}
		input.Up = values.GetSlice()
	}
	if len(args) != 0 {
		return "", migratecli.ErrInvalidInput
	}
	if err := cfg.ReadInConfig(); err != nil && !isCfgNotFound(err) {
		return "", migratecli.ErrInvalidInput
	}
	if path := cfg.ConfigFileUsed(); path != "" {
		if err := migrationFile(&input, path); err != nil {
			return "", err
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
