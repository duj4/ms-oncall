package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/target/goalert/migrate"
	"github.com/target/goalert/migrate/migratecli"
)

func parseOptions(args []string) (db string, check bool, err error) {
	fs := flag.NewFlagSet("goalert-migrate", flag.ContinueOnError)
	fs.StringVar(&db, "db-url", "", "Database URL (default GOALERT_DB_URL)")
	fs.BoolVar(&check, "check", false, "Validate automatic migration input without connecting")
	var launch migratecli.Automatic
	fs.Func("check-api-only", "Require a compatible API-only selection (check mode only)", func(value string) error {
		launch.APIOnly = append(launch.APIOnly, value)
		return nil
	})
	fs.Func("check-procfile", "Check fixed roles with -check-procfile=FILE (check mode only)", func(value string) error {
		if err := migratecli.CheckValue("f", value, func(name string) bool {
			key := strings.TrimPrefix(strings.TrimPrefix(name, "-"), "-")
			return key == "f" || key == "l" || key == "h" || key == "help"
		}); err != nil {
			return err
		}
		launch.Procfiles = append(launch.Procfiles, value)
		return nil
	})
	// Require the attached form for a filename. That keeps runproc names
	// such as "-check" literal, without consuming our own check switch.
	for _, arg := range args {
		if arg == "-check-procfile" || arg == "--check-procfile" {
			return "", false, migratecli.ErrInvalidInput
		}
	}
	if err := migratecli.ParseToolFlags(fs, args); err != nil {
		return "", false, err
	}
	if fs.NArg() > 1 || fs.NArg() == 1 && fs.Arg(0) != "up" {
		return "", false, migratecli.ErrInvalidInput
	}
	if !check && (len(launch.APIOnly) != 0 || len(launch.Procfiles) != 0) {
		return "", false, migratecli.ErrInvalidInput
	}
	if err := launch.Check(); err != nil {
		return "", false, err
	}
	if db == "" {
		db = os.Getenv("GOALERT_DB_URL")
	}
	return db, check, nil
}

func main() {
	db, check, err := parseOptions(os.Args[1:])
	if err == flag.ErrHelp {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if check {
		return
	}
	if _, err = migrate.ApplyAll(context.Background(), db); err != nil {
		fmt.Fprintln(os.Stderr, "database migration failed")
		os.Exit(1)
	}
}
