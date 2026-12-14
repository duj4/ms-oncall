package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/target/goalert/migrate"
	"github.com/target/goalert/migrate/migratecli"
)

func parseOptions(args []string) (db string, check bool, err error) {
	fs := flag.NewFlagSet("goalert-migrate", flag.ContinueOnError)
	fs.StringVar(&db, "db-url", "", "Database URL (default GOALERT_DB_URL)")
	fs.BoolVar(&check, "check", false, "Validate automatic migration input without connecting")
	var down bool
	fs.BoolFunc("down", "Retired. Downgrades are unsupported", func(string) error { down = true; return nil })
	if err := migratecli.ParseToolFlags(fs, args); err != nil {
		return "", false, err
	}
	if down || fs.Arg(0) == "down" {
		return "", false, migrate.ErrDownRetired
	}
	if fs.NArg() > 1 || fs.NArg() == 1 && fs.Arg(0) != "up" {
		return "", false, migratecli.ErrInvalidInput
	}
	if err := migratecli.CheckAutomatic(); err != nil {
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
