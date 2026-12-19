package main

import (
	"os"
	_ "time/tzdata"

	_ "github.com/joho/godotenv/autoload"
	"github.com/target/goalert/app"
	"github.com/target/goalert/migrate/migratecli"
	"github.com/target/goalert/util/log"
)

func main() {
	l := log.NewLogger()
	ctx := l.BackgroundContext()
	err := migratecli.CheckDatabaseOptions(os.Args[1:])
	if err == nil {
		err = app.RootCmd.ExecuteContext(ctx)
	}
	if err != nil {
		log.Log(ctx, err)
		os.Exit(1)
	}
}
