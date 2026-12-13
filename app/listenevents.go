package app

import (
	"context"
	"time"

	"github.com/target/goalert/permission"
	"github.com/target/goalert/util/log"
	"github.com/target/goalert/util/sqlutil"
)

func (app *App) setupListenEvents() {
	app.events = sqlutil.NewListener(app.pgx)
	app.events.HandleWithBacklog("/goalert/config-refresh", func(ctx context.Context, payload string) error {
		log.Debugf(ctx, "Received configuration refresh notification.")
		started, err := app.reloadConfig(ctx)
		if canceledConfigRead(ctx, started, err) {
			log.Logf(log.WithField(ctx, "error", err), "Configuration refresh stopped before sending.")
			return nil
		}
		return err
	}, func(ctx context.Context) error {
		// Reconcile notifications missed or interrupted during a pause.
		// LISTEN is already installed. Bound each admitted recovery read
		// independently so another pause doesn't interrupt it mid-query.
		read, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, err := app.reloadConfig(read)
		return err
	})
}

func (app *App) reloadConfig(ctx context.Context) (started bool, err error) {
	permission.SudoContext(ctx, func(ctx context.Context) {
		started, err = app.ConfigStore.ReloadIfActive(ctx)
	})
	return started, err
}

// Only the synchronous NOTIFY callback supplies this generation's context.
// Never classify errors from config writes, decryption or timer reloads.
func canceledConfigRead(ctx context.Context, started bool, err error) bool {
	if ctx.Err() != context.Canceled || context.Cause(ctx) != context.Canceled {
		return false
	}
	if !started {
		return err == context.Canceled
	}
	return sqlutil.CanceledBeforeSend(err)
}
