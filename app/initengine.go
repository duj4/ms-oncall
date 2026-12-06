package app

import (
	"context"
	"database/sql"

	"github.com/target/goalert/engine"
	"github.com/target/goalert/engine/integrationkeyexpiry"
	"github.com/target/goalert/engine/personalkeyexpiry"
	"github.com/target/goalert/expflag"
	"github.com/target/goalert/notification"

	"github.com/pkg/errors"
)

func (app *App) initEngine(ctx context.Context) error {
	var regionIndex int
	err := app.db.QueryRowContext(ctx, `SELECT id FROM region_ids WHERE name = $1`, app.cfg.RegionName).Scan(&regionIndex)
	if errors.Is(err, sql.ErrNoRows) {
		// doesn't exist, try to create
		_, err = app.db.ExecContext(ctx, `
		INSERT INTO region_ids (name) VALUES ($1) 
		ON CONFLICT DO NOTHING`, app.cfg.RegionName)
		if err != nil {
			return errors.Wrap(err, "insert region")
		}

		err = app.db.QueryRowContext(ctx, `SELECT id FROM region_ids WHERE name = $1`, app.cfg.RegionName).Scan(&regionIndex)
	}
	if err != nil {
		return errors.Wrap(err, "get region index")
	}
	app.notificationManager = notification.NewManager(app.DestRegistry)
	expiry := integrationkeyexpiry.New(app.db, app.ConfigStore, app.notificationManager, app.RiverDBSQL, app.cfg.ExpFlags.Has(expflag.UnivKeys))
	expiry.Register(app.RiverWorkers)
	if err := expiry.Start(app.River); err != nil {
		return errors.Wrap(err, "init integration key expiry worker")
	}
	personalExpiry := personalkeyexpiry.New(app.db, app.ConfigStore, app.notificationManager, app.RiverDBSQL)
	personalExpiry.Register(app.RiverWorkers)
	if err := personalExpiry.Start(app.River); err != nil {
		return errors.Wrap(err, "init personal key expiry worker")
	}
	app.Engine, err = engine.NewEngine(ctx, app.db, &engine.Config{
		AlertStore:          app.AlertStore,
		AlertLogStore:       app.AlertLogStore,
		ContactMethodStore:  app.ContactMethodStore,
		NotificationManager: app.notificationManager,
		UserStore:           app.UserStore,
		NotificationStore:   app.NotificationStore,
		NCStore:             app.NCStore,
		OnCallStore:         app.OnCallStore,
		ScheduleStore:       app.ScheduleStore,
		AuthLinkStore:       app.AuthLinkStore,
		SlackStore:          app.slackChan,
		DestRegistry:        app.DestRegistry,

		ConfigSource: app.ConfigStore,

		CycleTime: app.cfg.EngineCycleTime,

		MaxMessages: 50,

		DisableCycle: app.cfg.APIOnly,
		LogCycles:    app.cfg.LogEngine,
		River:        app.River,
		RiverDBSQL:   app.RiverDBSQL,
		RiverWorkers: app.RiverWorkers,
		Logger:       app.Logger,
	})
	if err != nil {
		return errors.Wrap(err, "init engine")
	}

	return nil
}
