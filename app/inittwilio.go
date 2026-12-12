package app

import (
	"context"

	"github.com/target/goalert/notification/twilio"

	"github.com/pkg/errors"
)

func (app *App) initTwilio(ctx context.Context) error {
	app.twilioConfig = &twilio.Config{
		BaseURL: app.cfg.TwilioBaseURL,
		CMStore: app.ContactMethodStore,
		DB:      app.db,
		Client:  app.httpClient,
	}

	app.twilioSMS = twilio.NewSMS(app.twilioConfig)
	var err error
	app.twilioVoice, err = twilio.NewVoice(ctx, app.db, app.twilioConfig)
	if err != nil {
		return errors.Wrap(err, "init TwilioVoice")
	}

	return nil
}
