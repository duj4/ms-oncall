package smtpsrv

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"

	"github.com/target/goalert/alert"
)

// Config is used to configure the SMTP server.
type Config struct {
	Domain         string
	AllowedDomains []string
	TLSConfig      *tls.Config
	MaxRecipients  int // Zero selects one recipient per message.

	ShuttingDown      func() bool
	BackgroundContext func() context.Context
	Logger            *slog.Logger

	AuthorizeFunc   func(ctx context.Context, id string) (context.Context, error)
	CreateAlertFunc func(ctx context.Context, a *alert.Alert) error
}

// NormalizeMaxRecipients validates the configured limit before startup.
func NormalizeMaxRecipients(n int) (int, error) {
	if n < 0 {
		return 0, errors.New("smtp-max-recipients must not be negative")
	}
	if n == 0 {
		return 1, nil
	}
	return n, nil
}
