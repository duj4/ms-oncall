package config

import (
	"context"
	"database/sql"
	"strings"

	"github.com/target/goalert/integrationkey/expiryrecipient"
	"github.com/target/goalert/validation"
)

func normalizeExpiryConfig(current Config, next *Config) error {
	policy, err := expiryrecipient.NewPolicy(next.IntegrationKeyExpiry.AllowedEmailDomains)
	if err != nil {
		return validation.NewFieldError("IntegrationKeyExpiry.AllowedEmailDomains", err.Error())
	}
	addresses, err := policy.Replace(current.IntegrationKeyExpiry.PlatformRecipients, next.IntegrationKeyExpiry.PlatformRecipients)
	if err != nil {
		return validation.NewFieldError("IntegrationKeyExpiry.PlatformRecipients", err.Error())
	}
	next.IntegrationKeyExpiry.PlatformRecipients = addresses
	if len(next.IntegrationKeyExpiry.AllowedEmailDomains) > 0 {
		rules := make([]string, len(next.IntegrationKeyExpiry.AllowedEmailDomains))
		for i, rule := range next.IntegrationKeyExpiry.AllowedEmailDomains {
			rules[i] = strings.ToLower(rule)
		}
		next.IntegrationKeyExpiry.AllowedEmailDomains = rules
	}
	return nil
}

// ReadCurrent uses the persisted revision, including the runtime URL overrides.
// In a send-admission or recipient-update transaction, lock the config table in
// ROW SHARE mode before the first read to order admission with config writers.
func (s *Store) ReadCurrent(ctx context.Context, tx *sql.Tx) (Config, error) {
	cfg, _, err := s.reloadTx(ctx, tx)
	if err != nil {
		return Config{}, err
	}
	cfg.fallbackURL = s.fallbackURL
	cfg.explicitURL = s.explicitURL
	cfg.intEmailDomain = s.ingressEmailDomain
	return cfg.withProductPolicy(), nil
}
