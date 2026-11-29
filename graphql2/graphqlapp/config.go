package graphqlapp

import (
	"context"
	"database/sql"
	"strings"

	"github.com/target/goalert/config"
	"github.com/target/goalert/expflag"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/validation"
)

func (a *Query) IntegrationKeyTypes(ctx context.Context) ([]graphql2.IntegrationKeyTypeInfo, error) {
	cfg := config.FromContext(ctx)
	typeInfo := []graphql2.IntegrationKeyTypeInfo{
		{ID: "email", Name: "Email", Label: "Email Address", Enabled: cfg.EmailIngressEnabled()},
		{ID: "generic", Name: "Generic API", Label: "Generic Webhook URL", Enabled: true},
		{ID: "grafana", Name: "Grafana", Label: "Grafana Webhook URL", Enabled: true},
		{ID: "site24x7", Name: "Site 24x7", Label: "Site24x7 Webhook URL", Enabled: true},
		{ID: "prometheusAlertmanager", Label: "Alertmanager Webhook URL", Name: "Prometheus Alertmanager", Enabled: true},
	}

	if expflag.ContextHas(ctx, expflag.UnivKeys) {
		typeInfo = append(typeInfo, graphql2.IntegrationKeyTypeInfo{ID: "universal", Label: "Universal Integration Key URL", Name: "Universal Integration Key", Enabled: true})
	}

	return typeInfo, nil
}

func (q *Query) Config(ctx context.Context, all *bool) ([]graphql2.ConfigValue, error) {
	perm := []permission.Checker{permission.System, permission.Admin}
	var publicOnly bool
	if all == nil || !*all {
		publicOnly = true
		perm = append(perm, permission.User)
	}

	err := permission.LimitCheckAny(ctx, perm...)
	if err != nil {
		return nil, err
	}

	if publicOnly {
		return graphql2.MapPublicConfigValues(q.ConfigStore.Config()), nil
	}

	return graphql2.MapConfigValues(q.ConfigStore.Config()), nil
}
func (q *Query) ConfigHints(ctx context.Context) ([]graphql2.ConfigHint, error) {
	err := permission.LimitCheckAny(ctx, permission.System, permission.Admin)
	if err != nil {
		return nil, err
	}

	return graphql2.MapConfigHints(q.ConfigStore.Config().Hints()), nil
}

func (m *Mutation) SetConfig(ctx context.Context, input []graphql2.ConfigValueInput) (bool, error) {
	err := withProductAuditTx(ctx, m.DB, productaudit.PlatformConfigUpdate, func(ctx context.Context, tx *sql.Tx, target *productaudit.Target) error {
		id, err := m.ConfigStore.UpdateConfigTx(ctx, tx, func(current config.Config) (config.Config, error) {
			next, err := graphql2.ApplyConfigValues(current, input)
			if err == nil {
				target.Fields = changedConfigCategories(current, next)
			}
			return next, err
		})
		if validation.IsClientError(err) {
			// Configuration errors can include an invalid supplied value.
			return validation.NewFieldError("input", "platform configuration is invalid")
		}
		target.ResourceVersion = id
		return err
	})
	if err != nil {
		return false, err
	}
	if err := m.ConfigStore.Reload(ctx); err != nil {
		return false, validation.NewGenericError("configuration committed but reload failed")
	}
	return true, nil
}

func changedConfigCategories(current, next config.Config) int {
	before := make(map[string]string)
	for _, field := range graphql2.MapConfigValues(current) {
		before[field.ID] = field.Value
	}
	var mask int
	for _, field := range graphql2.MapConfigValues(next) {
		if before[field.ID] == field.Value {
			continue
		}
		category, _, _ := strings.Cut(field.ID, ".")
		switch category {
		case "General":
			mask |= 1 << 0
		case "Auth", "OIDC", "GitHub":
			mask |= 1 << 1
		case "Email", "SMTP", "Twilio", "Slack", "Webhook", "Mailgun":
			mask |= 1 << 2
		case "Services":
			mask |= 1 << 3
		case "Maintenance":
			mask |= 1 << 4
		case "Feedback":
			mask |= 1 << 5
		}
	}
	return mask
}
