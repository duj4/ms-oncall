package integrationkey

import (
	"github.com/target/goalert/validation/validate"
)

type IntegrationKey struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      Type   `json:"type"`
	ServiceID string `json:"service_id"`

	ExternalSystemName string
	SearchCursorID     string `json:"-"`
	LifetimeDays       *int   `json:"-"`
}

// Lifetime is expressed in whole 24-hour days. Omitted input receives the default.
const DefaultLifetimeDays = 90
const MaxLifetimeDays = 180

func (i IntegrationKey) Normalize() (*IntegrationKey, error) {
	days := DefaultLifetimeDays
	if i.LifetimeDays != nil {
		days = *i.LifetimeDays
	}
	err := validate.Many(
		validate.Range("LifetimeDays", days, 1, MaxLifetimeDays),
		validate.IDName("Name", i.Name),
		validate.UUID("ServiceID", i.ServiceID),
		validate.OneOf("Type", i.Type, TypeGrafana, TypeSite24x7, TypePrometheusAlertmanager, TypeGeneric, TypeEmail, TypeUniversal),
		validate.ASCII("ExternalSystemName", i.ExternalSystemName, 0, 255),
	)
	if err != nil {
		return nil, err
	}

	i.LifetimeDays = &days
	return &i, nil
}
