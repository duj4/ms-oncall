package notification

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/target/goalert/notification/nfymsg"
)

// Response identifies an authenticated provider interaction. The adapter
// obtains these fields from signed request data, not from the action text.
type Response struct {
	Provider   string
	Account    string
	Recipient  string
	Route      string
	AttemptID  uuid.UUID
	ExternalID string
	Reference  string
	Action     Result
}

type ResponseOutcome struct {
	Applied int
	Total   int
}

type DeliveryReceipt struct {
	Provider   string
	Account    string
	Recipient  string
	Route      string
	AttemptID  uuid.UUID
	ExternalID string
	State      State
}

var ErrResponseUnavailable = errors.New("notification response is unavailable")

type alertDeliveryKey struct{}

func AlertDeliveryContext(ctx context.Context, delivery nfymsg.AlertDelivery) context.Context {
	return context.WithValue(ctx, alertDeliveryKey{}, delivery)
}

func AlertDeliveryFromContext(ctx context.Context) nfymsg.AlertDelivery {
	delivery, _ := ctx.Value(alertDeliveryKey{}).(nfymsg.AlertDelivery)
	return delivery
}
