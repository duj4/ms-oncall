package notification

import (
	"context"

	"github.com/target/goalert/gadb"
)

// A Receiver processes incoming messages and responses.
type Receiver interface {
	// SetMessageStatus can be used to update the state of a message.
	SetMessageStatus(ctx context.Context, externalID string, status *Status) error

	// Receive records a response to a previously sent message.
	Receive(ctx context.Context, response Response) (ResponseOutcome, error)
	ConfirmDelivery(ctx context.Context, receipt DeliveryReceipt) error

	// Start indicates a user has opted-in for notifications to this contact method.
	Start(context.Context, gadb.DestV1) error

	// Stop indicates a user has opted-out of notifications from a contact method.
	Stop(context.Context, gadb.DestV1) error

	// IsKnownDest checks if the given destination is known/not disabled.
	IsKnownDest(ctx context.Context, dest gadb.DestV1) (bool, error)
}
