package notification

import (
	"context"

	"github.com/target/goalert/gadb"
)

// A ResultReceiver processes notification responses.
type ResultReceiver interface {
	SetSendResult(ctx context.Context, res *SendResult) error

	Receive(ctx context.Context, response Response) (ResponseOutcome, error)
	ConfirmDelivery(ctx context.Context, receipt DeliveryReceipt) error
	Start(context.Context, gadb.DestV1) error
	Stop(context.Context, gadb.DestV1) error

	IsKnownDest(ctx context.Context, dest gadb.DestV1) (bool, error)
}
