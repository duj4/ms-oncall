package notification

import (
	"context"

	"github.com/target/goalert/gadb"
)

type namedReceiver struct {
	r        ResultReceiver
	destType string
}

var _ Receiver = &namedReceiver{}

// IsKnownDest calls the underlying ResultReceiver.IsKnownDest method for the current type.
func (nr *namedReceiver) IsKnownDest(ctx context.Context, dest gadb.DestV1) (bool, error) {
	return nr.r.IsKnownDest(ctx, dest)
}

// SetMessageStatus calls the underlying ResultReceiver's SetSendResult method after wrapping the status for the
// namedSender.
func (nr *namedReceiver) SetMessageStatus(ctx context.Context, externalID string, status *Status) error {
	res := &SendResult{Status: *status}
	res.ProviderMessageID.ProviderName = nr.destType
	res.ProviderMessageID.ExternalID = externalID
	return nr.r.SetSendResult(ctx, res)
}

// Start implements the Receiver interface by calling the underlying Receiver.Start method.
func (nr *namedReceiver) Start(ctx context.Context, d gadb.DestV1) error {
	metricRecvTotal.WithLabelValues(d.Type, "START")
	return nr.r.Start(ctx, d)
}

// Stop implements the Receiver interface by calling the underlying Receiver.Stop method.
func (nr *namedReceiver) Stop(ctx context.Context, d gadb.DestV1) error {
	metricRecvTotal.WithLabelValues(d.Type, "STOP")
	return nr.r.Stop(ctx, d)
}

// Receive binds the local adapter identity to the verified response.
func (nr *namedReceiver) Receive(ctx context.Context, response Response) (ResponseOutcome, error) {
	response.Provider = nr.destType
	metricRecvTotal.WithLabelValues(nr.destType, response.Action.String())
	return nr.r.Receive(ctx, response)
}

func (nr *namedReceiver) ConfirmDelivery(ctx context.Context, receipt DeliveryReceipt) error {
	receipt.Provider = nr.destType
	return nr.r.ConfirmDelivery(ctx, receipt)
}
