package twilio

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/target/goalert/config"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/util/log"
)

func recordSendReceipt(ctx context.Context, receiver notification.Receiver, recipient string, result *notification.SentMessage) {
	attempt := notification.AlertDeliveryFromContext(ctx).AttemptID
	if attempt == uuid.Nil || result.ExternalID == "" || result.SrcValue == "" {
		return
	}
	// Bind the trustworthy response while its ID and state are available,
	// including when Twilio also returned an exception. The send result
	// still follows the existing queue error and retry handling.
	cfg := config.FromContext(ctx)
	err := receiver.ConfirmDelivery(ctx, notification.DeliveryReceipt{
		Account: cfg.Twilio.AccountSID, Recipient: recipient, Route: strings.TrimPrefix(result.SrcValue, "rcs:"),
		AttemptID: attempt, ExternalID: result.ExternalID, State: result.State,
	})
	if err != nil {
		log.Log(ctx, fmt.Errorf("record notification delivery receipt: %w", err))
	}
}
