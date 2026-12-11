package nfymsg

import "github.com/google/uuid"

// AlertDelivery identifies a single provider attempt and its logical reply
// reference. A zero AttemptID represents a notification with no reply authority.
type AlertDelivery struct {
	AttemptID uuid.UUID
	Reference string
}
