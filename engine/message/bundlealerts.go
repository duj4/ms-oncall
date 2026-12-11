package message

import (
	"sort"

	"github.com/google/uuid"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/twilio"
)

func typeOrder(msg Message) int {
	if msg.Type == notification.MessageTypeAlertBundle {
		return 0
	}

	return 1
}

// bundleAlertMessages groups pending delivery intents. Interactive bundles
// group by recipient and Organization. Other transports keep their Service grouping.
//
// It also handles updating the outgoing_messages table by marking bundled messages with the `bundled`
// status and creating a new bundled message placeholder.
func bundleAlertMessages(messages []Message, newBundleFunc func(Message) (string, error), bundleFunc func(string, []string) error) ([]Message, error) {
	toProcess, result := splitPendingByType(messages, notification.MessageTypeAlert, notification.MessageTypeAlertBundle)
	// sort by type, then CreatedAt
	sort.Slice(toProcess, func(i, j int) bool {
		if toProcess[i].Type != toProcess[j].Type {
			return typeOrder(toProcess[i]) < typeOrder(toProcess[j])
		}
		return toProcess[i].CreatedAt.Before(toProcess[j].CreatedAt)
	})

	type key struct {
		notification.DestID
		ServiceID string
		OrgID     uuid.UUID
		UserID    string
		Provider  string
	}

	groups := make(map[key][]Message)
	for _, msg := range toProcess {
		if msg.ResponseFrozen || msg.KeepSingle {
			result = append(result, msg)
			continue
		}
		key := key{
			DestID:    msg.DestID,
			ServiceID: msg.ServiceID,
		}
		if msg.BundleOrganization.Valid {
			key.ServiceID = ""
			key.OrgID = msg.BundleOrganization.UUID
			key.UserID = msg.UserID
			key.Provider = msg.Dest.Type
		}
		groups[key] = append(groups[key], msg)
	}

	for _, msgs := range groups {
		// skip single messages
		if len(msgs) == 1 {
			result = append(result, msgs[0])
			continue
		}

		if msgs[0].BundleOrganization.Valid {
			// Seal one bounded group at send time. An existing bundle is kept
			// on its own so its persisted leaf count cannot grow without bound.
			for len(msgs) > 0 && msgs[0].Type == notification.MessageTypeAlertBundle {
				result = append(result, msgs[0])
				msgs = msgs[1:]
			}
			for len(msgs) > 0 {
				n := min(len(msgs), 100)
				// Multiple rule paths for one Alert still have Single actions.
				if !containsDistinctAlerts(msgs[:n]) {
					result = append(result, msgs[:n]...)
					msgs = msgs[n:]
					continue
				}
				group, err := bundleGroup(msgs[:n], newBundleFunc, bundleFunc)
				if err != nil {
					return nil, err
				}
				result = append(result, group)
				msgs = msgs[n:]
			}
			continue
		}

		group, err := bundleGroup(msgs, newBundleFunc, bundleFunc)
		if err != nil {
			return nil, err
		}
		result = append(result, group)
	}

	return result, nil
}

func containsDistinctAlerts(msgs []Message) bool {
	for _, msg := range msgs[1:] {
		if msg.AlertID != msgs[0].AlertID {
			return true
		}
	}
	return false
}

func bundleGroup(msgs []Message, newBundle func(Message) (string, error), attach func(string, []string) error) (Message, error) {
	root := msgs[0]
	if len(msgs) == 1 {
		return root, nil
	}

	children := msgs
	if root.Type == notification.MessageTypeAlertBundle {
		children = msgs[1:]
	} else {
		if root.BundleOrganization.Valid {
			root.ServiceID = ""
		}
		id, err := newBundle(root)
		if err != nil {
			return Message{}, err
		}
		root.Type = notification.MessageTypeAlertBundle
		root.ID = id
		root.AlertID = 0
	}
	ids := make([]string, len(children))
	for i, child := range children {
		ids[i] = child.ID
	}
	return root, attach(root.ID, ids)
}

func responseProvider(provider string) bool {
	return provider == twilio.DestTypeTwilioSMS || provider == twilio.DestTypeTwilioVoice
}
