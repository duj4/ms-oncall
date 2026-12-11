package smoke

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

type webhookChannelMessage struct {
	POSTDataOnCallNotification
	Summary  string
	Details  string
	LogEntry string
}

// Use a native webhook as a notification channel in the shared Engine tests.
// Each path is a distinct channel, with the same transport for all of them.
func recordedWebhookChannels(t *testing.T, paths ...string) (string, map[string]chan webhookChannelMessage) {
	t.Helper()
	harness.RequireDatabase(t)
	messages := make(map[string]chan webhookChannelMessage, len(paths))
	for _, path := range paths {
		messages[path] = make(chan webhookChannelMessage, 16)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queue, ok := messages[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			t.Errorf("unexpected webhook path %q", r.URL.Path)
			return
		}
		var msg webhookChannelMessage
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			t.Error("invalid webhook payload in channel fixture")
			return
		}
		select {
		case queue <- msg:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			t.Error("unexpected excess webhook messages")
		}
	}))
	t.Cleanup(server.Close)
	return server.URL, messages
}

func takeWebhookChannelMessage(t *testing.T, messages <-chan webhookChannelMessage) webhookChannelMessage {
	t.Helper()
	select {
	case msg := <-messages:
		return msg
	case <-time.After(15 * time.Second):
		t.Fatal("no webhook delivery arrived")
		return webhookChannelMessage{}
	}
}

func expectWebhookOnCall(t *testing.T, messages <-chan webhookChannelMessage, schedule string, users ...string) {
	t.Helper()
	msg := takeWebhookChannelMessage(t, messages)
	require.Equal(t, "ScheduleOnCallUsers", msg.Type)
	require.Equal(t, schedule, msg.ScheduleName)
	var names []string
	for _, user := range msg.Users {
		names = append(names, user.Name)
	}
	require.ElementsMatch(t, users, names)
}
