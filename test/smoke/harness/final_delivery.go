package harness

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// CheckEmailOnly checks both accepted and consumed deliveries after the
// application and mocks have stopped. Keep message IDs and contents private.
func (h *Harness) CheckEmailOnly(t *testing.T, subject string, stages map[int][]string) int {
	t.Helper()
	h.StopProducers()
	sms, voice := h.tw.Recorded()
	require.Zerof(t, sms, "recorded SMS")
	require.Zerof(t, voice, "recorded Voice")
	require.Zerof(t, len(h.tw.Errors()), "unconsumed Twilio errors")
	require.Zerof(t, len(h.tw.messages), "unconsumed SMS")
	require.Zerof(t, len(h.tw.calls), "unconsumed Voice")
	require.Zerof(t, len(h.tw.activeCalls), "active Voice")

	mp := h.email.mp
	mp.readMu.Lock()
	defer mp.readMu.Unlock()
	remaining := make(map[string]bool)
	for _, id := range mp.consumed {
		require.True(t, id != "" && !remaining[id], "duplicate or empty consumed mail ID")
		remaining[id] = true
	}
	type listing struct {
		Total, Unread int
		Messages      []struct {
			ID, Subject string
			Read        bool
			To, Cc, Bcc []struct{ Address string }
		}
	}
	list := func(path string) listing {
		var l listing
		require.True(t, mp.doJSON(context.Background(), http.MethodGet, "http://"+mp.apiAddr+"/api/v1/"+path, nil, &l))

		return l
	}
	all := list("messages")
	require.Equal(t, all.Total, len(all.Messages), "incomplete mail inventory")
	require.Zero(t, all.Unread, "unread Mailpit messages")
	require.Equal(t, all.Total, len(remaining), "consumed mail count")
	byID := make(map[string]string)
	for _, m := range all.Messages {
		require.True(t, m.Read && remaining[m.ID] && m.Subject == subject, "unexpected Mailpit message")
		require.True(t, len(m.To) == 1 && len(m.Cc) == 0 && len(m.Bcc) == 0, "unexpected mail envelope")
		delete(remaining, m.ID)
		byID[m.ID] = m.To[0].Address
	}
	for stage, addresses := range stages {
		query := url.QueryEscape(fmt.Sprintf("\"%d-day reminder\"", stage))
		group := list("search?query=" + query)
		require.Equal(t, len(addresses), len(group.Messages), "wrong delivery stage count")
		want := map[string]bool{}
		for _, address := range addresses {
			want[address] = true
		}
		for _, m := range group.Messages {
			address, ok := byID[m.ID]
			require.True(t, ok && want[address], "wrong or duplicate recipient for delivery stage")
			delete(want, address)
			delete(byID, m.ID)
		}
		require.Zero(t, len(want))
	}
	require.Zero(t, len(byID), "unmatched mail")
	return all.Total
}
