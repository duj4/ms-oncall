package harness

import (
	"context"
	"strings"
	"testing"

	"github.com/target/goalert/devtools/mocktwilio"
)

func containsAllIgnoreCase(s string, substrs []string) bool {
	s = strings.ToLower(s)
	for _, sub := range substrs {
		if !strings.Contains(s, strings.ToLower(sub)) {
			return false
		}
	}

	return true
}

type messageMatcher struct {
	number   string
	keywords []string
}
type devMessage interface {
	To() string
	Body() string
}

func (m messageMatcher) match(msg devMessage) bool {
	return strings.TrimPrefix(msg.To(), "rcs:") == m.number && containsAllIgnoreCase(msg.Body(), m.keywords)
}

type anyMessage []messageMatcher

func (any anyMessage) match(msg devMessage) bool {
	for _, m := range any {
		if m.match(msg) {
			return true
		}
	}
	return false
}

func (m messageMatcher) matchVoice(t *testing.T, ctx context.Context, call *mocktwilio.VoiceCall) bool {
	t.Helper()
	return strings.TrimPrefix(call.To(), "rcs:") == m.number && containsAllIgnoreCase(readVoiceBody(t, ctx, call), m.keywords)
}

func (any anyMessage) matchVoice(t *testing.T, ctx context.Context, call *mocktwilio.VoiceCall) bool {
	t.Helper()
	for _, m := range any {
		if m.matchVoice(t, ctx, call) {
			return true
		}
	}
	return false
}
