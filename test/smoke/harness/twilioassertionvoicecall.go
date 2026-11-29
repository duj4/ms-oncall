package harness

import (
	"context"
	"github.com/target/goalert/devtools/mocktwilio"
	"testing"
	"time"
)

type twilioAssertionVoiceCall struct {
	*twilioAssertionDevice
	*mocktwilio.VoiceCall
}

const twilioActionTimeout = 10 * time.Second

func readVoiceBody(t *testing.T, ctx context.Context, call *mocktwilio.VoiceCall) string {
	t.Helper()
	body, err := call.BodyContext(ctx)
	if err != nil {
		t.Fatalf("read Twilio voice response: %s", safeRequestError(err))
	}
	return body
}

func hangupVoice(t *testing.T, ctx context.Context, call *mocktwilio.VoiceCall) {
	t.Helper()
	if err := call.HangupContext(ctx); err != nil {
		t.Fatalf("hang up Twilio voice call: %s", safeRequestError(err))
	}
}

var _ ExpectedCall = &twilioAssertionVoiceCall{}

func (call *twilioAssertionVoiceCall) ThenExpect(keywords ...string) ExpectedCall {
	call.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), twilioActionTimeout)
	defer cancel()
	msg := readVoiceBody(call.t, ctx, call.VoiceCall)
	if !containsAllIgnoreCase(msg, keywords) {
		call.t.Fatal("Twilio voice response did not match expected text")
	}

	return call
}
func (call *twilioAssertionVoiceCall) ThenPress(digits string) ExpectedCall {
	call.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), twilioActionTimeout)
	defer cancel()
	if err := call.PressDigitsContext(ctx, digits); err != nil {
		call.t.Fatalf("send Twilio voice digits: %s", safeRequestError(err))
	}
	return call
}
func (call *twilioAssertionVoiceCall) Hangup() {
	call.mx.Lock()
	defer call.mx.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), twilioActionTimeout)
	defer cancel()
	hangupVoice(call.t, ctx, call.VoiceCall)

	for i, ac := range call.activeCalls {
		if ac == call.VoiceCall {
			call.activeCalls = append(call.activeCalls[:i], call.activeCalls[i+1:]...)
			break
		}
	}
}
