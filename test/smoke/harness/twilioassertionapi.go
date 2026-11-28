package harness

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/target/goalert/devtools/mocktwilio"
)

type twilioAssertionAPIContext struct {
	t *testing.T
	*twilioAssertionAPI
}

func (w *twilioAssertionAPIContext) Device(number string) PhoneDevice {
	return w.twilioAssertionAPI.Device(w.t, number)
}
func (w *twilioAssertionAPIContext) WaitAndAssert() { w.twilioAssertionAPI.WaitAndAssert(w.t) }

type twilioAssertionAPI struct {
	*mocktwilio.Server

	triggerFn   func(context.Context) error
	sendSMSDest string
	messages    []*mocktwilio.SMS
	calls       []*mocktwilio.VoiceCall

	activeCalls []*mocktwilio.VoiceCall

	ignoredSMS   anyMessage
	ignoredVoice anyMessage

	mx sync.Mutex

	abortCh chan struct{}
}

func newTwilioAssertionAPI(triggerFn func(context.Context) error, srv *mocktwilio.Server, sendSMSDest string) *twilioAssertionAPI {
	return &twilioAssertionAPI{
		triggerFn:   triggerFn,
		Server:      srv,
		sendSMSDest: sendSMSDest,
		abortCh:     make(chan struct{}),
	}
}
func (tw *twilioAssertionAPI) Close() { close(tw.abortCh); tw.Server.Close() }

func (tw *twilioAssertionAPI) WithT(t *testing.T) PhoneAssertions {
	return &twilioAssertionAPIContext{t: t, twilioAssertionAPI: tw}
}

func (tw *twilioAssertionAPI) Device(t *testing.T, number string) PhoneDevice {
	return &twilioAssertionDevice{
		twilioAssertionAPIContext: &twilioAssertionAPIContext{t: t, twilioAssertionAPI: tw},

		number: number,
	}
}

func (tw *twilioAssertionAPI) triggerTimeout() (<-chan error, func()) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	result := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 3 {
			if err := tw.triggerFn(ctx); err != nil {
				result <- err
				return
			}
		}
		select {
		case <-tw.abortCh:
			result <- context.Canceled
		case <-ctx.Done():
			result <- ctx.Err()
		}
	}()
	return result, func() {
		cancel()
		<-done
	}
}

func (tw *twilioAssertionAPI) WaitAndAssert(t *testing.T) {
	t.Helper()
	if t.Failed() {
		// don't wait if test has already failed
		return
	}
	ctx, finish := context.WithTimeout(context.Background(), 2*twilioActionTimeout)
	defer finish()
	tw.mx.Lock()
	defer tw.mx.Unlock()
	t.Log("WaitAndAssert: waiting for unexpected messages")

	for _, sms := range tw.messages {
		if tw.ignoredSMS.match(sms) {
			continue
		}
		t.Fatal("found unexpected SMS (details withheld)")
	}
	for _, call := range tw.calls {
		if tw.ignoredVoice.matchVoice(t, ctx, call) {
			continue
		}
		t.Fatal("found unexpected voice call (details withheld)")
	}

	timeout, cancel := tw.triggerTimeout()
	defer cancel()
waitLoop:
	for {
		if ctx.Err() != nil {
			t.Fatal("Twilio notification check timed out")
		}
		select {
		case <-ctx.Done():
			t.Fatal("Twilio notification check timed out")
		case sms := <-tw.SMS():
			if tw.ignoredSMS.match(sms) {
				sms.Accept()
				continue
			}
			t.Fatal("got unexpected SMS (details withheld)")
		case call := <-tw.VoiceCalls():
			if tw.ignoredVoice.matchVoice(t, ctx, call) {
				call.Accept()
				hangupVoice(t, ctx, call)
				continue
			}
			t.Fatal("got unexpected voice call (details withheld)")
		case err := <-timeout:
			if !errors.Is(err, context.DeadlineExceeded) {
				requireDBNoError(t, err, "advance Twilio notification cycle")
			}
			break waitLoop
		}
	}

	tw.ignoredSMS = nil
	tw.ignoredVoice = nil
	tw.calls = nil
	tw.messages = nil
	for _, call := range tw.activeCalls {
		hangupVoice(t, ctx, call)
	}
	tw.activeCalls = nil
}

// Twilio will return PhoneAssertions for the given testing context.
func (h *Harness) Twilio(t *testing.T) PhoneAssertions { return h.tw.WithT(t) }
