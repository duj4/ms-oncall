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

	abortCh    chan struct{}
	triggersMu sync.Mutex
	triggers   map[*twilioTrigger]struct{}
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

const twilioTriggerBudget = 10 * time.Second
const twilioTriggerJoinBudget = time.Second

type twilioTrigger struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error // Published by closing done.
}

func (tw *twilioAssertionAPI) triggerTimeout(parent context.Context) *twilioTrigger {
	ctx, cancel := context.WithTimeout(parent, twilioTriggerBudget)
	trigger := &twilioTrigger{cancel: cancel, done: make(chan struct{})}
	tw.triggersMu.Lock()
	if tw.triggers == nil {
		tw.triggers = make(map[*twilioTrigger]struct{})
	}
	tw.triggers[trigger] = struct{}{}
	tw.triggersMu.Unlock()
	go func() {
		defer close(trigger.done)
		trigger.err = errCleanupGoexit
		defer func() {
			if recover() != nil {
				trigger.err = errCleanupPanic
			}
		}()
		for range 3 {
			if err := tw.triggerFn(ctx); err != nil {
				trigger.err = err
				return
			}
		}
		select {
		case <-tw.abortCh:
			trigger.err = context.Canceled
		case <-ctx.Done():
			// A complete set of cycles followed by a quiet observation
			// window is the successful negative-notification oracle.
			trigger.err = nil
		}
	}()
	return trigger
}

func (tw *twilioAssertionAPI) stopTrigger(t *testing.T, trigger *twilioTrigger) {
	t.Helper()
	trigger.cancel()
	timer := time.NewTimer(twilioTriggerJoinBudget)
	defer timer.Stop()
	select {
	case <-trigger.done:
		tw.triggersMu.Lock()
		delete(tw.triggers, trigger)
		tw.triggersMu.Unlock()
		if trigger.err != nil && !errors.Is(trigger.err, context.Canceled) {
			assertDBNoError(t, trigger.err, "join Twilio trigger")
		}
	case <-timer.C:
		t.Error("join Twilio trigger: TIMED OUT / STILL ACTIVE / NOT VERIFIED")
	}
}

// The cleanup phase owns the wait and reports any overrun. Background
// triggers publish their actual results without calling testing.T.
func (tw *twilioAssertionAPI) joinTriggers(context.Context) error {
	tw.triggersMu.Lock()
	triggers := make([]*twilioTrigger, 0, len(tw.triggers))
	for trigger := range tw.triggers {
		triggers = append(triggers, trigger)
	}
	tw.triggersMu.Unlock()
	var result error
	for _, trigger := range triggers {
		trigger.cancel()
		<-trigger.done
		if trigger.err != nil && !errors.Is(trigger.err, context.Canceled) {
			result = cleanupDiagnostic(safeDBError(trigger.err))
		}
	}
	return result
}

func (tw *twilioAssertionAPI) WaitAndAssert(t *testing.T) {
	t.Helper()
	if t.Failed() {
		// don't wait if test has already failed
		return
	}
	tw.waitAndAssert(t, nil)
}

func (tw *twilioAssertionAPI) waitAndAssert(t *testing.T, refresh <-chan struct{}) {
	t.Helper()
	budget := 2 * twilioActionTimeout
	if refresh != nil {
		budget += 15 * time.Second
	}
	ctx, finish := context.WithTimeout(context.Background(), budget)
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

	trigger := tw.triggerTimeout(ctx)
	defer tw.stopTrigger(t, trigger)
	triggerDone := trigger.done
	var refreshed <-chan struct{}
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
		case <-triggerDone:
			requireDBNoError(t, trigger.err, "advance Twilio notification cycle")
			if refresh != nil {
				triggerDone = nil
				refreshed = refresh
				continue
			}
			break waitLoop
		case <-refreshed:
			t.Log("RiverUI refresh completed after notification cycles")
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
