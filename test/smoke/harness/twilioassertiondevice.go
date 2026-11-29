package harness

import (
	"context"
	"errors"
	"github.com/target/goalert/devtools/mocktwilio"
)

type twilioAssertionDevice struct {
	*twilioAssertionAPIContext
	number string
}

func (dev *twilioAssertionDevice) newMatcher(keywords []string) messageMatcher {
	return messageMatcher{number: dev.number, keywords: keywords}
}

func (dev *twilioAssertionDevice) _expectVoice(keywords ...string) *twilioAssertionVoiceCall {
	dev.t.Helper()
	dev.mx.Lock()
	defer dev.mx.Unlock()

	m := dev.newMatcher(keywords)
	ctx, stop := context.WithTimeout(context.Background(), twilioActionTimeout)
	defer stop()

	for i, call := range dev.calls {
		if !m.matchVoice(dev.t, ctx, call) {
			continue
		}

		dev.calls = append(dev.calls[:i], dev.calls[i+1:]...)

		return &twilioAssertionVoiceCall{twilioAssertionDevice: dev, VoiceCall: call}
	}

	wait, cancel := context.WithTimeout(dev.t.Context(), twilioTriggerBudget)
	defer cancel()
	trigger := dev.triggerTimeout(wait)
	defer dev.stopTrigger(dev.t, trigger)
	for {
		var call *mocktwilio.VoiceCall
		select {
		case call = <-dev.VoiceCalls():
		case <-trigger.done:
			if errors.Is(trigger.err, context.DeadlineExceeded) {
				dev.t.Fatal("Twilio: timeout waiting for voice call")
			}
			requireDBNoError(dev.t, trigger.err, "wait for Twilio voice call")
			dev.t.Fatal("Twilio: timeout waiting for voice call")
		case <-wait.Done():
			dev.t.Fatal("Twilio: timeout waiting for voice call")
		}
		dev.t.Log("received Twilio voice call")
		if !m.matchVoice(dev.t, ctx, call) {
			dev.calls = append(dev.calls, call)
			continue
		}

		return &twilioAssertionVoiceCall{twilioAssertionDevice: dev, VoiceCall: call}
	}
}

func (dev *twilioAssertionDevice) _expectSMS(includePrev bool, keywords ...string) *twilioAssertionSMS {
	dev.t.Helper()
	dev.mx.Lock()
	defer dev.mx.Unlock()

	m := dev.newMatcher(keywords)

	if includePrev {
		for i, sms := range dev.messages {
			if !m.match(sms) {
				continue
			}

			dev.messages = append(dev.messages[:i], dev.messages[i+1:]...)
			return &twilioAssertionSMS{twilioAssertionDevice: dev, SMS: sms}
		}
	}

	wait, cancel := context.WithTimeout(dev.t.Context(), twilioTriggerBudget)
	defer cancel()
	trigger := dev.triggerTimeout(wait)
	defer dev.stopTrigger(dev.t, trigger)
	for {
		var sms *mocktwilio.SMS
		select {
		case sms = <-dev.SMS():
		case <-trigger.done:
			if errors.Is(trigger.err, context.DeadlineExceeded) {
				dev.t.Fatal("Twilio: timeout waiting for SMS")
			}
			requireDBNoError(dev.t, trigger.err, "wait for Twilio SMS")
			dev.t.Fatal("Twilio: timeout waiting for SMS")
		case <-wait.Done():
			dev.t.Fatal("Twilio: timeout waiting for SMS")
		}
		dev.t.Log("received Twilio SMS")
		if !m.match(sms) {
			dev.messages = append(dev.messages, sms)
			continue
		}

		return &twilioAssertionSMS{twilioAssertionDevice: dev, SMS: sms}
	}
}

func (dev *twilioAssertionDevice) ExpectSMS(keywords ...string) ExpectedSMS {
	dev.t.Helper()
	sms := dev._expectSMS(true, keywords...)
	sms.Accept()
	return sms
}

func (dev *twilioAssertionDevice) RejectSMS(keywords ...string) {
	dev.t.Helper()
	sms := dev._expectSMS(true, keywords...)
	sms.Reject()
}

func (sms *twilioAssertionSMS) ThenExpect(keywords ...string) ExpectedSMS {
	sms.t.Helper()
	sms = sms._expectSMS(false, keywords...)
	sms.Accept()
	return sms
}

func (dev *twilioAssertionDevice) ExpectVoice(keywords ...string) ExpectedCall {
	dev.t.Helper()
	call := dev._expectVoice(keywords...)
	dev.mx.Lock()
	call.Accept()
	dev.activeCalls = append(dev.activeCalls, call.VoiceCall)
	dev.mx.Unlock()
	return call
}

func (dev *twilioAssertionDevice) RejectVoice(keywords ...string) {
	dev.t.Helper()
	call := dev._expectVoice(keywords...)
	ctx, cancel := context.WithTimeout(context.Background(), twilioActionTimeout)
	defer cancel()
	if err := call.RejectContext(ctx); err != nil {
		dev.t.Fatalf("reject Twilio voice call: %s", safeRequestError(err))
	}
}

func (dev *twilioAssertionDevice) SendSMS(body string) {
	dev.t.Helper()
	err := dev.Server.SendSMS(dev.number, dev.sendSMSDest, body)
	if err != nil {
		dev.t.Fatalf("send Twilio SMS: %s", safeRequestError(err))
	}
}

func (dev *twilioAssertionDevice) IgnoreUnexpectedSMS(keywords ...string) {
	dev.mx.Lock()
	defer dev.mx.Unlock()
	dev.ignoredSMS = append(dev.ignoredSMS, messageMatcher{number: dev.number, keywords: keywords})
}

func (dev *twilioAssertionDevice) IgnoreUnexpectedVoice(keywords ...string) {
	dev.mx.Lock()
	defer dev.mx.Unlock()
	dev.ignoredVoice = append(dev.ignoredVoice, messageMatcher{number: dev.number, keywords: keywords})
}
