package harness

import (
	"github.com/target/goalert/devtools/mocktwilio"
)

type twilioAssertionSMS struct {
	*twilioAssertionDevice
	*mocktwilio.SMS
}

var _ ExpectedSMS = &twilioAssertionSMS{}

func (sms *twilioAssertionSMS) ThenReply(body string) SMSReply {
	err := sms.Server.SendSMS(sms.To(), sms.From(), body)
	if err != nil {
		sms.t.Fatalf("reply to Twilio SMS: %s", safeRequestError(err))
	}
	return sms
}
