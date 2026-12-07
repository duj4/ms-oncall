package oncalldirectory

import (
	"testing"

	"github.com/target/goalert/gadb"
	"github.com/target/goalert/integrationkey/expiryrecipient"
)

func TestContactProjectionUsesApprovedTypesAndDomains(t *testing.T) {
	policy, err := expiryrecipient.NewPolicy([]string{"example.invalid", "*.work.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	const number = "+12025550123"
	for _, test := range []struct {
		name, method, field, value, legacy, purpose, expected string
	}{
		{"voice", "builtin-twilio-voice", "phone_number", number, "VOICE", WorkMobile, number},
		{"voice legacy mismatch", "builtin-twilio-voice", "phone_number", number, "SMS", WorkMobile, ""},
		{"sms", "builtin-twilio-sms", "phone_number", number, "SMS", WorkMobile, ""},
		{"email", "builtin-smtp-email", "email_address", "Ops+Day@Example.Invalid", "EMAIL", WorkEmail, "Ops+Day@example.invalid"},
		{"work subdomain", "builtin-smtp-email", "email_address", "ops@region.work.invalid", "EMAIL", WorkEmail, "ops@region.work.invalid"},
		{"work apex", "builtin-smtp-email", "email_address", "ops@work.invalid", "EMAIL", WorkEmail, ""},
		{"suffix collision", "builtin-smtp-email", "email_address", "ops@nexample.invalid", "EMAIL", WorkEmail, ""},
		{"multiple mailboxes", "builtin-smtp-email", "email_address", "ops@example.invalid,other@example.invalid", "EMAIL", WorkEmail, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			dest := gadb.NewDestV1(test.method, test.field, test.value)
			contact, ok := ProjectContact(dest, test.legacy, test.value, test.purpose, policy)
			if ok != (test.expected != "") || contact.Address != test.expected {
				t.Fatal("unexpected Directory eligibility or normalized address")
			}
			dest.SetArg("unapproved_argument", "synthetic")
			if _, ok := ProjectContact(dest, test.legacy, test.value, test.purpose, policy); ok {
				t.Fatal("projected an eligible-looking destination with extra parameters")
			}
		})
	}
}
