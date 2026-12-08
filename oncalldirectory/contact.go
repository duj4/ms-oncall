// Package oncalldirectory implements the narrow on-call collaboration projection.
package oncalldirectory

import (
	"slices"
	"strings"

	"github.com/nyaruka/phonenumbers"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/integrationkey/expiryrecipient"
)

const (
	OfficePhone = "office_phone"
	WorkMobile  = "work_mobile"
	OnCallPhone = "on_call_phone"
	WorkEmail   = "work_email"
)

type Contact struct {
	Purpose string
	Label   string
	Address string
}

// NormalizeWorkDomains uses the same DNS syntax as the existing work-domain
// matcher. The configured list belongs to the Directory alone.
func NormalizeWorkDomains(rules []string) ([]string, error) {
	if _, err := expiryrecipient.NewPolicy(rules); err != nil {
		return nil, err
	}
	normalized := make([]string, len(rules))
	for i, rule := range rules {
		normalized[i] = strings.ToLower(rule)
	}
	slices.Sort(normalized)
	return slices.Compact(normalized), nil
}

// ProjectContact selects only the approved argument from the exact, verified
// destination. Legacy fields are used to detect disagreements, never as a
// source of publicly usable addresses.
func ProjectContact(dest gadb.DestV1, legacyType, legacyValue, purpose string, policy expiryrecipient.Policy) (Contact, bool) {
	if len(dest.Args) != 1 {
		return Contact{}, false
	}
	contact := Contact{Purpose: purpose}
	switch dest.Type {
	case "builtin-twilio-voice":
		number := dest.Args["phone_number"]
		if legacyType != "VOICE" || legacyValue != number {
			return Contact{}, false
		}
		switch purpose {
		case OfficePhone:
			contact.Label = "Office phone"
		case WorkMobile:
			contact.Label = "Work mobile"
		case OnCallPhone:
			contact.Label = "On-call phone"
		default:
			return Contact{}, false
		}
		parsed, err := phonenumbers.Parse(number, "")
		if err != nil || parsed.GetExtension() != "" || !phonenumbers.IsValidNumber(parsed) {
			return Contact{}, false
		}
		contact.Address = phonenumbers.Format(parsed, phonenumbers.E164)
	case "builtin-smtp-email":
		raw := dest.Args["email_address"]
		address, ok := expiryrecipient.Normalize(raw)
		if legacyType != "EMAIL" || legacyValue != raw || purpose != WorkEmail || !ok || !policy.Allows(address) {
			return Contact{}, false
		}
		contact.Label, contact.Address = "Work email", address
	default:
		return Contact{}, false
	}
	return contact, true
}

func PurposesFor(dest gadb.DestV1) []string {
	switch dest.Type {
	case "builtin-twilio-voice":
		return []string{OfficePhone, WorkMobile, OnCallPhone}
	case "builtin-smtp-email":
		return []string{WorkEmail}
	default:
		return nil
	}
}
