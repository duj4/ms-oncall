package nfymsg

import "time"

type IntegrationKeyExpiry struct {
	Base
	OrganizationName string
	ServiceName      string
	IntegrationName  string
	ExpiresAt        time.Time
	Remaining        time.Duration
	ManagementPath   string
}

type ExpirySendError string

const (
	ExpirySMTPUnavailable ExpirySendError = "expiry SMTP configuration unavailable"
	ExpirySMTPTemporary   ExpirySendError = "expiry SMTP temporary failure"
	ExpirySMTPPermanent   ExpirySendError = "expiry SMTP permanent failure"
	ExpirySMTPUncertain   ExpirySendError = "expiry SMTP delivery result uncertain"
)

func (e ExpirySendError) Error() string { return string(e) }
