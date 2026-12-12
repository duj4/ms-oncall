package twilio

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/config"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/nfymsg"
)

const testVoiceAttempt = "351d1edf-da0f-4013-8d35-5b349433c71d"

func voiceMenuRequest(callType CallType, bundle, digits string) *http.Request {
	direction := "outbound-api"
	if callType == "" {
		direction = "inbound"
	}
	form := url.Values{
		"Direction": {direction},
		"CallSid":   {"CA" + strings.Repeat("0", 32)},
		"From":      {"+12025550101"},
		"To":        {"+12025550102"},
		"Digits":    {digits},
	}
	query := url.Values{
		"type":          {string(callType)},
		msgParamID:      {"synthetic-message"},
		msgParamSubID:   {"1"},
		msgParamBody:    {b64enc.EncodeToString([]byte("Synthetic voice message"))},
		msgParamBundle:  {bundle},
		msgParamAttempt: {testVoiceAttempt},
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v2/twilio/call?"+query.Encode(), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var cfg config.Config
	cfg.Twilio.Enable = true
	cfg.Twilio.AccountSID = "synthetic-account"
	cfg.General.PublicURL = "https://example.invalid"
	return req.WithContext(cfg.Context(req.Context()))
}

func TestVoiceMenus(t *testing.T) {
	voice := &Voice{r: &voiceResultReceiver{}}
	for _, tc := range []struct {
		name     string
		callType CallType
		bundle   string
		options  []string
	}{
		{"alert", CallTypeAlert, "", []string{"acknowledge, press 4", "escalate, press 5", "close, press 6"}},
		{"alert bundle", CallTypeAlert, "1", []string{"acknowledge these alerts, press 4", "close these alerts, press 6"}},
		{"alert status", CallTypeAlertStatus, "", nil},
		{"test", CallTypeTest, "", nil},
		{"inbound", "", "", []string{"use the application dashboard"}},
		{"verification", CallTypeVerify, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, digits := range []string{"", "*", "1", "3"} {
				rec := httptest.NewRecorder()
				voice.ServeCall(rec, voiceMenuRequest(tc.callType, tc.bundle, digits))
				require.Equal(t, http.StatusOK, rec.Code)
				body := rec.Body.String()
				require.Contains(t, body, "<Gather ")
				require.Contains(t, body, "repeat this message, press star")
				require.NotContains(t, body, "disable voice notifications")
				require.NotContains(t, body, "unenroll")
				require.NotContains(t, body, "<Redirect>")
				if tc.callType != "" {
					require.Contains(t, body, "Synthetic voice message")
				}
				for _, option := range tc.options {
					require.Contains(t, body, option)
				}
				if digits == "1" || digits == "3" {
					require.Contains(t, body, "understand that")
				}
			}
		})
	}
}

type voiceResultReceiver struct {
	notification.Receiver
	results chan notification.Response
}

func (r *voiceResultReceiver) Receive(_ context.Context, response notification.Response) (notification.ResponseOutcome, error) {
	r.results <- response
	return notification.ResponseOutcome{Applied: 1, Total: 2}, nil
}

func (r *voiceResultReceiver) ConfirmDelivery(_ context.Context, _ notification.DeliveryReceipt) error {
	return nil
}

func TestVoiceAlertActions(t *testing.T) {
	for _, tc := range []struct {
		digit, bundle string
		result        notification.Result
	}{
		{"4", "", notification.ResultAcknowledge},
		{"5", "", notification.ResultEscalate},
		{"6", "", notification.ResultResolve},
		{"4", "1", notification.ResultAcknowledge},
		{"6", "1", notification.ResultResolve},
	} {
		t.Run(tc.digit+"/"+tc.bundle, func(t *testing.T) {
			receiver := &voiceResultReceiver{results: make(chan notification.Response, 1)}
			voice := &Voice{r: receiver}
			rec := httptest.NewRecorder()
			voice.ServeCall(rec, voiceMenuRequest(CallTypeAlert, tc.bundle, tc.digit))
			require.Equal(t, http.StatusOK, rec.Code)
			require.Contains(t, rec.Body.String(), "Response applied to 1 of 2 notified alerts.")
			require.Contains(t, rec.Body.String(), "<Hangup>")
			select {
			case result := <-receiver.results:
				require.Equal(t, tc.result, result.Action)
				require.Equal(t, uuid.MustParse(testVoiceAttempt), result.AttemptID)
				require.Equal(t, "CA"+strings.Repeat("0", 32), result.ExternalID)
				require.Equal(t, "+12025550101", result.Route)
				require.Equal(t, "+12025550102", result.Recipient)
			default:
				t.Fatal("voice action was not delivered to the receiver")
			}
		})
	}
}

func TestSpellNumber(t *testing.T) {
	// Test the spell number function
	assert.Equal(t, "1. 2. 3. 4. 5. 6", spellCode("123456"))
}

func TestBuildMessage(t *testing.T) {
	prefix := "This is GoAlert"

	// Test Notification
	result, err := buildMessage(
		prefix,
		notification.Test{},
	)
	assert.Equal(t, fmt.Sprintf("%s with a test message.", prefix), result)
	assert.NoError(t, err)

	// AlertBundle Notification
	result, err = buildMessage(
		prefix,
		notification.AlertBundle{
			Base:        nfymsg.Base{ID: "2"},
			ServiceID:   "3",
			ServiceName: "Widget",
			Count:       5,
		},
	)
	assert.Equal(t, fmt.Sprintf("%s with alert notifications. Service 'Widget' has 5 unacknowledged alerts.", prefix), result)
	assert.NoError(t, err)

	// Alert Notification
	result, err = buildMessage(
		prefix,
		notification.Alert{
			Base:    nfymsg.Base{ID: "2"},
			AlertID: 3,
			Summary: "Widget is Broken",
			Details: "Oh No!",
		},
	)
	assert.Equal(t, fmt.Sprintf("%s with an alert notification. Widget is Broken.", prefix), result)
	assert.NoError(t, err)

	// AlertStatus Notification
	result, err = buildMessage(
		prefix,
		notification.AlertStatus{
			Base:     nfymsg.Base{ID: "2"},
			AlertID:  3,
			Summary:  "Widget is Broken",
			Details:  "Oh No!",
			LogEntry: "Something is Wrong",
		},
	)
	assert.Equal(t, fmt.Sprintf("%s with a status update for alert 'Widget is Broken'. Something is Wrong", prefix), result)
	assert.NoError(t, err)

	// Verification Notification
	result, err = buildMessage(
		prefix,
		notification.Verification{
			Base: nfymsg.Base{ID: "2"},
			Code: "1234",
		},
	)
	assert.Equal(t, fmt.Sprintf("%s with your 4-digit verification code. The code is: %s. Again, your 4-digit verification code is: %s.", prefix, spellCode("1234"), spellCode("1234")), result)
	assert.NoError(t, err)

	// Bad Type
	result, err = buildMessage(
		prefix,
		notification.ScheduleOnCallUsers{
			Base:         nfymsg.Base{ID: "2"},
			ScheduleID:   "3",
			ScheduleName: "4",
			ScheduleURL:  "5",
		},
	)
	assert.Empty(t, result)
	assert.Error(t, err)

	// Missing prefix
	result, err = buildMessage(
		"",
		notification.Test{},
	)
	assert.Empty(t, result)
	assert.Error(t, err)

	// no input
	result, err = buildMessage(
		prefix,
		nil,
	)
	assert.Empty(t, result)
	assert.Error(t, err)
}

func BenchmarkBuildMessage(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_, _ = buildMessage(
			fmt.Sprintf("%d", i),
			notification.Test{
				Base: nfymsg.Base{
					Dest: NewVoiceDest(fmt.Sprintf("+1612555123%d", i)),
					ID:   "2",
				},
			},
		)
	}
}
