package twilio

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/config"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/nfymsg"
)

type receiptRetryReceiver struct {
	notification.Receiver
	receipts []notification.DeliveryReceipt
	updates  int
}

func TestSendRecordsOnlyConfirmedTwilioResults(t *testing.T) {
	for _, voice := range []bool{false, true} {
		t.Run(map[bool]string{false: "SMS", true: "Voice"}[voice], func(t *testing.T) {
			for _, tc := range []struct {
				name, responseStatus string
				httpStatus           int
				wantEvent            bool
			}{
				{"failed-message-with-exception", "failed", http.StatusCreated, true},
				{"unsupported-status", "future_value", http.StatusCreated, false},
				{"rejected-request-without-message", "", http.StatusBadRequest, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					const sender, recipient = "+12025550101", "+12025550102"
					externalID := "SM" + strings.Repeat("0", 32)
					if voice {
						externalID = "CA" + strings.Repeat("0", 32)
					}
					api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.WriteHeader(tc.httpStatus)
						if tc.httpStatus != http.StatusCreated {
							_, _ = w.Write([]byte(`{"status":400,"message":"fixture","code":30003}`))
							return
						}
						_, _ = fmt.Fprintf(w, `{"sid":%q,"from":%q,"to":%q,"status":%q,"ErrorCode":30003,"ErrorMessage":"fixture"}`,
							externalID, sender, recipient, tc.responseStatus)
					}))
					defer api.Close()

					configSource := Config{BaseURL: api.URL, Client: api.Client()}
					receiver := &receiptRetryReceiver{}
					sms := NewSMS(&configSource)
					sms.SetReceiver(receiver)
					send := sms.SendMessage
					message := notification.Test{Base: nfymsg.Base{ID: uuid.NewString(), Dest: NewSMSDest(recipient)}}
					if voice {
						calls := &Voice{c: &configSource}
						calls.SetReceiver(receiver)
						send = calls.SendMessage
						message.Dest = NewVoiceDest(recipient)
					}
					var cfg config.Config
					cfg.Twilio.Enable = true
					cfg.Twilio.AccountSID = "synthetic-account"
					cfg.Twilio.AuthToken = "synthetic-token"
					cfg.Twilio.FromNumber = sender
					cfg.General.PublicURL = "https://example.invalid"
					attempt := uuid.New()
					ctx := notification.AlertDeliveryContext(cfg.Context(t.Context()), nfymsg.AlertDelivery{AttemptID: attempt})
					_, err := send(ctx, message)
					var rejected *Exception
					require.ErrorAs(t, err, &rejected)
					if tc.wantEvent {
						require.Equal(t, []notification.DeliveryReceipt{{
							Account: cfg.Twilio.AccountSID, Recipient: recipient, Route: sender,
							AttemptID: attempt, ExternalID: externalID, State: notification.StateFailedPerm,
						}}, receiver.receipts)
					} else {
						require.Empty(t, receiver.receipts)
					}
				})
			}
		})
	}
}

func (r *receiptRetryReceiver) ConfirmDelivery(_ context.Context, receipt notification.DeliveryReceipt) error {
	r.receipts = append(r.receipts, receipt)
	if len(r.receipts) == 1 {
		return errors.New("synthetic receipt persistence failure")
	}
	return nil
}

func (r *receiptRetryReceiver) SetMessageStatus(context.Context, string, *notification.Status) error {
	r.updates++
	return nil
}

func TestDeliveryReceiptRetry(t *testing.T) {
	for _, voice := range []bool{false, true} {
		t.Run(map[bool]string{false: "SMS", true: "Voice"}[voice], func(t *testing.T) {
			receiver := new(receiptRetryReceiver)
			var handle http.HandlerFunc = (&SMS{r: receiver}).ServeStatusCallback
			form := url.Values{
				"From": {"+12025550101"}, "To": {"+12025550102"},
				"MessageStatus": {"delivered"}, "MessageSid": {"SM" + strings.Repeat("0", 32)},
			}
			if voice {
				handle = (&Voice{r: receiver}).ServeStatusCallback
				form.Set("CallStatus", "completed")
				form.Set("CallSid", "CA"+strings.Repeat("0", 32))
			}
			var cfg config.Config
			cfg.Twilio.Enable = true
			cfg.Twilio.AccountSID = "synthetic-account"
			cfg.Twilio.AuthToken = "synthetic-signature-key"
			cfg.General.PublicURL = "https://example.invalid"
			attemptID := uuid.New()
			params := url.Values{msgParamAttempt: {attemptID.String()}}
			callback, err := (&SMSOptions{CallbackParams: params}).StatusCallbackURL(cfg)
			if voice {
				callback, err = (&VoiceOptions{CallbackParams: params}).StatusCallbackURL(cfg)
			}
			require.NoError(t, err)
			parsed, err := url.Parse(callback)
			require.NoError(t, err)
			require.Equal(t, "rc=2&rp=ct,5xx", parsed.Fragment)
			require.Equal(t, attemptID.String(), parsed.Query().Get(msgParamAttempt))
			parsed.Fragment = ""
			handler := WrapValidation(handle, Config{})
			for _, want := range []int{http.StatusServiceUnavailable, http.StatusOK} {
				req := httptest.NewRequest(http.MethodPost, parsed.RequestURI(), strings.NewReader(form.Encode()))
				req = req.WithContext(cfg.Context(req.Context()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("X-Twilio-Signature", string(Signature(cfg.Twilio.AuthToken, config.RequestURL(req), form)))
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				require.Equal(t, want, rec.Code)
			}
			require.Len(t, receiver.receipts, 2)
			require.Equal(t, receiver.receipts[0], receiver.receipts[1])
			require.Equal(t, attemptID, receiver.receipts[1].AttemptID)
			require.True(t, receiver.receipts[1].State.IsOK())
			require.Equal(t, 1, receiver.updates)
		})
	}
}
