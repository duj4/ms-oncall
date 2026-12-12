package twilio

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/target/goalert/config"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/nfydest"
	"github.com/target/goalert/notification/nfymsg"
	"github.com/target/goalert/retry"
	"github.com/target/goalert/util/log"

	"github.com/pkg/errors"
)

var responseReplyRx = regexp.MustCompile(`^([123])\s+([0-9]{11,29})$`)

func NewSMSDest(number string) gadb.DestV1 {
	return gadb.NewDestV1(DestTypeTwilioSMS, FieldPhoneNumber, number)
}

// SMS implements a notification.Sender for Twilio SMS.
type SMS struct {
	c *Config
	r notification.Receiver

	limit *replyLimiter
}

var (
	_ notification.ReceiverSetter = &SMS{}
	_ nfydest.MessageSender       = &SMS{}
	_ nfydest.MessageStatuser     = &SMS{}
)

// NewSMS performs operations like validating essential parameters, registering the Twilio client and db
// and adding routes for successful and unsuccessful message delivery to Twilio
func NewSMS(c *Config) *SMS {
	return &SMS{c: c, limit: newReplyLimiter()}
}

// SetReceiver sets the notification.Receiver for incoming messages and status updates.
func (s *SMS) SetReceiver(r notification.Receiver) { s.r = r }

// Status provides the current status of a message.
func (s *SMS) MessageStatus(ctx context.Context, externalID string) (*notification.Status, error) {
	msg, err := s.c.GetSMS(ctx, externalID)
	if err != nil {
		return nil, err
	}
	if !msg.Status.knownOutgoingState() {
		return nil, notification.ErrStatusUnsupported
	}

	return msg.messageStatus(), nil
}

// Send implements the notification.Sender interface.
func (s *SMS) SendMessage(ctx context.Context, msg notification.Message) (*notification.SentMessage, error) {
	cfg := config.FromContext(ctx)
	if !cfg.Twilio.Enable {
		return nil, errors.New("Twilio provider is disabled")
	}
	if msg.DestType() != DestTypeTwilioSMS {
		return nil, errors.Errorf("unsupported destination type %s; expected SMS", msg.DestType())
	}
	destNumber := msg.DestArg(FieldPhoneNumber)
	if destNumber == cfg.Twilio.FromNumber {
		return nil, errors.New("refusing to send outgoing SMS to FromNumber")
	}

	ctx = log.WithFields(ctx, log.Fields{

		"Type": "TwilioSMS",
	})

	delivery := notification.AlertDeliveryFromContext(ctx)
	reference := ""
	if hasTwoWaySMSSupport(ctx, destNumber) {
		reference = delivery.Reference
	}

	var message string
	var err error
	switch t := msg.(type) {
	case notification.AlertStatus:
		message, err = renderAlertStatusMessage(cfg.ApplicationName(), t)
	case notification.AlertBundle:
		var link string
		if canContainURL(ctx, destNumber) {
			if t.ServiceID == "" {
				link = cfg.CallbackURL("/alerts")
			} else {
				link = cfg.CallbackURL(fmt.Sprintf("/services/%s/alerts", t.ServiceID))
			}
		}

		message, err = renderAlertBundleMessage(cfg.ApplicationName(), t, link, reference)
	case notification.Alert:
		var link string
		if canContainURL(ctx, destNumber) {
			link = cfg.CallbackURL(fmt.Sprintf("/alerts/%d", t.AlertID))
		}

		message, err = renderAlertMessage(cfg.ApplicationName(), t, link, reference)
	case notification.Test:
		message = fmt.Sprintf("%s: Test message.", cfg.ApplicationName())
	case notification.Verification:
		message = fmt.Sprintf("%s: Verification code: %s", cfg.ApplicationName(), t.Code)
	default:
		return nil, errors.Errorf("unhandled message type %T", t)
	}
	if err != nil {
		return nil, errors.Wrap(err, "render message")
	}

	opts := &SMSOptions{
		ValidityPeriod: time.Second * 10,
		CallbackParams: make(url.Values),
	}
	opts.CallbackParams.Set(msgParamID, msg.MsgID())
	if delivery.AttemptID != uuid.Nil {
		opts.CallbackParams.Set(msgParamAttempt, delivery.AttemptID.String())
	}
	// Actually send notification to end user & receive Message Status
	resp, err := s.c.SendSMS(ctx, destNumber, message, opts)
	if resp != nil && resp.Status.knownOutgoingState() {
		recordSendReceipt(ctx, s.r, destNumber, resp.sentMessage())
	}
	if err != nil {
		return nil, errors.Wrap(err, "send message")
	}

	// If the message was sent successfully, reset reply limits.
	s.limit.Reset(destNumber)

	return resp.sentMessage(), nil
}

func (s *SMS) ServeStatusCallback(w http.ResponseWriter, req *http.Request) {
	if disabled(w, req) {
		return
	}
	ctx := req.Context()
	cfg := config.FromContext(ctx)
	status := MessageStatus(req.FormValue("MessageStatus"))
	sid := validSID(req.FormValue("MessageSid"))
	var number string
	if cfg.Twilio.RCSSenderID != "" && req.FormValue("From") == "rcs:"+cfg.Twilio.RCSSenderID {
		number = validPhone(strings.TrimPrefix(req.FormValue("To"), "rcs:"))
	} else {
		number = validPhone(req.FormValue("To"))
	}
	if status == "" || sid == "" || number == "" {
		http.Error(w, "", http.StatusBadRequest)
		return
	}

	ctx = log.WithFields(ctx, log.Fields{
		"Status": nfymsg.DiagnosticText(string(status)),
		"SID":    sid,

		"Type": "TwilioSMS",
	})
	msg := Message{SID: sid, Status: status, From: strings.TrimPrefix(req.FormValue("From"), "rcs:")}
	messageStatus := msg.messageStatus()

	log.Debugf(ctx, "Got Twilio SMS status callback.")

	if attempt, err := uuid.Parse(req.URL.Query().Get(msgParamAttempt)); err == nil && status.knownOutgoingState() {
		account, ok := callbackAccount(req)
		if !ok {
			http.Error(w, "", http.StatusBadRequest)
			return
		}
		err := s.r.ConfirmDelivery(ctx, notification.DeliveryReceipt{
			Account: account, Recipient: number, Route: msg.From, AttemptID: attempt,
			ExternalID: sid, State: messageStatus.State,
		})
		if err != nil {
			log.Log(ctx, fmt.Errorf("confirm SMS attempt: %w", err))
			if errors.Is(err, notification.ErrResponseUnavailable) {
				http.Error(w, "", http.StatusBadRequest)
			} else {
				http.Error(w, "", http.StatusServiceUnavailable)
			}
			return
		}
	}
	err := s.r.SetMessageStatus(ctx, sid, messageStatus)
	if err != nil {
		// log and continue
		log.Log(ctx, err)
	}
}

// isStopMessage checks the body of the message against single-word matches
// i.e. "stop" will unsubscribe, however "please stop" will not.
func isStopMessage(body string) bool {
	switch strings.ToLower(body) {
	case "stop", "stopall", "unsubscribe", "cancel", "end", "quit":
		return true
	}

	return false
}

// isStartMessage checks the body of the message against single-word matches
// i.e. "start" will resubscribe, however "please start" will not.
func isStartMessage(body string) bool {
	switch strings.ToLower(body) {
	case "start", "yes", "unstop":
		return true
	}

	return false
}

func (s *SMS) ServeMessage(w http.ResponseWriter, req *http.Request) {
	if disabled(w, req) {
		return
	}
	ctx := req.Context()
	cfg := config.FromContext(ctx)
	from := validPhone(strings.TrimPrefix(req.FormValue("From"), "rcs:"))
	if from == "" || from == cfg.Twilio.FromNumber || from == cfg.Twilio.RCSSenderID {
		http.Error(w, "", http.StatusBadRequest)
		return
	}

	ctx = log.WithFields(ctx, log.Fields{

		"Type": "TwilioSMS",
	})

	respond := func(isPassive bool, msg string) {
		if !isPassive {
			// always reset if an action was taken
			s.limit.Reset(from)
		}

		if s.limit.ShouldDrop(from) {
			log.Debugf(ctx, "SMS passive reply limit reached, not replying.")
			return
		}

		if isPassive {
			valid, err := s.r.IsKnownDest(ctx, gadb.NewDestV1(DestTypeTwilioSMS, FieldPhoneNumber, from))
			if err != nil {
				log.Log(ctx, fmt.Errorf("check if known SMS number: %w", err))
			} else if !valid {
				// don't respond if the number is not known
				return
			}
			s.limit.RecordPassiveReply(from)
		}
		smsFrom := req.FormValue("To")
		if cfg.Twilio.MessagingServiceSID != "" {
			smsFrom = cfg.Twilio.MessagingServiceSID
		}
		_, err := s.c.SendSMS(ctx, from, msg, &SMSOptions{FromNumber: smsFrom})
		if err != nil {
			log.Log(ctx, errors.Wrap(err, "send response"))
		}
	}
	retryOpts := []retry.Option{
		retry.Log(ctx),
		retry.Limit(10),
		retry.FibBackoff(time.Second),
	}

	// handle start and stop codes from user
	body := req.FormValue("Body")
	if isStartMessage(body) {
		err := retry.DoTemporaryError(func(int) error { return s.r.Start(ctx, NewSMSDest(from)) }, retryOpts...)
		if err != nil {
			log.Log(ctx, fmt.Errorf("process START message: %w", err))
		}
		return
	}
	if isStopMessage(body) {
		err := retry.DoTemporaryError(func(int) error { return s.r.Stop(ctx, NewSMSDest(from)) }, retryOpts...)
		if err != nil {
			log.Log(ctx, fmt.Errorf("process STOP message: %w", err))
		}
		return
	}

	if cfg.Twilio.DisableTwoWaySMS {
		respond(true, "Response codes are currently disabled. Visit the dashboard to manage alerts.")
		return
	}

	match := responseReplyRx.FindStringSubmatch(strings.TrimSpace(body))
	account, ok := callbackAccount(req)
	route := strings.TrimPrefix(req.FormValue("To"), "rcs:")
	if len(match) != 3 || !ok || route == "" {
		respond(true, "Reply with an action and the reference from the notification, or visit the dashboard. To unsubscribe, reply STOP.")
		return
	}
	var action notification.Result
	switch match[1] {
	case "1":
		action = notification.ResultAcknowledge
	case "2":
		action = notification.ResultResolve
	case "3":
		action = notification.ResultEscalate
	}

	var outcome notification.ResponseOutcome
	err := retry.DoTemporaryError(func(int) error {
		var err error
		outcome, err = s.r.Receive(ctx, notification.Response{
			Account: account, Recipient: from, Route: route, Reference: match[2], Action: action,
		})
		return err
	}, retryOpts...)
	if err != nil {
		if !errors.Is(err, notification.ErrResponseUnavailable) {
			log.Log(ctx, fmt.Errorf("process SMS response: %w", err))
		}
		respond(true, "Response unavailable. Visit the dashboard to manage alerts.")
		return
	}
	if outcome.Applied == 0 {
		respond(true, "No alerts changed. Visit the dashboard to check current status.")
		return
	}
	respond(false, fmt.Sprintf("Response applied to %d of %d notified alerts.", outcome.Applied, outcome.Total))
}
