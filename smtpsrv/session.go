package smtpsrv

import (
	"context"
	"fmt"
	"io"
	"net/mail"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/mnako/letters"
	"github.com/target/goalert/alert"
	"github.com/target/goalert/internal/workgroup"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/retry"
	"github.com/target/goalert/util/log"
	"github.com/target/goalert/validation/validate"
)

// Session implements an SMTP session that creates alerts.
type Session struct {
	mu     sync.Mutex
	closed bool
	data   *workgroup.Group
	cfg    Config

	envelope   uint64
	from       string
	recipients []acceptedRecipient
}

type acceptedRecipient struct {
	authCtx context.Context
	dedup   string
}

func (s *Session) isValidDomain(d string) bool {
	if strings.EqualFold(d, s.cfg.Domain) {
		return true
	}

	for _, v := range s.cfg.AllowedDomains {
		if strings.EqualFold(v, d) {
			return true
		}
	}

	return false
}

// AuthPlain is called when a client attempts to authenticate using the PLAIN
// auth mechanism. It always returns an error, indicating that PLAIN auth is
// not supported.
func (s *Session) AuthPlain(username, password string) error { return smtp.ErrAuthUnsupported }

// Mail is called when a new SMTP message is received (MAIL FROM). It checks
// that the sender is valid and stores it in the session.
func (s *Session) Mail(from string, opts *smtp.MailOptions) error {
	addr, err := mail.ParseAddress(from)
	if err != nil {
		return &smtp.SMTPError{
			Code:         501,
			EnhancedCode: smtp.EnhancedCode{5, 5, 2},
			Message:      "Syntax error in sender address",
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return smtp.ErrDataReset
	}
	// The protocol still owns the current recipient list until reset.
	// Keep its sender with it until the message finishes or the client sends RSET.
	if s.from != "" {
		return &smtp.SMTPError{
			Code:         503,
			EnhancedCode: smtp.EnhancedCode{5, 5, 1},
			Message:      "MAIL transaction already in progress",
		}
	}
	s.from = addr.String()
	return nil
}

// checkRecipientLocked runs before and after authorization. A reset or logout
// while the store is busy must not admit a recipient into the next message.
func (s *Session) checkRecipientLocked(envelope uint64) error {
	if s.closed || s.envelope != envelope {
		return smtp.ErrDataReset
	}
	if len(s.recipients) >= s.cfg.MaxRecipients {
		return &smtp.SMTPError{
			Code:         452,
			EnhancedCode: smtp.EnhancedCode{4, 5, 3},
			Message:      "Too many recipients",
		}
	}
	return nil
}

// Rcpt is called when a new SMTP message is received (RCPT TO). It checks
// that the recipient is valid and stores it in the session.
//
// It also checks that the recipient is authorized to create alerts.
func (s *Session) Rcpt(recipient string, opts *smtp.RcptOptions) error {
	addr, err := mail.ParseAddress(recipient)
	if err != nil {
		return &smtp.SMTPError{
			Code:         501,
			EnhancedCode: smtp.EnhancedCode{5, 5, 2},
			Message:      "Syntax error in recipient address",
		}
	}
	id, domain, ok := strings.Cut(addr.Address, "@")
	if !ok {
		return &smtp.SMTPError{
			Code:         501,
			EnhancedCode: smtp.EnhancedCode{5, 5, 2},
			Message:      "Syntax error in recipient address",
		}
	}
	if !s.isValidDomain(domain) {
		return &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 7, 1},
			Message:      "Recipient domain not handled here",
		}
	}
	id, dedup, _ := strings.Cut(id, "+")
	err = validate.UUID("recipient", id)
	if err != nil {
		return &smtp.SMTPError{
			Code:         501,
			EnhancedCode: smtp.EnhancedCode{5, 5, 2},
			Message:      "Syntax error in recipient address",
		}
	}

	s.mu.Lock()
	envelope := s.envelope
	err = s.checkRecipientLocked(envelope)
	s.mu.Unlock()
	if err != nil {
		return err
	}

	parent := s.cfg.BackgroundContext()
	ctx, err := s.cfg.AuthorizeFunc(parent, id)
	if err != nil {
		if permission.IsUnauthorized(err) {
			return &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 1, 1},
				Message:      "Invalid API key",
			}
		}

		log.Log(parent, err) // authorization may return a nil context
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 3, 0},
			Message:      "Temporary local error, please try again",
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkRecipientLocked(envelope); err != nil {
		return err
	}
	s.recipients = append(s.recipients, acceptedRecipient{authCtx: ctx, dedup: dedup})
	return nil
}

// The MIME decoder tolerates an unexpected EOF in some bodies. Only the
// SMTP reader can distinguish end-of-message from a disconnected client.
type messageReader struct {
	io.Reader
	terminal error
}

func (r *messageReader) Read(p []byte) (int, error) {
	if r.terminal != nil {
		return 0, r.terminal
	}
	n, err := r.Reader.Read(p)
	r.terminal = err
	return n, err
}

// Data is called when a new SMTP message is received.
func (s *Session) Data(r io.Reader) error {
	if s.data != nil {
		if !s.data.Begin() {
			return smtp.ErrDataReset
		}
		defer s.data.Done()
	}
	s.mu.Lock()
	closed, from, recipients := s.closed, s.from, slices.Clone(s.recipients)
	s.mu.Unlock()
	if closed {
		return smtp.ErrDataReset
	}
	if len(recipients) == 0 {
		return &smtp.SMTPError{
			Code:         503,
			EnhancedCode: smtp.EnhancedCode{5, 5, 1},
			Message:      "Need RCPT TO command before DATA",
		}
	}

	input := &messageReader{Reader: r}
	email, err := letters.ParseEmail(input)
	if err == nil && input.terminal == nil {
		// A multipart parser can stop at the MIME boundary, before the SMTP
		// terminator or the LAST chunk. Finish reading before persistence.
		_, err = io.Copy(io.Discard, input)
	}
	if input.terminal != nil && input.terminal != io.EOF {
		return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Incomplete message"}
	}
	if err != nil {
		return &smtp.SMTPError{
			Code:         554,
			EnhancedCode: smtp.EnhancedCode{5, 6, 0},
			Message:      "Malformed email message",
		}
	}
	body := email.Text

	summary := validate.SanitizeText(email.Headers.Subject, alert.MaxSummaryLength)
	details := fmt.Sprintf("From: %s\n\n%s", from, body)
	details = validate.SanitizeText(details, alert.MaxDetailsLength)

	for _, recipient := range recipients {
		authCtx := recipient.authCtx
		newAlert := &alert.Alert{
			Summary:   summary,
			Details:   details,
			ServiceID: permission.ServiceID(authCtx),
			Status:    alert.StatusTriggered,
			Source:    alert.SourceEmail,
		}
		if recipient.dedup != "" {
			newAlert.Dedup = alert.NewUserDedup(recipient.dedup)
		}

		err = retry.DoTemporaryError(func(_ int) error {
			return s.cfg.CreateAlertFunc(authCtx, newAlert)
		},
			retry.Log(authCtx),
			retry.Limit(12),
			retry.FibBackoff(time.Second),
		)
		if err != nil {
			return &smtp.SMTPError{
				Code:         451,
				EnhancedCode: smtp.EnhancedCode{4, 3, 0},
				Message:      "Temporary local error, please try again",
			}
		}
	}

	return nil
}

// Reset resets the session state.
func (s *Session) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetLocked()
}

func (s *Session) resetLocked() {
	s.envelope++
	s.from = ""
	s.recipients = nil
}

// Logout is called when the client requests to log out.
func (s *Session) Logout() error {
	s.mu.Lock()
	s.closed = true
	s.resetLocked()
	s.mu.Unlock()
	return nil
}
