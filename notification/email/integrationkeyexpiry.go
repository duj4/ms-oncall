package email

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/matcornic/hermes"
	"github.com/target/goalert/config"
	"github.com/target/goalert/integrationkey/expiryrecipient"
	"github.com/target/goalert/notification/nfymsg"
)

// ExpirySMTPReady recognizes local SMTP configuration errors before an attempt.
func ExpirySMTPReady(cfg config.Config) bool {
	if !cfg.SMTP.Enable || strings.ContainsAny(cfg.SMTP.From, "\r\n") {
		return false
	}
	if _, err := mail.ParseAddress(cfg.SMTP.From); err != nil {
		return false
	}
	addr := cfg.SMTP.Address
	host, port, err := net.SplitHostPort(addr)
	if err == nil {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return false
		}
	} else {
		host = addr
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return expiryrecipient.ValidDNSName(strings.TrimSuffix(host, "."))
}

func expiryPublicLink(cfg config.Config, path string) string {
	if !cfg.ShouldUsePublicURL() && cfg.General.PublicURL == "" {
		return ""
	}
	base, err := url.Parse(cfg.PublicURL())
	if err != nil || base.Hostname() == "" || (base.Scheme != "https" && base.Scheme != "http") {
		return ""
	}
	// Construct a new URL to avoid retaining user info, query, or fragments.
	return (&url.URL{Scheme: base.Scheme, Host: base.Host, Path: strings.TrimSuffix(base.Path, "/") + path}).String()
}

func expiryEmail(cfg config.Config, msg nfymsg.IntegrationKeyExpiry) hermes.Email {
	body := hermes.Body{
		Title: "Integration key expiry reminder",
		Intros: []string{
			"An integration key will expire soon. Alert delivery can stop at expiration.",
			fmt.Sprintf("Organization: %s • Service: %s • Integration: %s", msg.OrganizationName, msg.ServiceName, msg.IntegrationName),
			fmt.Sprintf("Expiration: %s • Time remaining: %s", msg.ExpiresAt.UTC().Format(time.RFC3339), msg.Remaining.Round(time.Second)),
		},
		Outros: []string{"Create a replacement key manually. Update the clients that use the key and verify alert delivery. Revoke the original key after you have verified the replacement."},
	}
	if link := expiryPublicLink(cfg, msg.ManagementPath); link != "" {
		body.Actions = []hermes.Action{{Button: hermes.Button{Text: "Manage integration keys", Link: link}}}
	} else {
		body.Outros = append(body.Outros, "In GoAlert, open the service and select Integration Keys.")
	}
	return hermes.Email{Body: body}
}

type smtpDataError struct {
	cause    error
	accepted bool
}

func (e smtpDataError) Error() string { return e.cause.Error() }
func (e smtpDataError) Unwrap() error { return e.cause }

func expirySMTPResult(err error) error {
	var data smtpDataError
	if errors.As(err, &data) && data.accepted {
		return nil
	}
	var response *textproto.Error
	if errors.As(err, &response) {
		if response.Code >= 500 && response.Code < 600 {
			return nfymsg.ExpirySMTPPermanent
		}
		return nfymsg.ExpirySMTPTemporary
	}
	if errors.As(err, &data) {
		return nfymsg.ExpirySMTPUncertain
	}
	return nfymsg.ExpirySMTPTemporary
}
