package harness

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"testing"
	"time"
)

func safeRequestError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "failed (details withheld)"
	}
}

func (h *Harness) workContext() context.Context {
	if h.work != nil {
		return h.work
	}
	return context.Background()
}

// Poll on the testing goroutine so callback failures and deadlines cannot
// leave assertions running after the caller returns.
func pollUntil(ctx context.Context, interval time.Duration, match func() bool) bool {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
			if ctx.Err() == nil && match() {
				return true
			}
		}
	}
}

func equalMembers(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	counts := make(map[string]int, len(a))
	for _, member := range a {
		counts[member]++
	}
	for _, member := range b {
		counts[member]--
		if counts[member] < 0 {
			return false
		}
	}
	return true
}

func sendMail(t *testing.T, address, from, to, subject, body string) {
	t.Helper()
	if err := smtpSend(address, from, to, fmt.Sprintf("Subject: %s\r\n\r\n%s", subject, body)); err != nil {
		t.Fatalf("send SMTP message: %s", safeRequestError(err))
	}
}

func smtpSend(address, from, to, message string) error {
	const timeout = 10 * time.Second
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, message); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}
