package smtpsrv

import (
	"fmt"
	"log"
	"log/slog"
	"strings"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/target/goalert/internal/workgroup"
)

// SMTPLogger implements the smtp.Logger interface using the main app Logger.
type SMTPLogger struct {
	logger *slog.Logger
	calls  *workgroup.Group
}

// Printf adheres to smtp.Server's Logger interface.
func (l *SMTPLogger) Printf(format string, v ...interface{}) {
	l.report(fmt.Sprintf(format, v...))
}

// Print adheres to smtp.Server's Logger interface.
func (l *SMTPLogger) Println(v ...interface{}) {
	l.report(fmt.Sprint(v...))
}

func (l *SMTPLogger) report(s string) {
	if !l.calls.Begin() {
		log.Print("SMTP library reported an error after shutdown")
		return
	}
	defer l.calls.Done()
	// TODO: Uses string compare to filter out errors caused by TCP health checks,
	// remove once https://github.com/emersion/go-smtp/issues/236 has been fixed.
	if strings.Contains(s, "read: connection reset by peer") {
		return
	}
	l.logger.Error("SMTP error.", slog.String("error", s))
}

// Server implements an SMTP server that creates alerts.
type Server struct {
	lifetime
	cfg Config
	srv *smtp.Server
}

// NewServer creates a new Server. It panics on a negative recipient limit or
// missing required callbacks. Validate user input with NormalizeMaxRecipients.
func NewServer(cfg Config) *Server {
	var err error
	cfg.MaxRecipients, err = NormalizeMaxRecipients(cfg.MaxRecipients)
	if err != nil {
		panic(err)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	s := &Server{cfg: cfg}

	srv := smtp.NewServer(s)
	srv.ErrorLog = &SMTPLogger{logger: cfg.Logger, calls: &s.logs}
	srv.Domain = cfg.Domain
	srv.ReadTimeout = 10 * time.Second
	srv.WriteTimeout = 10 * time.Second
	srv.TLSConfig = cfg.TLSConfig
	s.srv = srv

	if cfg.BackgroundContext == nil {
		panic("smtpsrv: BackgroundContext is required")
	}
	if cfg.AuthorizeFunc == nil {
		panic("smtpsrv: AuthorizeFunc is required")
	}
	if cfg.CreateAlertFunc == nil {
		panic("smtpsrv: CreateAlertFunc is required")
	}

	return s
}

// NewSession implements the smtp.Backend interface.
func (s *Server) NewSession(_ *smtp.Conn) (smtp.Session, error) {
	return &Session{cfg: s.cfg, data: &s.data}, nil
}
