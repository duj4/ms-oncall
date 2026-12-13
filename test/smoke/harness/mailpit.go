package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
)

type mailpit struct {
	readMu   sync.Mutex
	consumed []string
	t        *testing.T
	label    string
	smtpAddr string
	apiAddr  string
	cleanup  func() error
	database string
	cmd      *exec.Cmd
	done     <-chan struct{}
}

var mailpitStartSlot = make(chan struct{}, 1)

const mailpitStopTimeout = 5 * time.Second

func newMailpit(t *testing.T) *mailpit {
	t.Helper()
	return newMailpitContext(t.Context(), t)
}

func newMailpitContext(parent context.Context, t *testing.T) *mailpit {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	select {
	case mailpitStartSlot <- struct{}{}:
		defer func() { <-mailpitStartSlot }()
	case <-ctx.Done():
		t.Fatal("timed out waiting to start Mailpit")
	}
	return bindMailpit(ctx, t, findOpenPorts)
}

func bindMailpit(ctx context.Context, t *testing.T, ports func(int) ([]string, error)) *mailpit {
	t.Helper()
	for attempt := 1; attempt <= 3; attempt++ {
		require.NoError(t, ctx.Err(), "Mailpit startup canceled")
		addrs, err := ports(2)
		require.True(t, err == nil, "find Mailpit ports failed")
		if mp := startMailpit(ctx, t, addrs); mp != nil {
			return mp
		}
		t.Logf("Mailpit startup bind conflict on attempt %d; child reaped", attempt)
	}
	t.Fatal("Mailpit bind conflicts exhausted startup attempts")
	return nil
}

// Only a fatal bind failure for this attempt can justify trying new ports.
// An unrecognized or incomplete message fails closed. Keep no child output.
type mailpitBindCheck struct {
	smtp, api string
	conflict  bool
}

func (b *mailpitBindCheck) Write(p []byte) (int, error) {
	for line, tail, ok := bytes.Cut(p, []byte{'\n'}); ok; line, tail, ok = bytes.Cut(tail, []byte{'\n'}) {
		if !bytes.HasPrefix(line, []byte(`time="`)) {
			continue
		}
		_, msg, ok := bytes.Cut(line[6:], []byte(`" `))
		if !ok {
			continue
		}
		for _, addr := range []string{b.smtp, b.api} {
			if string(msg) == `level=fatal msg="listen tcp `+addr+`: bind: address already in use"` {
				b.conflict = true
			}
		}
	}
	return len(p), nil
}

// Return nil only after reaping a child that lost the port reservation.
func startMailpit(ctx context.Context, t *testing.T, addrs []string) *mailpit {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok, "expected to find caller")

	cmdpath := filepath.Join(filepath.Dir(file), "../../../bin/tools/mailpit")
	if path := os.Getenv(pgtest.MailpitEnv); path != "" || os.Getenv(pgtest.ModeEnv) == pgtest.Isolated {
		cmdpath = path
		require.True(t, filepath.IsAbs(cmdpath), "explicit Mailpit path must be absolute")
	}

	// Keep SQLite (including WAL/SHM) and any child-created temporary files
	// together. Unlike t.TempDir, this cleanup can retain storage if the child
	// cannot be reaped, rather than deleting files still in use.
	dir, err := os.MkdirTemp("", "goalert-mailpit-")
	require.True(t, err == nil, "create Mailpit storage failed")
	database := filepath.Join(dir, "mailpit.db")
	label := uuid.NewString()
	cmd := exec.Command(cmdpath, "--label", label, "-s", addrs[0], "-l", addrs[1], "--allow-internal-http-requests", "--database", database)
	cmd.Env = append(os.Environ(), "TMPDIR="+dir, "TMP="+dir, "TEMP="+dir)
	bind := &mailpitBindCheck{smtp: addrs[0], api: addrs[1]}
	cmd.Stdout, cmd.Stderr = bind, bind
	cmd.WaitDelay = mailpitStopTimeout
	done := make(chan struct{})
	var waitErr error // Read only after done closes, including output/ProcessState.
	t.Cleanup(func() {
		if cmd.Process != nil {
			select {
			case <-done:
			default:
				t.Error("Mailpit has not been reaped; storage retained")
				return
			}
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Error("remove Mailpit storage failed")
		}
	})
	require.True(t, cmd.Start() == nil, "start Mailpit process failed")

	cleanup := sync.OnceValue(func() error {
		select {
		case <-done:
			return mailpitWaitError(waitErr)
		default:
		}
		// Mailpit handles Interrupt by closing its database before exiting.
		if err := cmd.Process.Signal(os.Interrupt); err == nil {
			timer := time.NewTimer(mailpitStopTimeout)
			defer timer.Stop()
			select {
			case <-done:
				return mailpitWaitError(waitErr)
			case <-timer.C:
			}
		}
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return cleanupDiagnostic("kill Mailpit process failed")
		}
		timer := time.NewTimer(mailpitStopTimeout)
		defer timer.Stop()
		select {
		case <-done:
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) {
				return nil // A forced kill is expected to have a nonzero exit.
			}
			return mailpitWaitError(waitErr)
		case <-timer.C:
			return context.DeadlineExceeded
		}
	})
	var lostBind bool
	t.Cleanup(func() {
		if lostBind {
			return
		}
		if err := cleanup(); err != nil {
			t.Error("stop Mailpit: FAILED; process state NOT VERIFIED")
		}
	})
	t.Logf("harness Mailpit pid=%d SMTP=%s HTTP=%s", cmd.Process.Pid, addrs[0], addrs[1])
	go func() {
		waitErr = cmd.Wait() // The sole reaper, also observes early startup exit.
		close(done)
	}()

	mp := &mailpit{
		label:    label,
		t:        t,
		smtpAddr: addrs[0],
		apiAddr:  addrs[1],
		cleanup:  cleanup,
		database: database,
		cmd:      cmd,
		done:     done,
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			var exit *exec.ExitError
			if ctx.Err() == nil && errors.As(waitErr, &exit) && exit.ExitCode() == 1 && bind.conflict {
				lostBind = true
				return nil
			}
			t.Fatal("mailpit exited before readiness (process output withheld)")
		case <-ctx.Done():
			t.Fatal("expected to find mailpit listening on ports")
		case <-ticker.C:
			if mp.ready(ctx) && ctx.Err() == nil {
				select {
				case <-done:
					t.Fatal("mailpit exited during readiness (process output withheld)")
				default:
					return mp
				}
			}
		}
	}
}

// A TCP connection alone could reach another fixture that obtained one
// of our candidate ports between allocation and the child's bind.
func (m *mailpit) ready(parent context.Context) bool {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", m.smtpAddr)
	if err != nil {
		return false
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return false
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 1024)).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "220 ") || !strings.HasSuffix(line, " Mailpit ("+m.label+") ESMTP Service ready\r\n") {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+m.apiAddr+"/api/v1/info", nil)
	if err != nil {
		return false
	}
	client := http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var info struct{ Database string }
	const maxInfo = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxInfo+1))
	return err == nil && len(raw) <= maxInfo && resp.StatusCode == http.StatusOK && json.Unmarshal(raw, &info) == nil && info.Database == m.database
}

func mailpitWaitError(err error) error {
	if err != nil {
		return cleanupDiagnostic("Mailpit process exited unsuccessfully")
	}
	return nil
}

const mailpitRequestTimeout = 3 * time.Second

func (m *mailpit) doJSON(parent context.Context, method, url string, reqBody, respBody any) bool {
	t := m.t
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, mailpitRequestTimeout)
	defer cancel()

	var data []byte
	if reqBody != nil {
		var err error
		data, err = json.Marshal(reqBody)
		if err != nil {
			t.Fatal("failed to encode mailpit request (details withheld)")
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(data))
	if err != nil {
		t.Fatal("failed to create mailpit request (details withheld)")
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if parent.Err() != nil {
			return false
		}
		t.Fatalf("mailpit request failed: %s", safeRequestError(err))
	}
	defer resp.Body.Close()
	data, err = io.ReadAll(resp.Body)
	if err != nil {
		if parent.Err() != nil {
			return false
		}
		t.Fatalf("failed to read mailpit response: %s", safeRequestError(err))
	}
	require.Equal(t, http.StatusOK, resp.StatusCode, "unexpected mailpit response status")
	if respBody != nil {
		if err := json.Unmarshal(data, respBody); err != nil {
			t.Fatal("failed to decode mailpit response (details withheld)")
		}
	}
	return true
}

func (m *mailpit) UnreadMessages() []emailMessage {
	m.t.Helper()

	var body struct {
		Messages []struct {
			To      []mail.Address
			Snippet string
		}
	}
	m.doJSON(context.Background(), http.MethodGet, "http://"+m.apiAddr+"/api/v1/search?query=is:unread", nil, &body)

	var result []emailMessage
	for _, msg := range body.Messages {
		var addrs []string
		for _, p := range msg.To {
			addrs = append(addrs, p.Address)
		}
		result = append(result, emailMessage{address: addrs, body: msg.Snippet})
	}

	return result
}

// ReadMessage will return true if an unread message was found and matched the keywords, marking it as read in the process.
func (m *mailpit) ReadMessage(to string, keywords ...string) bool {
	m.t.Helper()
	return m.readMessage(context.Background(), to, keywords...)
}

func (m *mailpit) readMessage(ctx context.Context, to string, keywords ...string) bool {
	m.t.Helper()
	quotedKeywords := make([]string, len(keywords))
	for i, k := range keywords {
		quotedKeywords[i] = strconv.Quote(k)
	}
	query := fmt.Sprintf("is:unread to:%s %s", strconv.Quote(to), strings.Join(quotedKeywords, " "))

	var body struct {
		Messages []struct{ ID string }
	}
	if !m.doJSON(ctx, http.MethodGet, "http://"+m.apiAddr+"/api/v1/search?query="+url.QueryEscape(query), nil, &body) || len(body.Messages) == 0 {
		return false
	}

	var reqBody struct {
		IDs  []string
		Read bool
	}
	reqBody.IDs = append(reqBody.IDs, body.Messages[0].ID) // only read the first message
	reqBody.Read = true

	if !m.doJSON(ctx, http.MethodPut, "http://"+m.apiAddr+"/api/v1/messages", reqBody, nil) {
		return false
	}
	m.readMu.Lock()
	m.consumed = append(m.consumed, body.Messages[0].ID)
	m.readMu.Unlock()
	return true
}
