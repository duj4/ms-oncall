package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
)

type mailpit struct {
	t        *testing.T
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
	if ctx.Err() != nil {
		t.Fatal("timed out waiting to start Mailpit")
	}

	addrs, err := findOpenPorts(2)
	require.True(t, err == nil, "find Mailpit ports failed")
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
	cmd := exec.Command(cmdpath, "-s", addrs[0], "-l", addrs[1], "--allow-internal-http-requests", "--database", database)
	cmd.Env = append(os.Environ(), "TMPDIR="+dir, "TMP="+dir, "TEMP="+dir)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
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
	t.Cleanup(func() {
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
			t.Fatal("mailpit exited before readiness (process output withheld)")
		case <-ctx.Done():
			t.Fatal("expected to find mailpit listening on ports")
		case <-ticker.C:
			if isListening(ctx, addrs[0]) && isListening(ctx, addrs[1]) {
				return mp
			}
		}
	}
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

	return m.doJSON(ctx, http.MethodPut, "http://"+m.apiAddr+"/api/v1/messages", reqBody, nil)
}
