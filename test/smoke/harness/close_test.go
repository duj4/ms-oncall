package harness

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type diagnosticCloser func() error

func (close diagnosticCloser) Close() error { return close() }

func TestHarnessCloseLifecycle(t *testing.T) {
	const childMode = "GOALERT_HARNESS_CLOSE_TEST"
	const credential = "harness_close_synthetic_credential"
	if mode := os.Getenv(childMode); mode != "" {
		h := &Harness{
			t: t,
			shutdownBackend: func(context.Context) error {
				fmt.Println("shutdown attempted")
				if mode == "shutdown-error" || mode == "panic-with-cleanup-error" {
					return fmt.Errorf("%s: %w", credential, context.DeadlineExceeded)
				}
				return nil
			},
			backendLogs: diagnosticCloser(func() error {
				fmt.Println("diagnostic writer closed")
				if mode == "diagnostic-close-error" {
					return errors.New(credential)
				}
				return nil
			}),
			dropDatabase: func(ctx context.Context) error {
				if ctx.Err() != nil {
					t.Error("drop received an expired context")
				}
				fmt.Println("drop attempted")
				return nil
			},
		}
		if mode == "diagnostic-close-error" {
			h.logsDone = make(chan struct{})
			h.closeBudget = defaultCleanupBudget
			h.closeBudget.logs = 50 * time.Millisecond
			time.AfterFunc(250*time.Millisecond, func() { close(h.logsDone) })
		}
		defer h.Close()
		defer h.Close()
		switch mode {
		case "ordinary-failure":
			t.Error("primary assertion failed")
		case "goexit":
			t.Fatal("primary fatal assertion failed")
		case "panic", "panic-with-cleanup-error":
			panic("primary harness panic")
		case "diagnostic-write-failure":
			path := filepath.Join("absent-directory", "evidence.json")
			err := os.WriteFile(path, []byte(credential), 0o600)
			if err == nil {
				t.Fatal("expected the diagnostic write to fail")
			}
			t.Fatal("diagnostic write failed (details withheld)")
		}
		return
	}

	for _, tc := range []struct {
		mode       string
		exit       int
		diagnostic string
		panic      bool
	}{
		{mode: "success"},
		{mode: "ordinary-failure", exit: 1, diagnostic: "primary assertion failed"},
		{mode: "goexit", exit: 1, diagnostic: "primary fatal assertion failed"},
		{mode: "panic", exit: 2, panic: true},
		{mode: "diagnostic-write-failure", exit: 1, diagnostic: "diagnostic write failed (details withheld)"},
		{mode: "diagnostic-close-error", exit: 1, diagnostic: "close backend log writer: I/O error (details withheld)"},
		{mode: "shutdown-error", exit: 1, diagnostic: "shutdown backend cleanly: database operation timed out"},
		{mode: "panic-with-cleanup-error", exit: 2, diagnostic: "shutdown backend cleanly: database operation timed out", panic: true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHarnessCloseLifecycle$", "-test.v", "-test.timeout=12s")
			cmd.Env = append(os.Environ(), childMode+"="+tc.mode)
			cmd.Dir = t.TempDir()
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if ctx.Err() != nil {
				t.Fatal("Harness subprocess exceeded deadline")
			}
			for _, channel := range []struct{ name, content string }{
				{"stdout", stdout.String()}, {"stderr", stderr.String()},
			} {
				if strings.Contains(channel.content, credential) || strings.Contains(channel.content, "postgres://") {
					t.Fatalf("%s contained a synthetic credential marker", channel.name)
				}
			}
			entries, readErr := os.ReadDir(cmd.Dir)
			if readErr != nil || len(entries) != 0 {
				t.Fatal("expected no files or directories from default Harness cleanup")
			}
			if got := cmd.ProcessState.ExitCode(); got != tc.exit {
				t.Fatalf("subprocess exit = %d, want %d (started=%t)", got, tc.exit, err == nil || cmd.ProcessState != nil)
			}
			output := stdout.String()
			if tc.diagnostic != "" && !strings.Contains(output, tc.diagnostic) {
				t.Fatalf("missing safe diagnostic %q", tc.diagnostic)
			}
			if tc.mode == "diagnostic-close-error" && !strings.Contains(output, "timed out draining backend logs") {
				t.Fatal("missing drain timeout diagnostic")
			}
			if got := strings.Contains(stderr.String(), "panic: primary harness panic"); got != tc.panic {
				t.Fatalf("primary panic present = %t, want %t", got, tc.panic)
			}
			last := -1
			for _, stage := range []string{"shutdown attempted", "diagnostic writer closed", "drop attempted"} {
				index := strings.Index(output, stage)
				if index <= last || strings.Count(output, stage) != 1 {
					t.Fatalf("expected %q once, after preceding stages", stage)
				}
				last = index
			}
		})
	}
}
