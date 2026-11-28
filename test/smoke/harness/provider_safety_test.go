package harness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/target/goalert/auth"
	"github.com/target/goalert/devtools/mockslack"
	"github.com/target/goalert/devtools/mocktwilio"
)

const fixtureSecret = "fix1_synthetic_private_"

func childOutputOK(t *testing.T, stdout, stderr []byte, exit, expected int, markers, required []string) bool {
	t.Helper()
	t.Logf("child exit=%d stdout_bytes=%d stdout_sha256=%x stderr_bytes=%d stderr_sha256=%x",
		exit, len(stdout), sha256.Sum256(stdout), len(stderr), sha256.Sum256(stderr))
	for i, marker := range markers {
		out := bytes.Contains(stdout, []byte(marker))
		err := bytes.Contains(stderr, []byte(marker))
		if out || err {
			t.Errorf("child output matched forbidden marker #%d (stdout=%t stderr=%t)", i+1, out, err)
			return false
		}
	}
	if exit != expected {
		t.Errorf("child exit mismatch: got %d, want %d", exit, expected)
		return false
	}
	for i, want := range required {
		if !bytes.Contains(stdout, []byte(want)) && !bytes.Contains(stderr, []byte(want)) {
			t.Errorf("child safe diagnostic #%d absent", i+1)
			return false
		}
	}
	return true
}

func TestHarnessProviderDiagnostics(t *testing.T) {
	const key = "GOALERT_FIX1_PROVIDER_CHILD"
	if mode := os.Getenv(key); mode != "" {
		runProviderProbe(t, mode)
		return
	}
	cases := []struct {
		name, want string
		exit       int
	}{
		{"email-match", "mailpit read state verified", 0},
		{"email-mismatch", "timeout waiting for email; unread messages: 1", 1},
		{"mailpit-no-headers", "mailpit request failed: timed out", 1},
		{"mailpit-stalled-body", "failed to read mailpit response: timed out", 1},
		{"slack-match", "matched Slack message", 0},
		{"slack-mismatch", "Slack message does not contain expected text", 1},
		{"slack-reverse", "Slack message contains disallowed text", 1},
		{"slack-action", "found Slack action", 0},
		{"slack-action-missing", "expected Slack action was absent", 1},
		{"slack-action-transport", "perform Slack action: failed", 1},
		{"twilio-sms", "received Twilio SMS", 0},
		{"twilio-sms-mismatch", "Twilio: timeout waiting for SMS", 1},
		{"twilio-sms-error", "send Twilio SMS: failed", 1},
		{"twilio-voice", "received Twilio voice call", 0},
		{"twilio-voice-mismatch", "Twilio voice response did not match expected text", 1},
		{"twilio-voice-hangup-timeout", "hang up Twilio voice call: timed out", 1},
		{"graphql-success", "send GraphQL request", 0},
		{"graphql-status", "GraphQL request failed: HTTP 503", 1},
		{"graphql-decode", "failed to parse GraphQL response", 1},
		{"graphql-business", "errors returned from GraphQL: 1", 1},
		{"graphql-session", "attempting session renewal", 0},
		{"graphql-session-error", "sign auth session failed", 1},
		{"graphql-transport", "send GraphQL request: failed", 1},
		{"smtp-error", "send SMTP message: failed", 1},
		{"sink-evidence", "sink match evidence verified", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			required := []string{tc.want}
			if strings.HasPrefix(tc.name, "mailpit-") {
				required = append(required, "Mailpit handler observed client cancellation")
			}
			if tc.name == "twilio-voice-hangup-timeout" {
				required = append(required, "Twilio action callback observed shutdown cancellation")
			}
			runSafeChild(t, key, tc.name, "^TestHarnessProviderDiagnostics$", tc.exit,
				[]string{fixtureSecret, "+12025550119", "+12025550126", "postgres://"}, required)
		})
	}
}

func runSafeChild(t *testing.T, env, mode, test string, expected int, markers, required []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run="+test, "-test.v", "-test.timeout=10s")
	cmd.Env = append(os.Environ(), env+"="+mode)
	cmd.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	_ = cmd.Run()
	if ctx.Err() != nil || cmd.ProcessState == nil {
		t.Fatal("child process failed to start or exceeded its deadline")
	}
	childOutputOK(t, stdout.Bytes(), stderr.Bytes(), cmd.ProcessState.ExitCode(), expected, markers, required)
	entries, err := os.ReadDir(cmd.Dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("unexpected child artifacts (names and contents withheld)")
	}
}

func TestHarnessParentWithholdsUnsafeChildOutput(t *testing.T) {
	const key = "GOALERT_FIX1_PARENT_CHILD"
	switch os.Getenv(key) {
	case "emit":
		_, _ = fmt.Fprintln(os.Stdout, fixtureSecret+"stdout")
		_, _ = fmt.Fprintln(os.Stderr, fixtureSecret+"stderr")
		return
	case "scan":
		runSafeChild(t, key, "emit", "^TestHarnessParentWithholdsUnsafeChildOutput$", 1, []string{fixtureSecret}, nil)
		return
	case "exit":
		runSafeChild(t, key, "emit", "^TestHarnessParentWithholdsUnsafeChildOutput$", 1, nil, nil)
		return
	case "diagnostic":
		runSafeChild(t, key, "emit", "^TestHarnessParentWithholdsUnsafeChildOutput$", 0, nil, []string{"known diagnostic absent in child"})
		return
	}
	for mode, diagnostic := range map[string]string{
		"scan":       "matched forbidden marker #1 (stdout=true stderr=true)",
		"exit":       "child exit mismatch",
		"diagnostic": "child safe diagnostic #1 absent",
	} {
		t.Run(mode, func(t *testing.T) {
			runSafeChild(t, key, mode, "^TestHarnessParentWithholdsUnsafeChildOutput$", 1, []string{fixtureSecret}, []string{diagnostic})
		})
	}
}

func runProviderProbe(t *testing.T, mode string) {
	t.Helper()
	switch {
	case strings.HasPrefix(mode, "email-") || strings.HasPrefix(mode, "mailpit-"):
		probeMailpit(t, mode)
	case strings.HasPrefix(mode, "slack-"):
		probeSlack(t, mode)
	case strings.HasPrefix(mode, "twilio-"):
		probeTwilio(t, mode)
	case strings.HasPrefix(mode, "graphql-"):
		probeGraphQL(t, mode)
	case mode == "smtp-error":
		probeSMTP(t)
	case mode == "sink-evidence":
		probeSinkEvidence(t)
	default:
		t.Fatal("unknown provider probe")
	}
}

func probeMailpit(t *testing.T, mode string) {
	t.Helper()
	expected, actual := fixtureSecret+"expected@example.invalid", fixtureSecret+"actual@example.invalid"
	keyword, summary := fixtureSecret+"keyword", fixtureSecret+"summary"
	marked := make(chan bool, 1)
	exited := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query().Get("query")
		switch mode {
		case "mailpit-stalled-body":
			_, _ = io.WriteString(w, summary)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			close(exited)
			return
		case "mailpit-no-headers":
			<-r.Context().Done()
			close(exited)
			return
		}
		switch {
		case r.Method == http.MethodPut:
			marked <- strings.Contains(readProbeBody(r), fixtureSecret+"message_id")
		case query == "is:unread":
			_, _ = fmt.Fprintf(w, "{\"Messages\":[{\"To\":[{\"Address\":%q}],\"Snippet\":%q}]}", actual, summary)
		case mode == "email-match" && strings.Contains(query, expected) && strings.Contains(query, keyword):
			_, _ = fmt.Fprintf(w, "{\"Messages\":[{\"ID\":%q}]}", fixtureSecret+"message_id")
		default:
			_, _ = io.WriteString(w, "{\"Messages\":[]}")
		}
	}))
	defer srv.Close()
	h := &Harness{t: t}
	email := &emailServer{h: h, mp: &mailpit{t: t, apiAddr: strings.TrimPrefix(srv.URL, "http://")}}
	if strings.HasPrefix(mode, "mailpit-") {
		defer func() {
			select {
			case <-exited:
				t.Log("Mailpit handler observed client cancellation")
			case <-time.After(time.Second):
				t.Error("Mailpit handler did not observe client cancellation")
			}
		}()
		email.WaitAndAssert()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	h.work = ctx
	email.ExpectMessage(expected, keyword)
	select {
	case ok := <-marked:
		if ok {
			t.Log("mailpit read state verified")
			return
		}
	default:
	}
	t.Error("mailpit expected mark-read operation missing")
}

func probeSlack(t *testing.T, mode string) {
	t.Helper()
	h := &Harness{t: t}
	h.initSlack()
	defer h.slackS.Close()
	defer h.cancelSlackHTTP()
	action := mockslack.Action{Text: fixtureSecret + "action", URL: "http://" + fixtureSecret + "host.invalid"}
	msg := &slackMessage{h: h, Message: mockslack.Message{Text: fixtureSecret + "slack_body", Actions: []mockslack.Action{action}}}
	switch mode {
	case "slack-mismatch":
		msg.AssertText(fixtureSecret + "expected_slack")
	case "slack-reverse":
		msg.AssertNotText(fixtureSecret + "slack_body")
	case "slack-action":
		msg.AssertActions(action.Text)
		if msg.Action(action.Text).URL() != action.URL {
			t.Fatal("Slack action URL changed")
		}
	case "slack-action-missing":
		msg.Action(fixtureSecret + "missing_action")
	case "slack-action-transport":
		h.slack.SetActionURL(h.slackApp.ClientID, "http://["+fixtureSecret+"invalid")
		msg.Actions[0].AppID = h.slackApp.ClientID
		msg.Action(action.Text).Click()
	default:
		msg.AssertText(fixtureSecret + "slack_body")
		msg.AssertNotText(fixtureSecret + "absent")
		channel := h.slack.Channel("synthetic").(*slackChannel)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		data := url.Values{"channel": {channel.id}, "text": {msg.Text}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.slackS.URL+"/api/chat.postMessage", strings.NewReader(data.Encode()))
		if err != nil {
			t.Fatal("construct Slack probe request")
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer "+h.slackApp.AccessToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal("send Slack probe request")
		}
		resp.Body.Close()
		match := channel.takeMatchingMessage(func(mockslack.Message) bool { return true }, []string{msg.Text})
		if match == nil || len(h.slack.Messages(channel.id)) != 0 {
			t.Fatal("Slack matching or removal failed")
		}
	}
}

func probeTwilio(t *testing.T, mode string) {
	t.Helper()
	const from, to = "+12025550119", "+12025550126"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	actionEntered, actionCanceled := make(chan struct{}), make(chan struct{})
	callback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		prompt := fixtureSecret + "prompt"
		if r.FormValue("Digits") == "7" {
			if mode == "twilio-voice-hangup-timeout" {
				_, _ = io.WriteString(w, fixtureSecret+"partial_prompt")
				w.(http.Flusher).Flush()
				close(actionEntered)
				<-r.Context().Done()
				close(actionCanceled)
				return
			}
			prompt = fixtureSecret + "action_result"
		}
		_, _ = fmt.Fprintf(w, "<Response><Say><prosody>%s</prosody></Say></Response>", prompt)
	}))
	defer callback.Close()
	s := mocktwilio.NewServer(mocktwilio.Config{AccountSID: twilioAccountSID, AuthToken: twilioAuthToken, MinQueueTime: time.Millisecond})
	tw := newTwilioAssertionAPI(func(context.Context) error { return nil }, s, from)
	defer tw.Close()
	srv := httptest.NewServer(tw)
	defer srv.Close()
	dev := tw.Device(t, to)
	if mode == "twilio-sms-error" {
		dev.SendSMS(fixtureSecret + "outbound")
		return
	}
	if s.RegisterSMSCallback(from, callback.URL+"/status") != nil || s.RegisterVoiceCallback(from, callback.URL+"/voice") != nil {
		t.Fatal("register Twilio test callback")
	}
	data := url.Values{"To": {to}, "From": {from}, "StatusCallback": {callback.URL + "/status"}}
	api := "Messages"
	if strings.HasPrefix(mode, "twilio-voice") {
		api = "Calls"
		data.Set("Url", callback.URL+"/voice")
	} else {
		data.Set("Body", fixtureSecret+"sms_body")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		srv.URL+"/2010-04-01/Accounts/"+twilioAccountSID+"/"+api+".json", strings.NewReader(data.Encode()))
	if err != nil {
		t.Fatal("construct Twilio probe request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal("send Twilio probe request")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatal("Twilio probe request was rejected")
	}
	switch mode {
	case "twilio-sms":
		dev.ExpectSMS(fixtureSecret + "sms_body")
	case "twilio-sms-mismatch":
		// Observe the mismatched message before returning a synthetic deadline
		// to the waiting assertion on its actual timeout path.
		tw.triggerFn = func(ctx context.Context) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(300 * time.Millisecond):
				return context.DeadlineExceeded
			}
		}
		dev.ExpectSMS(fixtureSecret + "missing_sms")
	default:
		call := dev.ExpectVoice(fixtureSecret + "prompt")
		call.ThenPress("7")
		switch mode {
		case "twilio-voice-mismatch":
			call.ThenExpect(fixtureSecret + "missing_voice")
		case "twilio-voice-hangup-timeout":
			awaitTestSignal(t, actionEntered, "Twilio action did not reach the callback")
			t.Cleanup(func() {
				awaitTestSignal(t, actionCanceled, "Twilio callback did not observe shutdown")
				t.Log("Twilio action callback observed shutdown cancellation")
			})
			closeCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
			defer cancel()
			hangupVoice(t, closeCtx, call.(*twilioAssertionVoiceCall).VoiceCall)
		default:
			call.ThenExpect(fixtureSecret + "action_result").Hangup()
		}
	}
}

func probeGraphQL(t *testing.T, mode string) {
	t.Helper()
	query, token, variable := fixtureSecret+"query", fixtureSecret+"cookie", fixtureSecret+"variable"
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if mode == "graphql-transport" {
		queryGraphQL(t, ctx, "http://"+fixtureSecret+"user:token@127.0.0.1:1", token, query, "", nil, nil)
		return
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := readProbeBody(r)
		cookie, err := r.Cookie(auth.CookieName)
		if !strings.Contains(b, query) || !strings.Contains(b, variable) || err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.HasPrefix(mode, "graphql-session") && cookie.Value == token {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, fixtureSecret+"login_error_body")
			return
		}
		switch mode {
		case "graphql-status":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, fixtureSecret+"http_body")
		case "graphql-decode":
			_, _ = io.WriteString(w, fixtureSecret+"invalid_json")
		default:
			_, _ = fmt.Fprintf(w, "{\"data\":{\"note\":%q},\"errors\":[{\"message\":%q,\"extensions\":{\"code\":\"BUSINESS_CODE\"}}]}",
				fixtureSecret+"response_data", fixtureSecret+"business_message")
		}
	}))
	defer srv.Close()
	result := queryGraphQL(t, ctx, srv.URL, token, query, fixtureSecret+"op_name", map[string]string{"value": variable}, func() string {
		if mode == "graphql-session-error" {
			return signedGraphQLSession(t, "", fmt.Errorf("sign session: %w", errors.New(fixtureSecret+"wrapped_session")))
		}
		return signedGraphQLSession(t, fixtureSecret+"new_session", nil)
	})
	if len(result.Errors) != 1 || result.Errors[0].Extensions.Code != "BUSINESS_CODE" ||
		result.Errors[0].Message != fixtureSecret+"business_message" || !bytes.Contains(result.Data, []byte(fixtureSecret+"response_data")) {
		t.Fatal("GraphQL business response changed")
	}
	if mode == "graphql-business" {
		requireGraphQLSuccess(t, result)
	}
}

func readProbeBody(r *http.Request) string {
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

func probeSMTP(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("open SMTP probe listener")
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err == nil {
			defer conn.Close()
			_, _ = io.WriteString(conn, "550 "+fixtureSecret+"smtp_wrapped_error\r\n")
		}
	}()
	defer func() {
		ln.Close()
		<-done
	}()
	sendMail(t, ln.Addr().String(), fixtureSecret+"from", fixtureSecret+"to", fixtureSecret+"subject", fixtureSecret+"mail_body")
}

func probeSinkEvidence(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("D08_T1_EVIDENCE", dir)
	address, summary, details := fixtureSecret+"sink_address", fixtureSecret+"summary", fixtureSecret+"detail"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut:
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/api/v1/messages":
			_, _ = fmt.Fprintf(w, "{\"Messages\":[{\"ID\":%q,\"To\":[{\"Address\":%q}]}]}", fixtureSecret+"id", address)
		default:
			_, _ = fmt.Fprintf(w, "{\"Text\":%q}", summary+" "+details)
		}
	}))
	defer srv.Close()
	h := &Harness{email: &emailServer{mp: &mailpit{apiAddr: strings.TrimPrefix(srv.URL, "http://")}}}
	if err := h.D08T1Consume(address, summary, details); err != nil {
		t.Fatal("sink match fixture failed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || strings.Contains(entries[0].Name(), fixtureSecret) {
		t.Fatal("unexpected sink match artifact identity")
	}
	f, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal("open sink match artifact directory")
	}
	defer func() { _ = f.Close() }()
	data, err := f.ReadFile(entries[0].Name())
	if err != nil || bytes.Contains(data, []byte(fixtureSecret)) || !json.Valid(data) {
		t.Fatal("unsafe sink match artifact")
	}
	t.Log("sink match evidence verified")
}
