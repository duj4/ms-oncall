package harness

// Bounded observation of the isolated smoke SMTP sink for outbound isolation
// regressions. These helpers never contact a production provider.
import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// D08SinkObservation contains only delivery totals and read state.
type D08SinkObservation struct {
	Total  int `json:"total"`
	Read   int `json:"read"`
	Unread int `json:"unread"`
}

type d08SinkMessage struct {
	ID   string
	Read bool
	To   []struct{ Address string }
}

func (m d08SinkMessage) isUnreadFor(address string) bool {
	if m.Read {
		return false
	}
	for _, to := range m.To {
		if to.Address == address {
			return true
		}
	}
	return false
}

func (h *Harness) d08SinkMessages(ctx context.Context, client *http.Client) ([]d08SinkMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+h.email.mp.apiAddr+"/api/v1/messages", nil)
	if err != nil {
		return nil, fmt.Errorf("construct sink list request failed")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("read sink messages: %s", safeRequestError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sink list status %d", resp.StatusCode)
	}
	var list struct{ Messages []d08SinkMessage }
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, fmt.Errorf("decode sink message list failed")
	}
	return list.Messages, nil
}

// D08T1Sink observes the sink without exposing its provider response.
func (h *Harness) D08T1Sink() (D08SinkObservation, error) {
	client := &http.Client{Timeout: mailpitRequestTimeout}
	messages, err := h.d08SinkMessages(h.workContext(), client)
	observation := D08SinkObservation{Total: len(messages)}
	for _, msg := range messages {
		if msg.Read {
			observation.Read++
		} else {
			observation.Unread++
		}
	}
	return observation, err
}

// D08T1HasUnread reports whether an unread message went to the exact address.
func (h *Harness) D08T1HasUnread(address string) (bool, error) {
	client := &http.Client{Timeout: mailpitRequestTimeout}
	messages, err := h.d08SinkMessages(h.workContext(), client)
	for _, msg := range messages {
		if msg.isUnreadFor(address) {
			return true, nil
		}
	}
	return false, err
}

func (h *Harness) D08T1Consume(to, summary, details string) error {
	client := &http.Client{Timeout: mailpitRequestTimeout}
	ctx, cancel := context.WithTimeout(h.workContext(), 20*time.Second)
	defer cancel()
	for {
		messages, err := h.d08SinkMessages(ctx, client)
		if err != nil {
			return err
		}
		for _, msg := range messages {
			recipientMatched := msg.isUnreadFor(to)
			if !recipientMatched {
				continue
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+h.email.mp.apiAddr+"/api/v1/message/"+url.PathEscape(msg.ID), nil)
			if err != nil {
				return fmt.Errorf("construct sink message request failed")
			}
			resp, err := client.Do(req)
			if err != nil {
				return fmt.Errorf("sink message request failed: %s", safeRequestError(err))
			}
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				return fmt.Errorf("sink message request failed: %s", safeRequestError(err))
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("sink message status %d", resp.StatusCode)
			}
			var full struct{ Text, HTML string }
			if err = json.Unmarshal(data, &full); err != nil {
				return fmt.Errorf("decode sink message failed")
			}
			body := full.Text + full.HTML
			bodyMatched := strings.Contains(body, summary) && strings.Contains(body, details)
			if !bodyMatched {
				continue
			}
			mark := struct {
				IDs  []string
				Read bool
			}{IDs: []string{msg.ID}, Read: true}
			data, err = json.Marshal(mark)
			if err != nil {
				return fmt.Errorf("encode sink mark request failed")
			}
			req, err = http.NewRequestWithContext(ctx, http.MethodPut, "http://"+h.email.mp.apiAddr+"/api/v1/messages", bytes.NewReader(data))
			if err != nil {
				return fmt.Errorf("construct sink mark request failed")
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err = client.Do(req)
			if err != nil {
				return fmt.Errorf("mark sink message: %s", safeRequestError(err))
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("sink mark status %d", resp.StatusCode)
			}
			if dir := os.Getenv("D08_T1_EVIDENCE"); dir != "" {
				return recordSinkMatch(dir, sinkMatch{RecipientMatched: recipientMatched, BodyMatched: bodyMatched})
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("synthetic sink expectation timed out")
		case <-time.After(25 * time.Millisecond):
		}
	}
}

type sinkMatch struct {
	RecipientMatched bool `json:"recipient_matched"`
	BodyMatched      bool `json:"body_matched"`
}

func recordSinkMatch(dir string, match sinkMatch) error {
	file, err := os.CreateTemp(dir, "sink-match-*.json")
	if err != nil {
		return fmt.Errorf("create sink match observation failed")
	}
	writeErr := json.NewEncoder(file).Encode(match)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return fmt.Errorf("write sink match observation failed")
	}
	return nil
}

// OutboundIsolationDB opens the current synthetic smoke database; it does not
// discover or query any other database in the cluster.
func (h *Harness) OutboundIsolationDB() (*sql.DB, error) { return openDatabase(h.dbURL, h.dbName) }
