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
	"os"
	"strings"
	"time"
)

func (h *Harness) D08T1Sink() ([]byte, error) {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + h.email.mp.apiAddr + "/api/v1/messages")
	if err != nil {
		return nil, fmt.Errorf("read sink messages: %s", safeRequestError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("sink list status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read sink response: %s", safeRequestError(err))
	}
	return data, nil
}

func (h *Harness) D08T1Consume(to, summary, details string) error {
	client := &http.Client{Timeout: 3 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for {
		raw, err := h.D08T1Sink()
		if err != nil {
			return err
		}
		var list struct {
			Messages []struct {
				ID   string
				Read bool
				To   []struct{ Address string }
			}
		}
		if err = json.Unmarshal(raw, &list); err != nil {
			return fmt.Errorf("decode sink message list failed")
		}
		for _, msg := range list.Messages {
			if msg.Read {
				continue
			}
			matches := false
			for _, addr := range msg.To {
				if addr.Address == to {
					matches = true
				}
			}
			if !matches {
				continue
			}
			resp, err := client.Get("http://" + h.email.mp.apiAddr + "/api/v1/message/" + msg.ID)
			if err != nil {
				return fmt.Errorf("sink message request failed: %s", safeRequestError(err))
			}
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				return fmt.Errorf("sink message request failed: %s", safeRequestError(err))
			}
			var full struct{ Text, HTML string }
			if err = json.Unmarshal(data, &full); err != nil {
				return fmt.Errorf("decode sink message failed")
			}
			if !strings.Contains(full.Text+full.HTML, summary) || !strings.Contains(full.Text+full.HTML, details) {
				continue
			}
			if dir := os.Getenv("D08_T1_EVIDENCE"); dir != "" {
				if err := recordSinkMatch(dir); err != nil {
					return err
				}
			}
			body, _ := json.Marshal(map[string]any{"IDs": []string{msg.ID}, "Read": true})
			req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://"+h.email.mp.apiAddr+"/api/v1/messages", bytes.NewReader(body))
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
			if resp.StatusCode != 200 {
				return fmt.Errorf("sink mark status %d", resp.StatusCode)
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

func recordSinkMatch(dir string) error {
	file, err := os.CreateTemp(dir, "sink-match-*.json")
	if err != nil {
		return fmt.Errorf("create sink match observation failed")
	}
	_, writeErr := io.WriteString(file, "{\"recipient_matched\":true,\"body_matched\":true}\n")
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return fmt.Errorf("write sink match observation failed")
	}
	return nil
}

// OutboundIsolationDB opens the current synthetic smoke database; it does not
// discover or query any other database in the cluster.
func (h *Harness) OutboundIsolationDB() (*sql.DB, error) { return sql.Open("pgx", h.dbURL) }
