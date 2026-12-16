package smoke

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

func TestGenericAPIClose(t *testing.T) {
	t.Parallel()

	const sql = genericAPISQL + `
	insert into user_notification_rules (user_id, contact_method_id, delay_minutes)
	values ({{uuid "user"}}, {{uuid "cm1"}}, 30);
`
	h := harness.NewHarness(t, sql, "")
	defer h.Close()

	fire := func(key, summary, dedup string, close bool) {
		u := h.URL() + "/v1/api/alerts?key=" + key
		v := make(url.Values)
		v.Set("summary", summary)
		if dedup != "" {
			v.Set("dedup", dedup)
		}
		if close {
			v.Set("action", "close")
		}

		resp, err := http.Post(u, "application/x-www-form-urlencoded", bytes.NewBufferString(v.Encode()))
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusNoContent, resp.StatusCode)
	}

	key := h.UUID("int_key")
	fire(key, "test1", "", false)
	fire(key, "test2", "", false)
	fire(key, "test3", "dedup", false)
	fire(key, "test4", "", true) // should not open one in the first place

	d := h.Twilio(t).Device(h.Phone("1"))

	first := d.ExpectSMS("test1")
	second := d.ExpectSMS("test2")
	third := d.ExpectSMS("test3")

	// Closing by summary must leave the explicitly keyed alert active.
	require.Equal(t, int64(1), sd8Scalar(t, h, `SELECT count(*) FROM alerts WHERE summary='test3' AND dedup_key='user:1:dedup'`))
	fire(key, "test2", "", true)
	require.Equal(t, int64(1), sd8Scalar(t, h, `SELECT count(*) FROM alerts WHERE summary='test2' AND status='closed'`))
	require.Equal(t, int64(1), sd8Scalar(t, h, `SELECT count(*) FROM alerts WHERE summary='test3' AND status='triggered'`))
	fire(key, "test3", "dedup", true)
	require.Equal(t, int64(1), sd8Scalar(t, h, `SELECT count(*) FROM alerts WHERE summary='test3' AND status='closed'`))
	sent, _ := h.Twilio(t).(smsRecorder).Recorded()
	require.Equal(t, 3, sent, "before the reminder interval")

	h.FastForward(30 * time.Minute)

	reminder := d.ExpectSMS("test1")
	require.Equal(t, int64(1), sd8Scalar(t, h, `
		SELECT count(*) FROM outgoing_messages m JOIN alerts a ON a.id=m.alert_id
		WHERE a.summary='test1' AND m.created_at>=a.created_at+interval '30 minutes'`))

	u := h.URL() + "/v1/api/alerts?key=" + key
	resp, err := http.Post(u, "application/json", strings.NewReader(`{"summary": "json"}`))
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	fourth := h.Twilio(t).Device(h.Phone("1")).ExpectSMS("json")

	u = h.URL() + "/v1/api/alerts?action=close&key=" + key
	resp, err = http.Post(u, "application/json", strings.NewReader(`{"summary": "json"}`))
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	h.FastForward(30 * time.Minute)
	checkIngress(t, h, "generic",
		ingressAlert{route: singleServiceRoute, summary: "test1", sms: []harness.ExpectedSMS{first, reminder}},
		ingressAlert{route: singleServiceRoute, summary: "test2", closed: true, sms: []harness.ExpectedSMS{second}},
		ingressAlert{route: singleServiceRoute, summary: "test3", closed: true, sms: []harness.ExpectedSMS{third}},
		ingressAlert{route: singleServiceRoute, summary: "json", closed: true, sms: []harness.ExpectedSMS{fourth}},
	)
}
