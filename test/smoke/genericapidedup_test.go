package smoke

import (
	"bytes"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

func TestGenericAPIDedup(t *testing.T) {
	t.Parallel()

	const sql = `
	insert into users (id, name, email, role)
	values
		({{uuid "u1"}}, 'bob', 'joe', 'user'),
		({{uuid "u2"}}, 'bob2', 'joe2', 'user');

	insert into user_contact_methods (id, user_id, name, type, value, pending, disabled)
	values
		({{uuid "cm1"}}, {{uuid "u1"}}, 'personal', 'SMS', {{phone "1"}}, false, false),
		({{uuid "cm2"}}, {{uuid "u2"}}, 'personal', 'SMS', {{phone "2"}}, false, false);

	insert into user_notification_rules (user_id, contact_method_id, delay_minutes)
	values
		({{uuid "u1"}}, {{uuid "cm1"}}, 0),
		({{uuid "u2"}}, {{uuid "cm2"}}, 0);

	insert into escalation_policies (id, name, organization_id)
	values
		({{uuid "e1"}}, 'esc policy1', {{smokeOrganizationID}}),
		({{uuid "e2"}}, 'esc policy2', {{smokeOrganizationID}});

	insert into escalation_policy_steps (id, escalation_policy_id)
	values
		({{uuid "e1s1"}}, {{uuid "e1"}}),
		({{uuid "e2s1"}}, {{uuid "e2"}});

	insert into escalation_policy_actions (escalation_policy_step_id, user_id)
	values
		({{uuid "e1s1"}}, {{uuid "u1"}}),
		({{uuid "e2s1"}}, {{uuid "u2"}});

	insert into services (id, escalation_policy_id, name, organization_id)
	values
		({{uuid "s1"}}, {{uuid "e1"}}, 'service1', {{smokeOrganizationID}}),
		({{uuid "s2"}}, {{uuid "e2"}}, 'service2', {{smokeOrganizationID}});

	insert into integration_keys (id, type, name, service_id)
	values
		({{uuid "i1"}}, 'generic', 'my key', {{uuid "s1"}}),
		({{uuid "i2"}}, 'generic', 'my key', {{uuid "s2"}});

	insert into alerts (source, service_id, summary, dedup_key)
	values
		('generic', {{uuid "s1"}}, 'pre-existing', 'auto:1:91c4dafedb67e173a51f99212548f58bdb976152f7e6752622ec8693bbe0c9a4a0eabb76ee30fbc9f0d8999d0c51a6e87dbd3e57dd29a115481d851e62e7073a');
`
	h := harness.NewHarness(t, sql, "")
	defer h.Close()

	fire := func(key, summary, dedup string) {
		u := h.URL() + "/v1/api/alerts?key=" + key
		v := make(url.Values)
		v.Set("summary", summary)
		if dedup != "" {
			v.Set("dedup", dedup)
		}

		resp, err := http.Post(u, "application/x-www-form-urlencoded", bytes.NewBufferString(v.Encode()))
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusNoContent, resp.StatusCode)
	}
	tw := h.Twilio(t)
	d1 := tw.Device(h.Phone("1"))
	d2 := tw.Device(h.Phone("2"))

	existing := d1.ExpectSMS("pre-existing") // already created

	fire(h.UUID("i1"), "pre-existing", "") // should get deduped and never notify

	fire(h.UUID("i1"), "hello", "")
	fire(h.UUID("i1"), "hello", "") // 1 alert
	hello := d1.ExpectSMS("hello")

	fire(h.UUID("i1"), "goodbye", "")
	fire(h.UUID("i2"), "hello", "")
	goodbye := d1.ExpectSMS("goodbye")
	other := d2.ExpectSMS("hello") // ensure 2nd service can get an alert

	fire(h.UUID("i1"), "hello", "foo")
	fire(h.UUID("i1"), "hello2", "foo")
	explicit := d1.ExpectSMS("hello")

	fire(h.UUID("i2"), "hello", "foo")
	otherExplicit := d2.ExpectSMS("hello")

	one := ingressRoute{"s1", "i1", "u1", "cm1"}
	two := ingressRoute{"s2", "i2", "u2", "cm2"}
	checkIngress(t, h, "generic",
		ingressAlert{route: one, summary: "pre-existing", seeded: true, duplicates: 1, sms: []harness.ExpectedSMS{existing}},
		ingressAlert{route: one, summary: "hello", duplicates: 1, sms: []harness.ExpectedSMS{hello}},
		ingressAlert{route: one, summary: "goodbye", sms: []harness.ExpectedSMS{goodbye}},
		ingressAlert{route: two, summary: "hello", sms: []harness.ExpectedSMS{other}},
		ingressAlert{route: one, summary: "hello", dedup: "foo", duplicates: 1, sms: []harness.ExpectedSMS{explicit}},
		ingressAlert{route: two, summary: "hello", dedup: "foo", sms: []harness.ExpectedSMS{otherExplicit}},
	)
}
