package smoke

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

// Names refer to the fixture's UUIDs. The provider authenticates with the
// credential, while the ingress audit must identify its separate audit ID.
type ingressRoute struct {
	service, credential, user, contact string
}

var singleServiceRoute = ingressRoute{"sid", "int_key", "user", "cm1"}

type ingressAlert struct {
	route            ingressRoute
	summary, details string
	dedup            string
	closed, seeded   bool
	duplicates       int
	sms              []harness.ExpectedSMS
}

func checkIngress(t *testing.T, h *harness.Harness, source string, alerts ...ingressAlert) {
	t.Helper()
	db, err := h.OutboundIsolationDB()
	require.NoError(t, err)
	defer db.Close()

	for _, a := range alerts {
		for range a.sms {
			checkSMSCallbacks(t, h, false)
		}
	}
	h.StopProducers()

	// Each request completes before the next one. Use creation order, not
	// contiguous sequence numbers, to associate the captured SMS with alerts.
	rows, err := db.Query("SELECT id FROM alerts ORDER BY id")
	require.NoError(t, err)
	defer rows.Close()
	var ids []int
	for rows.Next() {
		var id int
		require.NoError(t, rows.Scan(&id))
		ids = append(ids, id)
	}
	require.NoError(t, rows.Err())
	require.Len(t, ids, len(alerts))
	var deliveries []smsDelivery
	for i, a := range alerts {
		checkIngressAlert(t, h, db, ids[i], source, a)
		for _, sms := range a.sms {
			deliveries = append(deliveries, smsDelivery{sms, ids[i], a.route})
		}
	}
	checkRecordedDeliveries(t, h, db, deliveries)
}

func checkIngressAlert(t *testing.T, h *harness.Harness, db *sql.DB, id int, source string, want ingressAlert) {
	t.Helper()
	route := want.route
	var summary, details, status, dedup string
	var closed bool
	require.NoError(t, db.QueryRow(`
		SELECT a.summary, a.details, a.status, a.closed_at IS NOT NULL, coalesce(a.dedup_key,'')
		FROM alerts a JOIN services s ON s.id=a.service_id
		JOIN integration_keys k ON k.service_id=s.id AND k.type::text=a.source::text
		WHERE a.id=$1 AND a.source=$2 AND s.id=$3 AND s.organization_id=$4
			AND k.id=$5 AND k.audit_resource_id<>k.id AND k.revoked_at IS NULL
			AND k.expires_at=k.created_at+interval '2160 hours' AND k.expires_at>now()`,
		id, source, h.UUID(route.service), harness.SmokeOrganizationID, h.UUID(route.credential)).
		Scan(&summary, &details, &status, &closed, &dedup))
	require.Equal(t, want.summary, summary)
	if want.details != "" {
		require.Contains(t, details, want.details)
	}
	require.Equal(t, want.closed, closed)
	if want.closed {
		require.Equal(t, "closed", status)
		require.Empty(t, dedup)
	} else {
		require.Equal(t, "triggered", status)
		if want.dedup != "" {
			require.Equal(t, "user:1:"+want.dedup, dedup)
		} else {
			require.True(t, strings.HasPrefix(dedup, "auto:1:"), "expected automatic deduplication for alert %d", id)
		}
	}

	var created, suppressed, resolved, total int
	require.NoError(t, db.QueryRow(`
		SELECT count(*) FILTER (WHERE l.event='created'),
			count(*) FILTER (WHERE l.event='duplicate_suppressed'),
			count(*) FILTER (WHERE l.event='closed'),
			(SELECT count(*) FROM alert_logs WHERE alert_id=$1 AND event='duplicate_suppressed')
		FROM alert_logs l JOIN integration_keys k ON k.audit_resource_id=l.sub_integration_key_audit_id
		WHERE l.alert_id=$1 AND k.id=$2 AND l.sub_integration_key_id IS NULL
			AND l.product_audit->>'operation'='alert.integration_ingress'
			AND l.product_audit->>'actor_id'=k.audit_resource_id::text
			AND l.product_audit->>'outcome'='committed' AND l.audit_target_organization_id=$3`,
		id, h.UUID(route.credential), harness.SmokeOrganizationID).Scan(&created, &suppressed, &resolved, &total))
	if want.seeded {
		require.Zero(t, created)
	} else {
		require.Equal(t, 1, created)
	}
	require.Equal(t, want.duplicates, suppressed)
	require.Equal(t, want.duplicates, total)
	if want.closed {
		require.Equal(t, 1, resolved)
	} else {
		require.Zero(t, resolved)
	}
	t.Logf("alert %d: %s, service %s, %s, %d duplicates, %d SMS to %s", id, source, route.service, status, suppressed, len(want.sms), route.contact)
}
