package smoke

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/test/smoke/harness"
)

// TestGraphQLAlert tests that all steps up to, and including, generating
// an alert via GraphQL result in notifications going out.
//
// Specifically, mutations tested include:
// - createContactMethod
// - createNotificationRule
// - createSchedule
// - updateSchedule
// - addRotationParticipant
// - createEscalationPolicy
// - createEscalationPolicyStep
// - createService
// - createAlert
func TestGraphQLAlert(t *testing.T) {
	t.Parallel()

	const sql = `
	insert into users (id, name, email, role)
	values
		({{uuid "u1"}}, 'bob', 'joe', 'user'),
		({{uuid "u2"}}, 'ben', 'josh', 'user');
`
	loc, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Fatal("failed to load America/Chicago tzdata:", err)
	}

	h := harness.NewHarness(t, sql, "ids-to-uuids")
	defer h.Close()

	doQLAs := func(userID, query string, res interface{}) {
		g := h.GraphQLQueryUserT(t, userID, query)
		for _, err := range g.Errors {
			t.Error("GraphQL Error:", err.Message)
		}
		if len(g.Errors) > 0 {
			t.Fatal("errors returned from GraphQL")
		}
		t.Log("Response:", string(g.Data))
		if res == nil {
			return
		}
		err := json.Unmarshal(g.Data, &res)
		if err != nil {
			t.Fatal("failed to parse response:", err)
		}
	}

	doQL := func(query string, res interface{}) {
		doQLAs(harness.DefaultGraphQLAdminUserID, query, res)
	}

	uid1, uid2 := h.UUID("u1"), h.UUID("u2")
	// The historical fixture schema predates Organization assignments.
	c9AssignSmokeMember(t, h, uid1)
	c9AssignSmokeMember(t, h, uid2)
	phone1, phone2 := h.Phone("u1"), h.Phone("u2")

	var cm1, cm2 struct {
		CreateUserContactMethod struct {
			ID string
		}
	}

	createCM := func(userID, phone string, cm interface{}) {
		t.Helper()
		doQLAs(userID, fmt.Sprintf(`
		mutation {
			createUserContactMethod(input:{
				userID: "%s",
				name: "default",
				type: SMS,
				value: "%s"
			}) {
				id
			}
		}
    `, userID, phone), cm)
	}

	createCM(uid1, phone1, &cm1)
	createCM(uid2, phone2, &cm2)

	sendCMVerification := func(userID, cmID string) {
		doQLAs(userID, fmt.Sprintf(`
		mutation {
			sendContactMethodVerification(input:{
				contactMethodID: "%s"
			})
		}
	`, cmID), nil)
	}

	sendCMVerification(uid1, cm1.CreateUserContactMethod.ID)
	sendCMVerification(uid2, cm2.CreateUserContactMethod.ID)

	msg1 := h.Twilio(t).Device(phone1).ExpectSMS("verification")
	msg2 := h.Twilio(t).Device(phone2).ExpectSMS("verification")

	digits := func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}

	codeStr1 := strings.Map(digits, msg1.Body())
	codeStr2 := strings.Map(digits, msg2.Body())

	code1, _ := strconv.Atoi(codeStr1)
	code2, _ := strconv.Atoi(codeStr2)

	verifyCM := func(userID, cmID string, code int) {
		doQLAs(userID, fmt.Sprintf(`
		mutation {
			verifyContactMethod(input:{
				contactMethodID:  "%s",
				code: %d
			})
		}
	`, cmID, code), nil)
	}

	verifyCM(uid1, cm1.CreateUserContactMethod.ID, code1)
	verifyCM(uid2, cm2.CreateUserContactMethod.ID, code2)

	createUserNR := func(userID string, cmID string) {
		doQLAs(userID, fmt.Sprintf(`
		mutation {
			createUserNotificationRule(input:{
				userID: "%s",
				contactMethodID: "%s",
				delayMinutes: 0
			}){
				id
			}
		}
	
	`, userID, cmID), nil)
	}

	createUserNR(uid1, cm1.CreateUserContactMethod.ID)
	createUserNR(uid2, cm2.CreateUserContactMethod.ID)

	var ready int
	err = h.App().DB().QueryRowContext(t.Context(), `SELECT count(*)
		FROM user_contact_methods cm JOIN user_notification_rules nr
			ON nr.contact_method_id=cm.id AND nr.user_id=cm.user_id
		WHERE ((cm.user_id=$1 AND cm.id=$2) OR (cm.user_id=$3 AND cm.id=$4))
			AND NOT cm.disabled AND nr.delay_minutes=0`,
		uid1, cm1.CreateUserContactMethod.ID, uid2, cm2.CreateUserContactMethod.ID).Scan(&ready)
	require.NoError(t, err)
	require.Equal(t, 2, ready, "both owner-verified contact methods and notification rules persisted")

	var sched struct {
		CreateSchedule struct {
			ID      string
			Name    string
			Targets []struct {
				ScheduleID string
				Target     struct{ ID string }
			}
		}
	}

	doQL(fmt.Sprintf(`
		mutation {
			createSchedule(
				input: {
					targetOrganizationID: %q
					name: "default"
					description: "default testing"
					timeZone: "America/Chicago"
					targets: {
						newRotation: {
							name: "foobar"
							timeZone: "America/Chicago"
							start: "%s"
							type: daily
						}
						rules: {
							start: "00:00"
							end: "23:00"
							weekdayFilter: [true, true, true, true, true, true, true]
						}
					}
				}
			) {
				id
				name
				targets {
					scheduleID
					target {
						id
					}
				}
			}
		}
	`, harness.SmokeOrganizationID, time.Now().Add(-time.Hour).In(loc).Format(time.RFC3339)), &sched)

	if len(sched.CreateSchedule.Targets) != 1 {
		t.Errorf("got %d schedule targets; want 1", len(sched.CreateSchedule.Targets))
	}

	rotID := sched.CreateSchedule.Targets[0].Target.ID

	doQL(fmt.Sprintf(`
		mutation {
			updateRotation(input:{
				id: "%s",
				userIDs: ["%s"]
			})
		}
	
	`, rotID, uid1), nil)

	var esc struct{ CreateEscalationPolicy struct{ ID string } }
	doQL(fmt.Sprintf(`
		mutation {
			createEscalationPolicy(input:{
				targetOrganizationID: %q
				repeat: 0,
				name: "default"
			}){id}
		}
	`, harness.SmokeOrganizationID), &esc)

	var step struct {
		CreateEscalationPolicyStep struct{ Step struct{ ID string } }
	}
	doQL(fmt.Sprintf(`
		mutation {
			createEscalationPolicyStep(input:{
				delayMinutes: 60,
				escalationPolicyID: "%s",
				targets: [{id: "%s", type: user}, {id: "%s", type: schedule}]
			}){
				id
			}
		}
	`, esc.CreateEscalationPolicy.ID, uid2, sched.CreateSchedule.ID), &step)
	var svc struct{ CreateService struct{ ID string } }
	doQL(fmt.Sprintf(`
		mutation {
			createService(input:{
				targetOrganizationID: %q
				name: "default",
				escalationPolicyID: "%s"
			}){id}
		}
	`, harness.SmokeOrganizationID, esc.CreateEscalationPolicy.ID), &svc)

	// finally.. we can create the alert
	doQL(fmt.Sprintf(`
		mutation {
			createAlert(input:{
				summary: "brok",
				serviceID: "%s"
			}){id}
		}
	`, svc.CreateService.ID), nil)

	var alerts int
	require.NoError(t, h.App().DB().QueryRowContext(t.Context(),
		"SELECT count(*) FROM alerts WHERE service_id=$1 AND summary=$2",
		svc.CreateService.ID, "brok").Scan(&alerts))
	require.Equal(t, 1, alerts, "the original Alert mutation persisted the alert")

	h.Twilio(t).Device(phone1).ExpectSMS()
	h.Twilio(t).Device(phone2).ExpectSMS()
}
