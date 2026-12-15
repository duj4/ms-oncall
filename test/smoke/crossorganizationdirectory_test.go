package smoke

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/devtools/pgtest"
	"github.com/target/goalert/migrate"
	"github.com/target/goalert/notification/twilio"
	"github.com/target/goalert/schedule"
	"github.com/target/goalert/test/smoke/harness"
)

const directoryFixture = alertOrganizationSQL + `
INSERT INTO users(id,name,email,role) VALUES
  ({{uuid "directory-no-contact"}},'Directory responder without contact','','user'),
  ({{uuid "directory-foreign"}},'Directory member in another organization','','user'),
  ({{uuid "directory-default-pa"}},'Directory Default PlatformAdmin','','admin'),
  ({{uuid "directory-default"}},'Directory Default member','','user');

INSERT INTO user_organization_assignments(user_id,effective_organization_id,effective_organization_classification,effective_normal_organization_id,organization_role,mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count)
 VALUES ({{uuid "directory-foreign"}},{{uuid "org-b"}},'NORMAL',{{uuid "org-b"}},'ORG_MEMBER','EXACTLY_ONE',now(),'directory-synthetic',1);
INSERT INTO user_organization_assignments(user_id,effective_organization_id,effective_organization_classification,organization_role,mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count)
 SELECT u.id,o.id,'DEFAULT','NONE','ZERO',now(),'directory-synthetic',0 FROM users u CROSS JOIN organizations o
 WHERE u.id IN ({{uuid "directory-default-pa"}},{{uuid "directory-default"}}) AND o.classification='DEFAULT';

INSERT INTO schedules(id,name,time_zone,organization_id) VALUES
 ({{uuid "directory-schedule"}},'Directory primary schedule','Etc/UTC',{{smokeOrganizationID}}),
 ({{uuid "directory-second"}},'Directory secondary schedule','Etc/UTC',{{smokeOrganizationID}}),
 ({{uuid "directory-foreign-schedule"}},'Directory foreign schedule','Etc/UTC',{{uuid "org-b"}});
INSERT INTO schedule_rules(schedule_id,tgt_user_id) VALUES
 ({{uuid "directory-schedule"}},{{uuid "user-a"}}),
 ({{uuid "directory-second"}},{{uuid "directory-no-contact"}});
`

func postSignedTwilioForm(t *testing.T, h *harness.Harness, path string, form url.Values) (int, string) {
	t.Helper()
	callback := h.URL() + path
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, callback, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Twilio-Signature", string(twilio.Signature(h.Config().Twilio.AuthToken, callback, form)))
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, resp.Body.Close()) }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

func TestCrossOrganizationDirectoryPublication(t *testing.T) {
	h := harness.NewHarness(t, directoryFixture, "")
	t.Cleanup(h.Close)
	owner, pa := h.UUID("user-a"), h.UUID("admin-a")
	defaultPA, other := h.UUID("directory-default-pa"), h.UUID("directory-foreign")
	db := h.App().DB()
	_, err := db.ExecContext(t.Context(), "UPDATE user_organization_assignments SET organization_role='ORG_ADMIN' WHERE user_id=$1", owner)
	require.NoError(t, err)
	exec := func(actor, query string) json.RawMessage {
		t.Helper()
		result := h.GraphQLQueryUserT(t, actor, query)
		require.Empty(t, result.Errors)
		return result.Data
	}
	deny := func(actor, query string) {
		t.Helper()
		require.NotEmpty(t, h.GraphQLQueryUserT(t, actor, query).Errors)
	}
	platform := func(actor string, enabled bool) {
		t.Helper()
		exec(actor, fmt.Sprintf(`mutation {setOnCallDirectoryPlatformSettings(enabled:%t, allowedWorkDomains:["example.invalid"]){enabled}}`, enabled))
	}
	discovery := `{onCallDirectoryOrganizations(search:""){organizations{locator displayName}}}`
	require.Contains(t, string(exec(pa, "{onCallDirectoryPlatformSettings{enabled}}")), "false")
	deny(owner, discovery)
	deny(owner, "mutation{setOnCallDirectoryPlatformSettings(enabled:true,allowedWorkDomains:[]){enabled}}")
	platform(defaultPA, true)
	deny(h.UUID("directory-default"), discovery)
	key := exec(owner, `mutation{createPersonalKey(name:"Synthetic Directory denial"){token}}`)
	var issued struct{ CreatePersonalKey struct{ Token string } }
	if err := json.Unmarshal(key, &issued); err != nil || issued.CreatePersonalKey.Token == "" {
		t.Fatal("issue synthetic key for the denial case")
	}
	body, err := json.Marshal(map[string]string{"query": discovery})
	require.NoError(t, err)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.URL()+"/api/graphql", bytes.NewReader(body))
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+issued.CreatePersonalKey.Token)
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer func() { require.NoError(t, response.Body.Close()) }()
	require.Equal(t, http.StatusOK, response.StatusCode)
	var denied struct {
		Data   json.RawMessage
		Errors []json.RawMessage
	}
	require.NoError(t, json.NewDecoder(response.Body).Decode(&denied))
	require.NotEmpty(t, denied.Errors)
	require.NotContains(t, string(denied.Data), "locator")

	exec(owner, "mutation{setOnCallDirectoryOrganizationEnabled(enabled:true)}")
	deny(pa, "mutation{setOnCallDirectoryOrganizationEnabled(enabled:true)}")
	deny(owner, fmt.Sprintf(`mutation{setOnCallDirectorySchedules(scheduleIDs:[%q])}`, h.UUID("directory-foreign-schedule")))
	exec(owner, fmt.Sprintf(`mutation{setOnCallDirectorySchedules(scheduleIDs:[%q,%q])}`, h.UUID("directory-schedule"), h.UUID("directory-second")))
	var found struct {
		OnCallDirectoryOrganizations struct {
			Organizations []struct{ Locator string }
		}
	}
	require.NoError(t, json.Unmarshal(exec(other, discovery), &found))
	require.Len(t, found.OnCallDirectoryOrganizations.Organizations, 1)
	locator := found.OnCallDirectoryOrganizations.Organizations[0].Locator
	detail := fmt.Sprintf(`{onCallDirectory(locator:%q){people{displayName onCallNow intervals{start end} contacts{address purpose}}}}`, locator)
	require.Contains(t, string(exec(defaultPA, detail)), "Directory responder without contact")
	deny(other, fmt.Sprintf(`{x:onCallDirectory(locator:%q){localDate} y:onCallDirectory(locator:%q){localDate}}`, locator, locator))
	personShape := string(exec(other, `{__type(name:"OnCallDirectoryPerson"){fields{name}}}`))
	require.NotContains(t, personShape, `"name":"id"`)
	require.NotContains(t, personShape, `"name":"contactMethods"`)

	create := func(index string, destType, address string) string {
		t.Helper()
		var created struct{ CreateUserContactMethod struct{ ID string } }
		data := exec(owner, fmt.Sprintf(`mutation {createUserContactMethod(input:{userID:%q,name:%q,type:%s,value:%q}){id}}`,
			owner, "Synthetic directory "+index, destType, address))
		require.NoError(t, json.Unmarshal(data, &created))
		require.NotEmpty(t, created.CreateUserContactMethod.ID)
		return created.CreateUserContactMethod.ID
	}
	publish := func(id, purpose string) string {
		return fmt.Sprintf(`mutation{setMyContactDirectoryPublication(contactMethodID:%q,purpose:%s){state}}`, id, purpose)
	}
	verify := func(id string, code int) {
		t.Helper()
		exec(owner, fmt.Sprintf(`mutation{verifyContactMethod(input:{contactMethodID:%q,code:%d})}`, id, code))
	}
	requestVerification := func(id string) {
		t.Helper()
		exec(owner, fmt.Sprintf(`mutation{sendContactMethodVerification(input:{contactMethodID:%q})}`, id))
	}

	voice := []string{"+12025550131", "+12025550132", "+12025550133"}
	var voiceIDs []string
	for i, phone := range voice {
		id := create(strconv.Itoa(i), "VOICE", phone)
		voiceIDs = append(voiceIDs, id)
		deny(owner, publish(id, "work_mobile"))
		deny(other, publish(id, "work_mobile"))
		requestVerification(id)
		call := h.Twilio(t).Device(phone).ExpectVoice("verification")
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, strings.ReplaceAll(call.Body(), "6-digit", ""))
		require.Len(t, digits, 12)
		code, err := strconv.Atoi(digits[:6])
		require.NoError(t, err)
		verify(id, code)
	}
	exec(owner, publish(voiceIDs[0], "work_mobile"))
	first := string(exec(other, detail))
	require.Contains(t, first, voice[0])
	require.NotContains(t, first, voice[1])

	email := []string{"directory-a@example.invalid", "directory-b@example.invalid"}
	var emailIDs []string
	for i, address := range email {
		id := create(strconv.Itoa(i), "EMAIL", address)
		emailIDs = append(emailIDs, id)
		requestVerification(id)
		h.SMTP().ExpectMessage(address, "Verification")
		var code int
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT code FROM user_verification_codes WHERE contact_method_id=$1 AND sent", id).Scan(&code))
		verify(id, code)
		exec(owner, publish(id, "work_email"))
	}

	toggleProviders := func(enabled bool) {
		t.Helper()
		exec(pa, fmt.Sprintf(`mutation {setConfig(input:[{id:"Twilio.Enable",value:%q},{id:"SMTP.Enable",value:%q}])}`,
			strconv.FormatBool(enabled), strconv.FormatBool(enabled)))
	}
	toggleProviders(false)
	exec(owner, publish(voiceIDs[1], "office_phone"))
	visible := string(exec(other, detail))
	for _, address := range append(voice[:2], email...) {
		require.Contains(t, visible, address)
	}
	require.NotContains(t, visible, voice[2])

	platform(defaultPA, false)
	deny(other, detail)
	deny(owner, publish(voiceIDs[2], "on_call_phone"))
	exec(owner, fmt.Sprintf(`mutation{setMyContactDirectoryPublication(contactMethodID:%q){state}}`, voiceIDs[0]))
	exec(owner, fmt.Sprintf(`mutation{setOnCallDirectorySchedules(scheduleIDs:[%q])}`, h.UUID("directory-schedule")))
	platform(defaultPA, true)
	visible = string(exec(other, detail))
	require.NotContains(t, visible, voice[0])
	require.Contains(t, visible, voice[1])
	require.NotContains(t, visible, "Directory responder without contact")

	toggleProviders(true)
	// A source-proven notification failure does not revoke Directory consent.
	exec(owner, fmt.Sprintf(`mutation{testContactMethod(id:%q)}`, voiceIDs[1]))
	h.Twilio(t).Device(voice[1]).RejectVoice("test")
	require.Contains(t, string(exec(other, detail)), voice[1])

	// Retired Voice STOP inputs leave the verified contact and its publication intact.
	exec(owner, publish(voiceIDs[0], "on_call_phone"))
	type voiceState struct {
		disabled         bool
		version, purpose string
		proof            time.Time
	}
	readVoice := func() voiceState {
		t.Helper()
		var state voiceState
		require.NoError(t, db.QueryRowContext(t.Context(), `
			SELECT disabled, directory_target_version, directory_purpose, directory_verified_at
			FROM user_contact_methods WHERE id=$1`, voiceIDs[0]).
			Scan(&state.disabled, &state.version, &state.purpose, &state.proof))
		return state
	}
	before := readVoice()
	require.False(t, before.disabled)
	require.Equal(t, "on_call_phone", before.purpose)
	h.FastForward(time.Minute + time.Second)
	exec(owner, fmt.Sprintf(`mutation{testContactMethod(id:%q)}`, voiceIDs[0]))
	call := h.Twilio(t).Device(voice[0]).ExpectVoice("test")
	require.NotContains(t, call.Body(), "disable voice notifications")
	call.ThenPress("1").ThenExpect("understand that", "test").
		ThenPress("3").ThenExpect("understand that", "test").Hangup()

	inbound := url.Values{
		"Direction": {"inbound"},
		"CallSid":   {"CA" + strings.Repeat("0", 32)},
		"From":      {voice[0]},
		"To":        {h.Config().Twilio.FromNumber},
		"Digits":    {"1"},
	}
	for _, path := range []string{"/v1/twilio/voice/stop", "/api/v2/twilio/call?type=stop", "/api/v2/twilio/call?type=unknown"} {
		for _, digits := range []string{"", "3"} {
			inbound.Set("Digits", digits)
			status, _ := postSignedTwilioForm(t, h, path, inbound)
			require.Equal(t, http.StatusNotFound, status, "%s", path)
		}
	}
	inbound.Set("Digits", "1")
	status, menu := postSignedTwilioForm(t, h, "/api/v2/twilio/call", inbound)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, menu, "use the application dashboard")
	require.NotContains(t, menu, "disable voice notifications")
	require.ErrorContains(t, h.App().Engine.Stop(t.Context(), twilio.NewVoiceDest(voice[0])), "does not support notification opt-out")
	require.Equal(t, before, readVoice())
	require.Contains(t, string(exec(other, detail)), voice[0])

	// The same number can still opt out and back in using the SMS channel.
	smsID := create("SMS at the same number", "SMS", voice[0])
	smsDisabled := func() bool {
		t.Helper()
		var disabled bool
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT disabled FROM user_contact_methods WHERE id=$1", smsID).Scan(&disabled))
		return disabled
	}
	rcs := h.Twilio(t).Device("rcs:" + voice[0])
	for _, command := range []struct {
		body     string
		disabled bool
	}{{"START", false}, {"STOP", true}, {"UNSTOP", false}} {
		rcs.SendSMS(command.body)
		require.Equal(t, command.disabled, smsDisabled(), "%s", command.body)
		require.Equal(t, before, readVoice())
	}
	exec(owner, fmt.Sprintf(`mutation{setMyContactDirectoryPublication(contactMethodID:%q){state}}`, voiceIDs[0]))
	require.NotContains(t, string(exec(other, detail)), voice[0])

	// An audit append fault rolls back the publication in the actual transaction.
	_, err = db.ExecContext(t.Context(), `
		CREATE FUNCTION reject_directory_success() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.operation='on_call_directory.contact_publish' AND NEW.outcome='committed'
			THEN RAISE EXCEPTION 'synthetic directory audit failure'; END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER reject_directory_success BEFORE INSERT ON product_audit_events
			FOR EACH ROW EXECUTE FUNCTION reject_directory_success();`)
	require.NoError(t, err)
	waitAuditFailure := h.ExpectBackendError("product audit persistence unavailable")
	deny(owner, publish(voiceIDs[2], "on_call_phone"))
	waitAuditFailure()
	var unpublished bool
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT directory_purpose IS NULL FROM user_contact_methods WHERE id=$1", voiceIDs[2]).Scan(&unpublished))
	require.True(t, unpublished)
	_, err = db.ExecContext(t.Context(), "DROP TRIGGER reject_directory_success ON product_audit_events")
	require.NoError(t, err)

	var race sync.WaitGroup
	race.Go(func() { h.GraphQLQueryUserT(t, owner, publish(voiceIDs[2], "on_call_phone")) })
	race.Go(func() {
		h.GraphQLQueryUserT(t, owner, fmt.Sprintf(`mutation{updateUserContactMethod(input:{id:%q,private:true})}`, voiceIDs[2]))
	})
	race.Wait()
	var private bool
	var withheld bool
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT private,directory_purpose IS NULL FROM user_contact_methods WHERE id=$1", voiceIDs[2]).Scan(&private, &withheld))
	require.True(t, private)
	require.True(t, withheld)
	require.NotContains(t, string(exec(other, detail)), voice[2])
	exec(owner, fmt.Sprintf(`mutation{updateUserContactMethod(input:{id:%q,private:false})}`, voiceIDs[2]))
	require.NotContains(t, string(exec(other, detail)), voice[2])

	// Regaining the same Home role does not revive old publication.
	for _, role := range []string{"ORG_MEMBER", "ORG_ADMIN"} {
		_, err := db.ExecContext(t.Context(), "UPDATE user_organization_assignments SET organization_role=$1 WHERE user_id=$2", role, owner)
		require.NoError(t, err)
		require.NotContains(t, string(exec(other, detail)), voice[1])
	}
	require.Contains(t, string(exec(owner, `{myContactDirectoryPublications{state availablePurposes}}`)), "reconfirmation_required")
	exec(owner, publish(voiceIDs[1], "office_phone"))
	require.Contains(t, string(exec(other, detail)), voice[1])

	// An already warmed legacy existence cache cannot hide a committed
	// future Temporary Schedule assignee from the current Directory snapshot.
	existence, err := h.App().UserStore.UserExists(staffingContext(t))
	require.NoError(t, err)
	future := h.UUID("directory-future")
	require.False(t, existence.UserExistsString(future))
	_, err = db.ExecContext(t.Context(), "INSERT INTO users(id,name,email,role) VALUES($1,'Directory upcoming temporary responder','','user')", future)
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), `INSERT INTO user_organization_assignments(user_id,effective_organization_id,effective_organization_classification,effective_normal_organization_id,organization_role,mapping_outcome,authoritative_evaluated_at,source_config_version,matched_count)
		VALUES($1,$2,'NORMAL',$2,'ORG_MEMBER','EXACTLY_ONE',now(),'directory-synthetic',1)`, future, harness.SmokeOrganizationID)
	require.NoError(t, err)
	var now time.Time
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT now()").Scan(&now))
	zone := "Etc/UTC"
	if now.UTC().Hour() == 23 {
		zone = "America/New_York"
	}
	_, err = db.ExecContext(t.Context(), "UPDATE normal_organizations SET iana_time_zone=$1 WHERE organization_id=$2", zone, harness.SmokeOrganizationID)
	require.NoError(t, err)
	start, end := now.Add(2*time.Minute), now.Add(4*time.Minute)
	var envelope schedule.Data
	envelope.V1.TemporarySchedules = []schedule.TemporarySchedule{{
		Start: start, End: end, Shifts: []schedule.FixedShift{{Start: start, End: end, UserID: future}},
	}}
	raw, err := json.Marshal(envelope)
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), "INSERT INTO schedule_data(schedule_id,data) VALUES($1,$2)", h.UUID("directory-schedule"), raw)
	require.NoError(t, err)
	foundFuture := string(exec(other, detail))
	require.Contains(t, foundFuture, "Directory upcoming temporary responder")
	targetZone, err := time.LoadLocation(zone)
	require.NoError(t, err)
	require.Contains(t, foundFuture, start.In(targetZone).Format(time.RFC3339Nano))

	// Repeated intent produces one committed change and one withdrawal.
	contact := emailIDs[0]
	committed := func(operation string) int {
		t.Helper()
		var count int
		require.NoError(t, db.QueryRowContext(t.Context(), `
			SELECT count(*) FROM product_audit_events
			WHERE operation=$1 AND target_id=$2 AND outcome='committed'`, operation, contact).Scan(&count))
		return count
	}
	withdraw := fmt.Sprintf(`mutation{setMyContactDirectoryPublication(contactMethodID:%q){state}}`, contact)
	publishBefore := committed("on_call_directory.contact_publish")
	withdrawBefore := committed("on_call_directory.contact_withdraw")
	for range 2 {
		exec(owner, publish(contact, "work_email"))
	}
	require.Equal(t, publishBefore+1, committed("on_call_directory.contact_publish"))
	for range 2 {
		exec(owner, withdraw)
	}
	require.Equal(t, withdrawBefore+1, committed("on_call_directory.contact_withdraw"))

	// Both operations take the same row lock. A concurrent race must settle as
	// one coherent result, and a completed follow-up withdrawal stays durable.
	var published, withdrawn *harness.QLResponse
	race.Go(func() { published = h.GraphQLQueryUserT(t, owner, publish(contact, "work_email")) })
	race.Go(func() { withdrawn = h.GraphQLQueryUserT(t, owner, withdraw) })
	race.Wait()
	require.Empty(t, published.Errors)
	require.Empty(t, withdrawn.Errors)
	exec(owner, withdraw)
	require.NotContains(t, string(exec(other, detail)), email[0])

	contact = emailIDs[1]
	exec(owner, publish(contact, "work_email"))
	rule := h.UUID("directory-delete-rule")
	_, err = db.ExecContext(t.Context(), `
		INSERT INTO user_notification_rules(id,user_id,contact_method_id,delay_minutes)
		VALUES($1,$2,$3,5)`, rule, owner, contact)
	require.NoError(t, err)
	deleteContact := nativeConfirmedQuery(t, h, owner, "CONTACT_METHOD", []string{contact}, nativeDelete("contactMethod", contact))
	var deletion *harness.QLResponse
	race.Go(func() { h.GraphQLQueryUserT(t, owner, publish(contact, "work_email")) })
	race.Go(func() { deletion = h.GraphQLQueryUserT(t, owner, deleteContact) })
	race.Wait()
	require.Empty(t, deletion.Errors)
	require.JSONEq(t, `{"deleteAll":true}`, string(deletion.Data))
	require.NotContains(t, string(exec(other, detail)), email[1])

	exec(owner, "mutation{setOnCallDirectoryOrganizationEnabled(enabled:false)}")
	exec(owner, "mutation{setOnCallDirectoryOrganizationEnabled(enabled:true)}")
	require.NotContains(t, string(exec(other, detail)), voice[1])
}

func TestCrossOrganizationDirectoryMigration(t *testing.T) {
	checkCrossOrganizationDirectoryMigration(t, "")
}

// Exercise the same data checks at the feature boundary and at the tail.
func TestForwardCrossOrganizationDirectoryMigration(t *testing.T) {
	checkCrossOrganizationDirectoryMigration(t, migrate.Names()[315])
}

func checkCrossOrganizationDirectoryMigration(t *testing.T, target string) {
	database := pgtest.Require(t).NewDatabase(t, "directory_migration_")
	ctx := t.Context()
	migrations := migrate.Connector(database.Connect)
	const base = "personal-key-expiry-notification"
	count, err := migrations.Up(ctx, base)
	require.NoError(t, err)
	require.Equal(t, 315, count)
	conn, err := database.Connect(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close(context.Background())) })

	_, err = conn.Exec(ctx, "CREATE TABLE on_call_directory_schedules (ignored boolean)")
	require.NoError(t, err)
	_, err = migrations.Up(ctx, target)
	require.Error(t, err)
	var got bool
	require.NoError(t, conn.QueryRow(ctx, "SELECT to_regclass('on_call_directory_platform_settings') IS NULL").Scan(&got))
	require.True(t, got, "late DDL failure must roll back the new settings table")
	_, err = conn.Exec(ctx, "DROP TABLE on_call_directory_schedules")
	require.NoError(t, err)
	position := 316
	if target == "" {
		position = len(migrate.Names())
	}
	count, err = migrations.Up(ctx, target)
	require.NoError(t, err)
	require.Equal(t, position-315, count)
	verifyMigrationPosition(t, migrations, position)
	require.NoError(t, conn.QueryRow(ctx, "SELECT NOT enabled AND cardinality(allowed_work_domains)=0 AND revision=1 FROM on_call_directory_platform_settings").Scan(&got))
	require.True(t, got)
	requireMigrationRefusal(t, migrations, base)
	verifyMigrationPosition(t, migrations, position)
	count, err = migrations.ApplyAll(ctx)
	require.NoError(t, err)
	require.Equal(t, len(migrate.Names())-position, count)
	require.NoError(t, migrations.VerifyAll(ctx))
	t.Logf("verified position=%d before and after lower refusal, applied remaining=%d", position, count)
	schema, err := os.ReadFile("../../migrate/schema.sql")
	require.NoError(t, err)
	require.Equal(t, string(schema), string(canonicalSchemaThrough(t, conn, "")))

	_, err = conn.Exec(ctx, "UPDATE on_call_directory_platform_settings SET revision=2")
	require.NoError(t, err)
	requireMigrationRefusal(t, migrations, base)
	require.NoError(t, migrations.VerifyAll(ctx))
}
