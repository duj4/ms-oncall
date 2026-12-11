package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/config"
	"github.com/target/goalert/expflag"
	"github.com/target/goalert/permission"
)

func TestSlackSignalRuntimeRetirement(t *testing.T) {
	h := newLegacyKeyRuntime(t)
	ctx := permission.SystemContext(t.Context(), "SlackSignalRetirementFixture")
	const current = `{"General":{"ApplicationName":"Retirement fixture"},"Twilio":{"AccountSID":"synthetic-account"},"sLaCk":{"Enable":true,"AccessToken":"synthetic-current"}, "twilio":{"FromNumber":"+16125550123"},"\u0053lack":{"Enable":false},"twilio":{"FromNumber":"+16125550124"},"Unrelated":{"Future":true}}`
	const previous = `{"Slack":{"AccessToken":"synthetic-history"}}`
	seed := func(raw string) int {
		t.Helper()
		data, err := h.cfg.EncryptionKeys.Encrypt("CONFIG", []byte(raw))
		require.NoError(t, err)
		var id int
		require.NoError(t, h.pool.QueryRow(ctx, `INSERT INTO config(schema,data) VALUES($1,$2) RETURNING id`, config.SchemaVersion, data).Scan(&id))
		return id
	}
	protected, effective := seed(previous), seed(current)
	h.app.Engine.Trigger()
	h.stop()
	h.start()
	store := h.app.configStoreSnapshot()
	dataAt := func(id int) []byte {
		t.Helper()
		var enc []byte
		require.NoError(t, h.pool.QueryRow(ctx, `SELECT data FROM config WHERE id=$1`, id).Scan(&enc))
		data, _, err := h.cfg.EncryptionKeys.Decrypt(enc)
		require.NoError(t, err)
		return data
	}
	id, _, data, err := store.ConfigData(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, effective, id)
	const sanitized = `{"General":{"ApplicationName":"Retirement fixture"},"Twilio":{"AccountSID":"synthetic-account"},"twilio":{"FromNumber":"+16125550123"},"twilio":{"FromNumber":"+16125550124"},"Unrelated":{"Future":true}}`
	require.Equal(t, sanitized, string(data))
	require.Equal(t, sanitized, string(dataAt(effective)))
	require.Equal(t, previous, string(dataAt(protected)))
	require.Equal(t, "synthetic-account", store.Config().Twilio.AccountSID)
	require.Equal(t, "+16125550124", store.Config().Twilio.FromNumber)
	id, err = store.SetConfigData(ctx, nil, []byte(current))
	require.NoError(t, err)
	require.Equal(t, sanitized, string(dataAt(id)))

	cm := uuid.NewString()
	_, err = h.pool.Exec(ctx, `INSERT INTO user_contact_methods(id,user_id,name,type,value,pending)
		VALUES($1,$2,'Retired fixture','SLACK_DM','SYNTHETIC_SLACK_ID',false)`, cm, h.users[0])
	require.NoError(t, err)
	read := h.query(h.users[0], fmt.Sprintf(`{userContactMethod(id:%q){type value statusUpdates dest{type values{value} displayInfo{... on DestinationDisplayInfo {text}}}}}`, cm))
	require.Empty(t, read.Errors)
	require.Contains(t, string(read.Data["userContactMethod"]), "Slack direct message (retired)")
	require.NotContains(t, string(read.Data["userContactMethod"]), "SYNTHETIC_SLACK_ID")

	before := h.state(t)
	for _, mutation := range []struct{ query, message string }{
		{fmt.Sprintf(`mutation {createUserContactMethod(input:{userID:%q,name:"Cannot create retired method",type:SLACK_DM,value:"U_SYNTHETIC"}){id}}`, h.users[0]), "unsupported type"},
		{fmt.Sprintf(`mutation {createUserNotificationRule(input:{userID:%q,contactMethodID:%q,delayMinutes:0}){id}}`, h.users[0], cm), "contact method is retired"},
		{fmt.Sprintf(`mutation {testContactMethod(id:%q)}`, cm), "contact method is retired"},
		{fmt.Sprintf(`mutation {sendContactMethodVerification(input:{contactMethodID:%q})}`, cm), "contact method is retired"},
	} {
		result := h.query(h.users[0], mutation.query)
		require.Len(t, result.Errors, 1, mutation.query)
		require.Contains(t, result.Errors[0].Message, mutation.message)
	}
	var methods, rules, codes int
	require.NoError(t, h.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM user_contact_methods WHERE user_id=$1 AND type='SLACK_DM'),
		(SELECT count(*) FROM user_notification_rules WHERE contact_method_id=$2),
		(SELECT count(*) FROM user_verification_codes WHERE contact_method_id=$2)`, h.users[0], cm).Scan(&methods, &rules, &codes))
	require.Equal(t, 1, methods)
	require.Zero(t, rules)
	require.Zero(t, codes)
	for _, typ := range []string{"builtin-slack-channel", "builtin-slack-dm", "builtin-slack-usergroup"} {
		require.Nil(t, h.app.DestRegistry.Provider(typ))
	}
	for _, typ := range []string{"builtin-webhook", "builtin-smtp-email", "builtin-twilio-sms", "builtin-twilio-voice"} {
		require.NotNil(t, h.app.DestRegistry.Provider(typ))
	}
	require.NotContains(t, expflag.AllFlags(), expflag.Flag("signals"))
	for _, operation := range []string{
		`mutation {sendSignal(input:{serviceID:"unused",dest:{type:"builtin-webhook",args:{}}})}`,
		`{slackChannels{nodes{id}}}`,
		`{generateSlackAppManifest}`,
		`{destinationTypes(isDynamicAction:true){type}}`,
	} {
		payload, err := json.Marshal(map[string]string{"query": operation})
		require.NoError(t, err)
		status, _ := h.request(h.admin, http.MethodPost, "/api/graphql", "application/json", payload)
		require.Equal(t, http.StatusUnprocessableEntity, status)
	}
	status, _ := h.request(h.admin, http.MethodPost, "/api/v2/slack/message-action", "application/x-www-form-urlencoded", nil)
	require.GreaterOrEqual(t, status, 400)
	require.Equal(t, before, h.state(t))
}

func TestSlackSignalBrowserRetirement(t *testing.T) {
	h := newCalendarPolicyRuntime(t)
	ctx := permission.SystemContext(t.Context(), "SlackSignalBrowserFixture")
	var cfg config.Config
	cfg.Webhook.Enable = true
	require.NoError(t, h.app.configStoreSnapshot().SetConfig(ctx, cfg))
	token, err := h.app.AuthHandler.CreateSession(ctx, "browser-retirement-fixture", h.admin)
	require.NoError(t, err)
	session, err := token.Encode(h.app.SessionKeyring.Sign)
	require.NoError(t, err)
	input, err := json.Marshal(map[string]string{
		"url": h.app.URL(), "cookieName": auth.CookieName, "session": session, "scheduleID": h.schedules[0],
	})
	require.NoError(t, err)
	browser := exec.CommandContext(t.Context(), "node", "testdata/slack-signal-retirement-browser.ts")
	browser.Stdin = bytes.NewReader(input)
	output, err := browser.CombinedOutput()
	t.Log(string(output))
	require.NoError(t, err)
}
