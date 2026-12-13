package app

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSMTPRecipientConfig(t *testing.T) {
	require.Equal(t, 1, Defaults().SMTPMaxRecipients)
	// Stop at the next required setting without starting any services.
	t.Setenv("GOALERT_DB_URL", "")
	const key = "GOALERT_SMTP_MAX_RECIPIENTS"
	for _, tc := range []struct {
		value   string
		want    int
		problem string
	}{
		{"", 1, ""}, {"0", 1, ""}, {"3", 3, ""},
		{"-1", 0, "must not be negative"}, {"invalid", 0, "must be an integer"},
		{"-9223372036854775809", 0, "must be an integer"},
	} {
		t.Setenv(key, tc.value)
		cfg, err := getConfig(t.Context())
		if tc.problem != "" {
			require.ErrorContains(t, err, "smtp-max-recipients "+tc.problem)
			continue
		}
		require.ErrorIs(t, err, ErrDBRequired)
		require.Equal(t, tc.want, cfg.SMTPMaxRecipients)
	}

	// The bound flag takes precedence over the environment.
	t.Setenv(key, "2")
	flags := RootCmd.Flags()
	flag := flags.Lookup("smtp-max-recipients")
	original, changed := flag.Value.String(), flag.Changed
	t.Cleanup(func() {
		require.NoError(t, flag.Value.Set(original))
		flag.Changed = changed
	})
	require.NoError(t, flags.Set(flag.Name, "0"))
	cfg, err := getConfig(t.Context())
	require.ErrorIs(t, err, ErrDBRequired)
	require.Equal(t, 1, cfg.SMTPMaxRecipients)
	require.NoError(t, flags.Set(flag.Name, "4"))
	cfg, err = getConfig(t.Context())
	require.ErrorIs(t, err, ErrDBRequired)
	require.Equal(t, 4, cfg.SMTPMaxRecipients)
	require.NoError(t, flags.Set(flag.Name, "-2"))
	_, err = getConfig(t.Context())
	require.ErrorContains(t, err, "smtp-max-recipients must not be negative")
}

func TestNewAppRejectsNegativeSMTPRecipientLimit(t *testing.T) {
	cfg := Defaults()
	cfg.SMTPMaxRecipients = -1
	// Even an application without SMTP listeners validates before using the pool.
	a, err := NewApp(t.Context(), cfg, nil)
	require.Nil(t, a)
	require.ErrorContains(t, err, "smtp-max-recipients must not be negative")
}
