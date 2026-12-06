package expiryrecipient

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPolicy(t *testing.T) {
	p, err := NewPolicy([]string{"example.com", "*.Example.COM.cn"})
	require.NoError(t, err)
	for _, address := range []string{"Team@example.COM", "Ops+tag@dev.infra.example.com.cn"} {
		require.True(t, p.Allows(address))
	}
	for _, address := range []string{"team@example.com.cn", "team@notexample.com.cn", "team@x.example.com.cn.other.test", "team@unapproved.test",
		"Name <team@example.com>", "team@example.com,other@example.com", "team@example.com\r\nBcc: other@example.com", "team@x..example.com.cn",
		"team@-x.example.com.cn", "team..ops@example.com"} {
		require.False(t, p.Allows(address))
	}
	for _, rule := range []string{"*", "ex*ample.com", "*.*.example.com", "example.com.", " example.com", ".*"} {
		_, err := NewPolicy([]string{rule})
		require.ErrorIs(t, err, ErrDomains)
	}
	require.False(t, Policy{}.Allows("team@example.com"))
	result, err := p.Replace(nil, []string{"Team+tag@Example.Com", "Team+tag@example.com", "team+tag@example.com"})
	require.NoError(t, err)
	require.Equal(t, []string{"Team+tag@example.com", "team+tag@example.com"}, result)
	stale, err := (Policy{}).Replace(result, result)
	require.NoError(t, err)
	require.Equal(t, result, stale)
	_, err = (Policy{}).Replace(result, []string{"new@example.com"})
	require.ErrorIs(t, err, ErrDomainDenied)
}
