package email

import (
	"fmt"
	"time"

	"github.com/matcornic/hermes"
	"github.com/target/goalert/config"
	"github.com/target/goalert/notification/nfymsg"
)

// PersonalKeyProfileURL opens the Profile of the user who signs in.
func PersonalKeyProfileURL(cfg config.Config) string {
	return expiryPublicLink(cfg, "/profile")
}

func personalKeyExpiryEmail(cfg config.Config, msg nfymsg.PersonalKeyExpiry) hermes.Email {
	return hermes.Email{Body: hermes.Body{
		Title: "Personal GraphQL API key expiry reminder",
		Intros: []string{
			fmt.Sprintf("Your Personal GraphQL API key expires at %s. This is your %d-day reminder.", msg.ExpiresAt.UTC().Format(time.RFC3339), msg.Stage),
		},
		Actions: []hermes.Action{{Button: hermes.Button{Text: "Open Personal API Keys in Profile", Link: PersonalKeyProfileURL(cfg)}}},
		Outros:  []string{"Create a separate replacement key, update your clients, and verify GraphQL access. Revoke the original key after verifying the replacement."},
	}}
}
