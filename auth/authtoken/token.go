package authtoken

import (
	"encoding/base64"
	"time"

	"github.com/google/uuid"
)

var b64Encoding = base64.URLEncoding.WithPadding(base64.NoPadding)

// Token represents an authentication token.
type Token struct {
	Version   int
	Type      Type
	ID        uuid.UUID
	CreatedAt time.Time
	// SessionSecret is used only by version 4 Human Session tokens.
	SessionSecret [32]byte
}
