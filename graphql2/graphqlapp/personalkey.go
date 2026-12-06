package graphqlapp

import (
	"context"

	"github.com/google/uuid"
	"github.com/target/goalert/apikey/personal"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/validation/validate"
)

func personalKeyOutput(key personal.Key) graphql2.PersonalKey {
	out := graphql2.PersonalKey{
		ID: key.ID.String(), Name: key.Name, Status: graphql2.PersonalKeyStatus(key.Status),
		CreatedAt: key.CreatedAt, ExpiresAt: key.ExpiresAt,
		RemainingSeconds: key.RemainingSeconds,
		LastUsedAt:       key.LastUsedAt, RevokedAt: key.RevokedAt,
	}
	return out
}

func (q *Query) PersonalKeys(ctx context.Context) ([]graphql2.PersonalKey, error) {
	keys, err := personal.NewStore(q.DB).OwnKeys(ctx, nil)
	if err != nil {
		return nil, err
	}
	out := make([]graphql2.PersonalKey, len(keys))
	for i, key := range keys {
		out[i] = personalKeyOutput(key)
	}
	return out, nil
}

func (q *Query) PersonalKey(ctx context.Context, id string) (*graphql2.PersonalKey, error) {
	keyID, err := validate.ParseUUID("id", id)
	if err != nil {
		return nil, err
	}
	keys, err := personal.NewStore(q.DB).OwnKeys(ctx, &keyID)
	if err != nil {
		return nil, err
	}
	out := personalKeyOutput(keys[0])
	return &out, nil
}

func (q *Query) MemberPersonalKeys(ctx context.Context, userID string) ([]graphql2.MemberPersonalKey, error) {
	owner, err := validate.ParseUUID("userID", userID)
	if err != nil {
		return nil, err
	}
	keys, err := personal.NewStore(q.DB).MemberKeys(ctx, owner)
	if err != nil {
		return nil, err
	}
	out := make([]graphql2.MemberPersonalKey, len(keys))
	for i, key := range keys {
		out[i] = graphql2.MemberPersonalKey{
			ID: key.ID.String(), Status: graphql2.PersonalKeyStatus(key.Status),
			CreatedAt: key.CreatedAt, ExpiresAt: key.ExpiresAt,
		}
	}
	return out, nil
}

func (m *Mutation) CreatePersonalKey(ctx context.Context, name string, days *int) (*graphql2.PersonalKeyReceipt, error) {
	key, token, err := personal.NewStore(m.DB).Create(ctx, name, days)
	if err != nil {
		return nil, err
	}
	out := personalKeyOutput(key)
	return &graphql2.PersonalKeyReceipt{Key: &out, Token: token}, nil
}

func (m *Mutation) RevokePersonalKey(ctx context.Context, id string, userID *string) (bool, error) {
	ec, err := executioncontext.CheckBusinessAuthority(ctx)
	if err != nil {
		return false, err
	}
	o := executioncontext.RepresentedUserID(ec)
	if userID != nil {
		o, err = validate.ParseUUID("userID", *userID)
		if err != nil {
			return false, err
		}
	}
	key, err := validate.ParseUUID("id", id)
	if err != nil {
		return false, err
	}
	if key == uuid.Nil || o == uuid.Nil {
		return false, validate.UUID("id", "")
	}
	err = personal.NewStore(m.DB).Revoke(ctx, key, o)
	return err == nil, err
}
