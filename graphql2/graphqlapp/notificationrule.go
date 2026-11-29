package graphqlapp

import (
	context "context"
	"database/sql"

	"github.com/google/uuid"

	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/user/contactmethod"
	"github.com/target/goalert/user/notificationrule"
	"github.com/target/goalert/validation/validate"
)

type UserNotificationRule App

func (a *App) UserNotificationRule() graphql2.UserNotificationRuleResolver {
	return (*UserNotificationRule)(a)
}

func (m *Mutation) CreateUserNotificationRule(ctx context.Context, input graphql2.CreateUserNotificationRuleInput) (*notificationrule.NotificationRule, error) {
	nr := &notificationrule.NotificationRule{
		DelayMinutes: input.DelayMinutes,
	}

	if input.UserID != nil {
		nr.UserID = *input.UserID
	}

	if input.ContactMethodID != nil {
		id, err := validate.ParseUUID("ContactMethodID", *input.ContactMethodID)
		if err != nil {
			return nil, err
		}
		nr.ContactMethodID = id
	}

	err := withProductAuditTx(ctx, m.DB, productaudit.NotificationRuleCreate, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		var err error
		nr, err = m.NRStore.CreateForAuditTx(ctx, tx, nr, func(identity notificationrule.CreateTarget) {
			target.existing(productaudit.Target{
				ParentID: identity.ContactMethodID, OwnerID: identity.OwnerID, OrganizationID: identity.OrganizationID,
			})
		})
		if err != nil {
			return err
		}
		target.Target, err = auditedUserTarget(ctx, tx, nr.UserID)
		if err != nil {
			return err
		}
		target.existingOwner()
		target.ID = uuid.MustParse(nr.ID)
		target.ParentID = nr.ContactMethodID
		return err
	})
	if err != nil {
		return nil, err
	}

	return nr, nil
}

func (nr *UserNotificationRule) ContactMethod(ctx context.Context, raw *notificationrule.NotificationRule) (*contactmethod.ContactMethod, error) {
	return (*App)(nr).FindOneCM(ctx, raw.ContactMethodID)
}
