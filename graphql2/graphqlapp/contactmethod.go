package graphqlapp

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"
	"github.com/target/goalert/config"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/twilio"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/user/contactmethod"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"
)

type (
	ContactMethod App
)

func (a *App) UserContactMethod() graphql2.UserContactMethodResolver {
	return (*ContactMethod)(a)
}

func (a *ContactMethod) Type(ctx context.Context, obj *contactmethod.ContactMethod) (*graphql2.ContactMethodType, error) {
	cmType, _ := CompatDestToCMTypeVal(obj.Dest)
	return &cmType, nil
}

func (a *ContactMethod) Value(ctx context.Context, obj *contactmethod.ContactMethod) (string, error) {
	_, cmVal := CompatDestToCMTypeVal(obj.Dest)
	return cmVal, nil
}

func (a *ContactMethod) StatusUpdates(ctx context.Context, obj *contactmethod.ContactMethod) (graphql2.StatusUpdateState, error) {
	if retiredSlackName(obj.Dest.Type) != "" {
		return graphql2.StatusUpdateStateDisabledForced, nil
	}
	info, err := a.DestReg.TypeInfo(ctx, obj.Dest.Type)
	if err != nil {
		return "", err
	}

	if !info.SupportsStatusUpdates {
		return graphql2.StatusUpdateStateDisabledForced, nil
	}

	if info.StatusUpdatesRequired {
		return graphql2.StatusUpdateStateEnabledForced, nil
	}

	if obj.StatusUpdates {
		return graphql2.StatusUpdateStateEnabled, nil
	}

	return graphql2.StatusUpdateStateDisabled, nil
}

func (a *ContactMethod) FormattedValue(ctx context.Context, obj *contactmethod.ContactMethod) (string, error) {
	if !obj.RawVisible(ctx) {
		return "Private contact method", nil
	}
	info, err := (*App)(a).destinationDisplayInfo(ctx, obj.Dest)
	if err != nil {
		return "", err
	}
	return info.Text, nil
}

func (a *ContactMethod) LastTestMessageState(ctx context.Context, obj *contactmethod.ContactMethod) (*graphql2.NotificationState, error) {
	t := obj.LastTestVerifyAt()
	if t.IsZero() {
		return nil, nil
	}

	status, _, err := a.NotificationStore.LastMessageStatus(ctx, notification.MessageTypeTest, obj.ID.String(), t)
	if err != nil {
		return nil, err
	}
	if status == nil {
		return nil, nil
	}

	cfg := config.FromContext(ctx)
	if obj.Dest.Type == twilio.DestTypeTwilioSMS && cfg.Twilio.RCSSenderID != "" && status.SrcValue == cfg.Twilio.RCSSenderID {
		// TODO: remove this when we have a better way to get the sender name
		status.SrcValue = cfg.ApplicationName()
	}

	return notificationStateFromSendResult(status.Status, status.SrcValue), nil
}

func (a *ContactMethod) LastVerifyMessageState(ctx context.Context, obj *contactmethod.ContactMethod) (*graphql2.NotificationState, error) {
	t := obj.LastTestVerifyAt()
	if t.IsZero() {
		return nil, nil
	}

	status, _, err := a.NotificationStore.LastMessageStatus(ctx, notification.MessageTypeVerification, obj.ID.String(), t)
	if err != nil {
		return nil, err
	}
	if status == nil {
		return nil, nil
	}

	cfg := config.FromContext(ctx)
	if obj.Dest.Type == twilio.DestTypeTwilioSMS && cfg.Twilio.RCSSenderID != "" && status.SrcValue == cfg.Twilio.RCSSenderID {
		// TODO: remove this when we have a better way to get the sender name
		status.SrcValue = cfg.ApplicationName()
	}

	return notificationStateFromSendResult(status.Status, status.SrcValue), nil
}

func (q *Query) UserContactMethod(ctx context.Context, idStr string) (*contactmethod.ContactMethod, error) {
	id, err := validate.ParseUUID("ID", idStr)
	if err != nil {
		return nil, err
	}
	return (*App)(q).FindOneCM(ctx, id)
}

func (m *Mutation) CreateUserContactMethod(ctx context.Context, input graphql2.CreateUserContactMethodInput) (*contactmethod.ContactMethod, error) {
	home, pa, err := userProfileScope(ctx)
	if err != nil {
		return nil, err
	}
	if home != nil && !pa && input.UserID != permission.UserID(ctx) {
		return nil, permission.NewAccessDenied("Contact Method target authority is required")
	}

	cm := &contactmethod.ContactMethod{
		Name:          input.Name,
		UserID:        input.UserID,
		Disabled:      true,
		StatusUpdates: input.EnableStatusUpdates != nil && *input.EnableStatusUpdates,
		Private:       input.Private != nil && *input.Private,
	}

	if input.Dest != nil {
		if err := (*App)(m).ValidateDestination(ctx, "input.dest", input.Dest); err != nil {
			return nil, err
		}
		cm.Dest = *input.Dest
	} else if input.Type != nil && input.Value != nil {
		var err error
		cm.Dest, err = CompatCMTypeValToDest(*input.Type, *input.Value)
		if err != nil {
			return nil, err
		}
	} else {
		return nil, validation.NewFieldError("input", "must provide either dest or type/value")
	}

	err = withProductAuditTx(ctx, m.DB, productaudit.ContactMethodCreate, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		org, err := contactMethodTargetOrganization(ctx, tx, input.UserID, home, pa)
		if err != nil {
			return err
		}
		if org != nil {
			target.failure.OwnerID = uuid.MustParse(input.UserID)
			target.failure.OrganizationID = *org
		}
		cm, err = m.CMStore.Create(ctx, tx, cm, org)
		if err != nil {
			return err
		}

		target.Target, err = auditedCMTarget(ctx, tx, cm.ID, cm.UserID, org)
		if err != nil {
			return err
		}
		target.existingOwner()
		target.Fields = auditFieldMask(input.Private != nil, input.EnableStatusUpdates != nil)
		if input.NewUserNotificationRule != nil {
			input.NewUserNotificationRule.UserID = &input.UserID
			str := cm.ID.String()
			input.NewUserNotificationRule.ContactMethodID = &str

			_, err = m.CreateUserNotificationRule(ctx, *input.NewUserNotificationRule)
			if err != nil {
				return validation.AddPrefix("newUserNotificationRule.", err)
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}

	return cm, nil
}

func (m *Mutation) UpdateUserContactMethod(ctx context.Context, input graphql2.UpdateUserContactMethodInput) (bool, error) {
	home, pa, err := userProfileScope(ctx)
	if err != nil {
		return false, err
	}

	if input.Value != nil {
		return false, validation.NewFieldError("input.value", "cannot update value")
	}

	err = withProductAuditTx(ctx, m.DB, productaudit.ContactMethodUpdate, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		id, err := validate.ParseUUID("ID", input.ID)
		if err != nil {
			return err
		}
		org := home
		if home != nil {
			var owner string
			// Authorize before locking or reading a non-owner's raw destination.
			err := tx.QueryRowContext(ctx, `SELECT user_id FROM user_contact_methods
				WHERE id=$1 AND ($2 OR user_id=$3) FOR UPDATE`,
				id, pa, permission.UserID(ctx)).Scan(&owner)
			if errors.Is(err, sql.ErrNoRows) {
				return validation.NewFieldError("id", "contact method not found")
			}
			if err != nil {
				return err
			}
			org, err = contactMethodTargetOrganization(ctx, tx, owner, home, pa)
			if err != nil {
				return err
			}
			if owner != permission.UserID(ctx) && (input.Private != nil ||
				(*org != *home && input.EnableStatusUpdates != nil)) {
				return permission.NewAccessDenied("Contact Method field authority is required")
			}
		}
		cm, err := m.CMStore.FindOneForUpdate(ctx, tx, id, org)
		if errors.Is(err, sql.ErrNoRows) {
			return validation.NewFieldError("id", "contact method not found")
		}
		if err != nil {
			return err
		}
		if org == nil || !pa {
			if err := permission.LimitCheckAny(ctx, permission.Admin, permission.MatchUser(cm.UserID)); err != nil {
				return err
			}
		}
		identity, err := auditedCMTarget(ctx, tx, cm.ID, cm.UserID, org)
		if err != nil {
			return err
		}
		target.existing(identity)
		target.Fields = auditFieldMask(input.Name != nil, input.Private != nil, input.EnableStatusUpdates != nil)
		if input.Name != nil {
			err := validate.IDName("input.name", *input.Name)
			if err != nil {
				addInputError(ctx, err)
				return errAlreadySet
			}
			cm.Name = *input.Name
		}
		var directoryWithdrawn bool
		if input.Private != nil {
			if *input.Private && !cm.Private {
				if err := tx.QueryRowContext(ctx, "SELECT directory_purpose IS NOT NULL FROM user_contact_methods WHERE id=$1", cm.ID).Scan(&directoryWithdrawn); err != nil {
					return err
				}
			}
			cm.Private = *input.Private
		}

		if input.EnableStatusUpdates != nil {
			cm.StatusUpdates = *input.EnableStatusUpdates
		}

		if err := m.CMStore.Update(ctx, tx, cm, org); err != nil {
			return err
		}
		if directoryWithdrawn {
			return productaudit.Committed(ctx, tx, productaudit.DirectoryContactPrivate, productaudit.CorrelationFor(ctx), identity)
		}
		return nil
	})
	return err == nil, err
}

func (m *Mutation) SendContactMethodVerification(ctx context.Context, input graphql2.SendContactMethodVerificationInput) (bool, error) {
	id, err := validate.ParseUUID("ContactMethodID", input.ContactMethodID)
	if err != nil {
		return false, err
	}
	cm, err := (*App)(m).FindOneCM(ctx, id)
	if err != nil {
		return false, err
	}
	if cm == nil {
		return false, validation.NewGenericError("contact method not found")
	}
	err = m.auditContactMethodOperation(ctx, id, productaudit.ContactMethodSendVerification, func(ctx context.Context, tx *sql.Tx) error {
		return m.NotificationStore.SendContactMethodVerificationTx(ctx, tx, id.String())
	})
	return err == nil, err
}

func (m *Mutation) VerifyContactMethod(ctx context.Context, input graphql2.VerifyContactMethodInput) (bool, error) {
	id, err := validate.ParseUUID("ContactMethodID", input.ContactMethodID)
	if err != nil {
		return false, err
	}
	cm, err := (*App)(m).FindOneCM(ctx, id)
	if err != nil {
		return false, err
	}
	if cm == nil {
		return false, validation.NewGenericError("contact method not found")
	}

	err = m.auditContactMethodOperation(ctx, id, productaudit.ContactMethodVerify, func(ctx context.Context, tx *sql.Tx) error {
		if err := validate.Range("Code", input.Code, 100000, 999999); err != nil {
			return validation.NewFieldError("Code", "must be 6 digits")
		}
		return m.NotificationStore.VerifyContactMethodTx(ctx, tx, id.String(), input.Code)
	})
	return err == nil, err
}
