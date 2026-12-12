package engine

import (
	"context"
	stderrors "errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/pkg/errors"
	"github.com/target/goalert/alert/alertlog"
	"github.com/target/goalert/config"
	"github.com/target/goalert/engine/message"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/twilio"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/util/log"
)

func (p *Engine) sendMessage(ctx context.Context, msg *message.Message) (*notification.SendResult, error) {
	ctx = log.WithField(ctx, "CallbackID", msg.ID)
	responsive := responsiveAlert(msg)
	if !responsive {
		if result, err := p.guardAlertRecipient(ctx, msg); result != nil || err != nil {
			return result, err
		}
	}

	if msg.DestID.IsUserCM() {
		ctx = permission.UserSourceContext(ctx, msg.UserID, permission.RoleUser, &permission.SourceInfo{
			Type: permission.SourceTypeContactMethod,
			ID:   msg.DestID.String(),
		})
	} else {
		ctx = permission.SystemContext(ctx, "SendMessage")
		ctx = permission.SourceContext(ctx, &permission.SourceInfo{
			Type: permission.SourceTypeNotificationChannel,
			ID:   msg.DestID.String(),
		})
	}

	var notifMsg notification.Message
	switch msg.Type {
	case notification.MessageTypeAlertBundle:
		if responsive {
			break
		}
		name, count, err := p.a.ServiceInfo(ctx, msg.ServiceID)
		if err != nil {
			return nil, errors.Wrap(err, "lookup service info")
		}
		if count == 0 {
			// already acked/closed, don't send bundled notification
			return &notification.SendResult{
				ID: msg.ID,
				Status: notification.Status{
					Details: "alerts acked/closed before message sent",
					State:   notification.StateFailedPerm,
				},
			}, nil
		}
		notifMsg = notification.AlertBundle{
			Base:        msg.Base(),
			ServiceID:   msg.ServiceID,
			ServiceName: name,
			Count:       count,
		}
	case notification.MessageTypeAlert:
		alert, err := p.alertNotification(ctx, msg, msg.AlertID, msg.ServiceID)
		if err != nil {
			return nil, err
		}
		notifMsg = alert
	case notification.MessageTypeAlertStatus:
		e, err := p.cfg.AlertLogStore.FindOne(ctx, msg.AlertLogID)
		if err != nil {
			return nil, errors.Wrap(err, "lookup alert log entry")
		}
		a, err := p.cfg.AlertStore.FindOne(ctx, msg.AlertID)
		if err != nil {
			return nil, fmt.Errorf("lookup original alert: %w", err)
		}
		stat, err := p.cfg.NotificationStore.OriginalMessageStatus(ctx, msg.AlertID, msg.DestID)
		if err != nil {
			return nil, fmt.Errorf("lookup original message: %w", err)
		}
		if stat == nil {
			if msg.DestID.NCID.Valid {
				return &notification.SendResult{ID: msg.ID, Status: notification.Status{
					State: notification.StateFailedPerm, Details: "notification_recipient_invalid",
				}}, nil
			}
			return nil, missingOriginalNotificationError(msg)
		}
		name, _, err := p.a.ServiceInfo(ctx, a.ServiceID)
		if err != nil {
			return nil, errors.Wrap(err, "lookup service info")
		}
		meta, err := p.a.Metadata(ctx, p.b.db, msg.AlertID)
		if err != nil {
			return nil, errors.Wrap(err, "lookup alert metadata")
		}

		var status notification.AlertState
		switch e.Type() {
		case alertlog.TypeAcknowledged:
			status = notification.AlertStateAcknowledged
		case alertlog.TypeEscalated:
			status = notification.AlertStateUnacknowledged
		case alertlog.TypeClosed:
			status = notification.AlertStateClosed
		}

		notifMsg = notification.AlertStatus{
			Base:           msg.Base(),
			AlertID:        e.AlertID(),
			ServiceID:      a.ServiceID,
			LogEntry:       e.String(ctx),
			Summary:        a.Summary,
			Details:        a.Details,
			NewAlertState:  status,
			OriginalStatus: *stat,
			ServiceName:    name,
			Meta:           meta,
		}
	case notification.MessageTypeTest:
		notifMsg = notification.Test{
			Base: msg.Base(),
		}
	case notification.MessageTypeVerification:
		code, err := p.cfg.NotificationStore.Code(ctx, msg.VerifyID)
		if err != nil {
			return nil, errors.Wrap(err, "lookup verification code")
		}
		notifMsg = notification.Verification{
			Base: msg.Base(),
			Code: fmt.Sprintf("%06d", code),
		}
	case notification.MessageTypeScheduleOnCallUsers:
		users, err := p.cfg.OnCallStore.OnCallUsersBySchedule(ctx, msg.ScheduleID)
		if err != nil {
			return nil, errors.Wrap(err, "lookup on call users by schedule")
		}
		sched, err := p.cfg.ScheduleStore.FindOne(ctx, msg.ScheduleID, nil)
		if err != nil {
			return nil, errors.Wrap(err, "lookup schedule by id")
		}

		var onCallUsers []notification.User
		for _, u := range users {
			onCallUsers = append(onCallUsers, notification.User{
				Name: u.Name,
				ID:   u.ID,
				URL:  p.cfg.ConfigSource.Config().CallbackURL("/users/" + u.ID),
			})
		}

		notifMsg = notification.ScheduleOnCallUsers{
			Base:         msg.Base(),
			ScheduleName: sched.Name,
			ScheduleURL:  p.cfg.ConfigSource.Config().CallbackURL("/schedules/" + msg.ScheduleID),
			ScheduleID:   msg.ScheduleID,
			Users:        onCallUsers,
		}
	default:
		log.Log(ctx, errors.New("SEND NOT IMPLEMENTED FOR MESSAGE TYPE "+string(msg.Type)))
		return &notification.SendResult{ID: msg.ID, Status: notification.Status{State: notification.StateFailedPerm}}, nil
	}

	var delivery alertDelivery
	if responsive {
		var err error
		delivery, err = p.prepareAlertDelivery(ctx, msg)
		if stderrors.Is(err, notification.ErrResponseUnavailable) {
			canSend, err := p.allowLateMultiAck(ctx, msg)
			if err != nil {
				return nil, err
			}
			if !canSend {
				return &notification.SendResult{ID: msg.ID, Status: notification.Status{
					State: notification.StateFailedPerm, Details: "notification_recipient_invalid",
				}}, nil
			}
			if result, err := p.guardAlertRecipient(ctx, msg); result != nil || err != nil {
				return result, err
			}
		} else if err != nil {
			return nil, recipientAuthorityError{cause: err}
		}
		if msg.Type == notification.MessageTypeAlertBundle {
			if delivery.isBundle {
				notifMsg = notification.AlertBundle{Base: msg.Base(), Count: delivery.count}
			} else {
				alert, err := p.alertNotification(ctx, msg, int(delivery.single.alertID), delivery.single.service.String())
				if err != nil {
					return nil, err
				}
				notifMsg = alert
			}
		}
		ctx = notification.AlertDeliveryContext(ctx, delivery.AlertDelivery)
	}

	meta := alertlog.NotificationMetaData{
		MessageID: msg.ID,
	}

	res, err := p.cfg.NotificationManager.SendMessage(ctx, notifMsg)
	if err != nil {
		return nil, err
	}

	if delivery.AttemptID != uuid.Nil {
		cfg := config.FromContext(ctx)
		if res.ProviderMessageID.ExternalID != "" && res.SrcValue != "" {
			err = p.ConfirmDelivery(ctx, notification.DeliveryReceipt{
				Provider: msg.Dest.Type, Account: cfg.Twilio.AccountSID,
				Recipient: msg.Dest.Args[twilio.FieldPhoneNumber], Route: strings.TrimPrefix(res.SrcValue, "rcs:"),
				AttemptID: delivery.AttemptID, ExternalID: res.ProviderMessageID.ExternalID, Accepted: res.State.IsOK(),
			})
			if err != nil {
				// Provider I/O has completed; let its signed status callback
				// reconcile an ambiguous or late receipt. Never resend here.
				log.Log(ctx, errors.Wrap(err, "record notification delivery receipt"))
			}
		}
	} else {
		switch msg.Type {
		case notification.MessageTypeAlert:
			p.cfg.AlertLogStore.MustLog(ctx, msg.AlertID, alertlog.TypeNotificationSent, meta)
		case notification.MessageTypeAlertBundle:
			err = p.cfg.AlertLogStore.LogServiceTx(ctx, nil, msg.ServiceID, alertlog.TypeNotificationSent, meta)
			if err != nil {
				log.Log(ctx, errors.Wrap(err, "append alert log"))
			}
		}
	}

	if alert, ok := notifMsg.(notification.Alert); ok && alert.OriginalStatus == nil && res.State.IsOK() {
		_, err = p.b.trackStatus.ExecContext(ctx, msg.DestID.NCID, msg.DestID.CMID, alert.AlertID)
		if err != nil {
			// non-fatal, but log because it means status updates will not work for that alert/dest.
			log.Log(ctx, trackStatusUpdateError(msg, alert.AlertID, err))
		}
	}

	return res, nil
}

func (p *Engine) alertNotification(ctx context.Context, msg *message.Message, alertID int, serviceID string) (notification.Alert, error) {
	name, _, err := p.a.ServiceInfo(ctx, serviceID)
	if err != nil {
		return notification.Alert{}, errors.Wrap(err, "lookup service info")
	}
	a, err := p.a.FindOne(ctx, alertID)
	if err != nil {
		return notification.Alert{}, errors.Wrap(err, "lookup alert")
	}
	stat, err := p.cfg.NotificationStore.OriginalMessageStatus(ctx, alertID, msg.DestID)
	if err != nil {
		return notification.Alert{}, fmt.Errorf("lookup original message: %w", err)
	}
	if stat != nil && stat.ID == msg.ID {
		stat = nil
	}
	meta, err := p.a.Metadata(ctx, p.b.db, alertID)
	if err != nil {
		return notification.Alert{}, errors.Wrap(err, "lookup alert metadata")
	}
	return notification.Alert{
		Base:           msg.Base(),
		AlertID:        alertID,
		Summary:        a.Summary,
		Details:        a.Details,
		ServiceID:      a.ServiceID,
		ServiceName:    name,
		Meta:           meta,
		OriginalStatus: stat,
	}, nil
}

func safeDestinationReference(msg *message.Message) string {
	if id := msg.DestID.String(); id != "" {
		return id
	}
	return msg.Dest.Type
}

func missingOriginalNotificationError(msg *message.Message) error {
	return fmt.Errorf("could not find original notification for alert %d to %s", msg.AlertID, safeDestinationReference(msg))
}

func trackStatusUpdateError(msg *message.Message, alertID int, err error) error {
	return fmt.Errorf("track status updates for alert #%d for %s: %w", alertID, safeDestinationReference(msg), err)
}
