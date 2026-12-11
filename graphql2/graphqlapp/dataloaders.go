package graphqlapp

import (
	context "context"
	"database/sql"
	"time"

	"github.com/google/uuid"
	"github.com/target/goalert/alert"
	"github.com/target/goalert/alert/alertmetrics"
	"github.com/target/goalert/assignment"
	"github.com/target/goalert/dataloader"
	"github.com/target/goalert/escalation"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/heartbeat"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notificationchannel"
	"github.com/target/goalert/schedule"
	"github.com/target/goalert/schedule/rotation"
	"github.com/target/goalert/service"
	"github.com/target/goalert/user"
	"github.com/target/goalert/user/contactmethod"
	"github.com/target/goalert/util/sqlutil"

	"github.com/pkg/errors"
)

type dataLoaderKey int

const requestLoadersKey = dataLoaderKey(1)

// loaders contains all the dataloader instances for a single request.
// These are used to batch database queries and prevent N+1 problems in GraphQL resolvers.
type loaders struct {
	Alert                     *dataloader.Loader[int, alert.Alert]
	AlertState                *dataloader.Loader[int, alert.State]
	EP                        *dataloader.Loader[string, escalation.Policy]
	Rotation                  *dataloader.Loader[string, rotation.Rotation]
	Schedule                  *dataloader.Loader[string, schedule.Schedule]
	Service                   *dataloader.Loader[string, service.Service]
	User                      *dataloader.Loader[string, user.User]
	CM                        *dataloader.Loader[string, contactmethod.ContactMethod]
	Heartbeat                 *dataloader.Loader[string, heartbeat.Monitor]
	NotificationMessageStatus *dataloader.Loader[string, notification.SendResult]
	NC                        *dataloader.Loader[string, notificationchannel.Channel]
	AlertMetrics              *dataloader.Loader[int, alertmetrics.Metric]
	AlertFeedback             *dataloader.Loader[int, alert.Feedback]
	AlertMetadata             *dataloader.Loader[int, alert.MetadataAlertID]
	AlertsByStatus            *dataloader.AggFetcher[uuid.UUID, gadb.ServiceAlertCountsRow]
	AlertStats                *dataloader.AggFetcherParam[uuid.UUID, AlertStatsParam, gadb.ServiceAlertStatsRow]
}

type AlertStatsParam struct {
	Stride    sqlutil.Interval
	Origin    time.Time
	StartTime time.Time
	EndTime   time.Time
}

// registerLoaders creates and registers all dataloaders for the request context.
// Each loader is configured with appropriate batch settings and ID extraction functions.
func (a *App) registerLoaders(ctx context.Context) context.Context {
	ctx = context.WithValue(ctx, requestLoadersKey, &loaders{
		Alert: dataloader.NewStoreLoader(ctx, func(ctx context.Context, ids []int) ([]alert.Alert, error) {
			organizationID, global, err := alertBatchScope(ctx)
			if err != nil {
				return nil, err
			}
			if global {
				return a.AlertStore.FindManyGlobal(ctx, ids)
			}
			return a.AlertStore.FindManyScoped(ctx, ids, organizationID)
		}, func(a alert.Alert) int { return a.ID }),
		AlertState: dataloader.NewStoreLoader(ctx, a.AlertStore.State, func(s alert.State) int { return s.ID }),
		EP: dataloader.NewStoreLoader(ctx, func(ctx context.Context, ids []string) ([]escalation.Policy, error) {
			return loadScopedRoots(ctx, a, assignment.TargetTypeEscalationPolicy, ids, a.PolicyStore.FindManyPolicies)
		}, func(p escalation.Policy) string { return p.ID }),
		Rotation: dataloader.NewStoreLoader(ctx, func(ctx context.Context, ids []string) ([]rotation.Rotation, error) {
			return loadScopedRoots(ctx, a, assignment.TargetTypeRotation, ids, a.RotationStore.FindMany)
		}, func(r rotation.Rotation) string { return r.ID }),
		Schedule: dataloader.NewStoreLoader(ctx, func(ctx context.Context, ids []string) ([]schedule.Schedule, error) {
			return loadScopedRoots(ctx, a, assignment.TargetTypeSchedule, ids, a.ScheduleStore.FindMany)
		}, func(s schedule.Schedule) string { return s.ID }),
		Service: dataloader.NewStoreLoader(ctx, func(ctx context.Context, ids []string) ([]service.Service, error) {
			return loadScopedRoots(ctx, a, assignment.TargetTypeService, ids, a.ServiceStore.FindMany)
		}, func(s service.Service) string { return s.ID }),
		User: dataloader.NewStoreLoader(ctx, a.findManyUserProfiles, func(u user.User) string { return u.ID }),
		CM: dataloader.NewStoreLoaderWithDB(ctx, a.DB, func(ctx context.Context, db gadb.DBTX, ids []string) ([]contactmethod.ContactMethod, error) {
			org, err := rootStoreOrganizationID(ctx)
			if err != nil {
				return nil, err
			}
			return a.CMStore.FindMany(ctx, db, ids, org)
		}, func(cm contactmethod.ContactMethod) string { return cm.ID.String() }),
		Heartbeat:                 dataloader.NewStoreLoader(ctx, a.HeartbeatStore.FindMany, func(hb heartbeat.Monitor) string { return hb.ID }),
		NotificationMessageStatus: dataloader.NewStoreLoader(ctx, a.NotificationStore.FindManyMessageStatuses, func(n notification.SendResult) string { return n.ID }),
		NC:                        dataloader.NewStoreLoader(ctx, a.NCStore.FindMany, func(nc notificationchannel.Channel) string { return nc.ID.String() }),
		AlertMetrics:              dataloader.NewStoreLoader(ctx, a.AlertMetricsStore.FindMetrics, func(m alertmetrics.Metric) int { return m.ID }),
		AlertFeedback:             dataloader.NewStoreLoader(ctx, a.AlertStore.Feedback, func(f alert.Feedback) int { return f.ID }),
		AlertMetadata: dataloader.NewStoreLoader(ctx, func(ctx context.Context, i []int) ([]alert.MetadataAlertID, error) {
			return a.AlertStore.FindManyMetadata(ctx, a.DB, i)
		}, func(md alert.MetadataAlertID) int { return int(md.ID) }),
		AlertsByStatus: dataloader.NewStoreLoaderAgg(ctx, gadb.New(a.DB).ServiceAlertCounts, func(r gadb.ServiceAlertCountsRow) uuid.UUID { return r.ServiceID.UUID }),

		AlertStats: dataloader.NewStoreLoaderAggParam(ctx, func(ctx context.Context, param AlertStatsParam, ids []uuid.UUID) ([]gadb.ServiceAlertStatsRow, error) {
			return gadb.New(a.DB).ServiceAlertStats(ctx, gadb.ServiceAlertStatsParams{
				Stride:     param.Stride,
				Origin:     param.Origin,
				StartTime:  param.StartTime,
				EndTime:    param.EndTime,
				ServiceIds: ids,
			})
		}, func(r gadb.ServiceAlertStatsRow) uuid.UUID { return r.ServiceID }),
	})
	return ctx
}

// loadersFrom extracts the loaders struct from the request context.
// Returns an empty loaders struct if none are found.
func loadersFrom(ctx context.Context) loaders {
	loader, ok := ctx.Value(requestLoadersKey).(*loaders)
	if !ok {
		return loaders{}
	}
	if loader == nil {
		return loaders{}
	}

	return *loader
}

// closeLoaders closes all dataloaders in the request context to prevent goroutine leaks.
// This should be called when the request is complete.
func (a *App) closeLoaders(ctx context.Context) {
	loader := loadersFrom(ctx)

	if loader.Alert != nil {
		loader.Alert.Close()
	}
	if loader.AlertState != nil {
		loader.AlertState.Close()
	}
	if loader.EP != nil {
		loader.EP.Close()
	}
	if loader.Rotation != nil {
		loader.Rotation.Close()
	}
	if loader.Schedule != nil {
		loader.Schedule.Close()
	}
	if loader.Service != nil {
		loader.Service.Close()
	}
	if loader.User != nil {
		loader.User.Close()
	}
	if loader.CM != nil {
		loader.CM.Close()
	}
	if loader.Heartbeat != nil {
		loader.Heartbeat.Close()
	}
	if loader.NotificationMessageStatus != nil {
		loader.NotificationMessageStatus.Close()
	}
	if loader.NC != nil {
		loader.NC.Close()
	}
	if loader.AlertMetrics != nil {
		loader.AlertMetrics.Close()
	}
	if loader.AlertFeedback != nil {
		loader.AlertFeedback.Close()
	}
	if loader.AlertMetadata != nil {
		loader.AlertMetadata.Close()
	}
	if loader.AlertsByStatus != nil {
		loader.AlertsByStatus.Close()
	}
	if loader.AlertStats != nil {
		loader.AlertStats.Close()
	}
}

func (a *App) FindAlertStats(ctx context.Context, params AlertStatsParam, serviceID uuid.UUID) ([]gadb.ServiceAlertStatsRow, error) {
	if err := a.authorizeAlertService(ctx, serviceID); err != nil {
		return nil, err
	}

	loader := loadersFrom(ctx).AlertStats
	if loader == nil {
		return gadb.New(a.DB).ServiceAlertStats(ctx, gadb.ServiceAlertStatsParams{
			Stride:     params.Stride,
			Origin:     params.Origin,
			StartTime:  params.StartTime,
			EndTime:    params.EndTime,
			ServiceIds: []uuid.UUID{serviceID},
		})
	}

	return loader.FetchAggregateParam(ctx, serviceID, params)
}

func (app *App) FindAlertCountByStatus(ctx context.Context, serviceID uuid.UUID) ([]gadb.ServiceAlertCountsRow, error) {
	if err := app.authorizeAlertService(ctx, serviceID); err != nil {
		return nil, err
	}

	loader := loadersFrom(ctx).AlertsByStatus
	if loader == nil {
		return gadb.New(app.DB).ServiceAlertCounts(ctx, []uuid.UUID{serviceID})
	}

	return loader.FetchAggregate(ctx, serviceID)
}

func (app *App) FindOneAlertMetadata(ctx context.Context, id int) (map[string]string, error) {
	if err := app.authorizeAlert(ctx, id); err != nil {
		return nil, err
	}

	loader := loadersFrom(ctx).AlertMetadata
	if loader == nil {
		return app.AlertStore.Metadata(ctx, app.DB, id)
	}

	md, err := loader.FetchOne(ctx, id)
	if err != nil {
		return nil, err
	}
	if md == nil {
		return map[string]string{}, nil
	}

	return md.Meta, nil
}

func (app *App) FindOneNotificationMessageStatus(ctx context.Context, id string) (*notification.SendResult, error) {
	loader := loadersFrom(ctx).NotificationMessageStatus
	if loader == nil {
		ms, err := app.NotificationStore.FindManyMessageStatuses(ctx, []string{id})
		if err != nil {
			return nil, err
		}
		if len(ms) == 0 {
			return nil, nil
		}
		return &ms[0], nil
	}

	return loader.FetchOne(ctx, id)
}

func (app *App) FindOneAlertFeedback(ctx context.Context, id int) (*alert.Feedback, error) {
	if err := app.authorizeAlert(ctx, id); err != nil {
		return nil, err
	}

	loader := loadersFrom(ctx).AlertFeedback
	if loader == nil {
		feedback, err := app.AlertStore.Feedback(ctx, []int{id})
		if err != nil {
			return nil, err
		}
		if len(feedback) == 0 {
			return nil, nil
		}
		return &feedback[0], nil
	}

	return loader.FetchOne(ctx, id)
}

func (app *App) FindOneRotation(ctx context.Context, id string) (*rotation.Rotation, error) {
	loader := loadersFrom(ctx).Rotation
	if loader == nil {
		organizationID, err := app.rootReadScope(ctx, assignment.TargetTypeRotation, id)
		if err != nil {
			return nil, err
		}
		return app.RotationStore.FindRotation(ctx, id, organizationID)
	}

	return loader.FetchOne(ctx, id)
}

func (app *App) FindOneSchedule(ctx context.Context, id string) (*schedule.Schedule, error) {
	loader := loadersFrom(ctx).Schedule
	if loader == nil {
		organizationID, err := app.rootReadScope(ctx, assignment.TargetTypeSchedule, id)
		if err != nil {
			return nil, err
		}
		return app.ScheduleStore.FindOne(ctx, id, organizationID)
	}

	return loader.FetchOne(ctx, id)
}

func (app *App) FindOneUser(ctx context.Context, id string) (*user.User, error) {
	loader := loadersFrom(ctx).User
	if loader == nil {
		users, err := app.findManyUserProfiles(ctx, []string{id})
		if err != nil || len(users) == 0 {
			return nil, err
		}
		return &users[0], nil
	}

	return loader.FetchOne(ctx, id)
}

func (app *App) findManyUserProfiles(ctx context.Context, ids []string) ([]user.User, error) {
	home, pa, err := userProfileScope(ctx)
	if err != nil {
		return nil, err
	}
	if home == nil || pa {
		return app.UserStore.FindMany(ctx, ids)
	}
	return app.UserStore.FindManyInOrganization(ctx, ids, *home)
}

func (app *App) FindOneAlertMetric(ctx context.Context, id int) (*alertmetrics.Metric, error) {
	if err := app.authorizeAlert(ctx, id); err != nil {
		return nil, err
	}

	loader := loadersFrom(ctx).AlertMetrics
	if loader == nil {
		m, err := app.AlertMetricsStore.FindMetrics(ctx, []int{id})
		if err != nil {
			return nil, err
		}
		if len(m) == 0 {
			return nil, nil
		}
		return &m[0], nil
	}

	return loader.FetchOne(ctx, id)
}

// FindOneCM will return a single contact method for the given id, using the contexts dataloader if enabled.
func (app *App) FindOneCM(ctx context.Context, id uuid.UUID) (cm *contactmethod.ContactMethod, err error) {
	loader := loadersFrom(ctx).CM
	if loader == nil {
		org, scopeErr := rootStoreOrganizationID(ctx)
		if scopeErr != nil {
			return nil, scopeErr
		}
		cm, err = app.CMStore.FindOne(ctx, app.DB, id, org)
	} else {
		cm, err = loader.FetchOne(ctx, id.String())
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if cm == nil {
		return nil, nil
	}

	return cm, nil
}

// FindOneNC will return a single notification channel for the given id, using the contexts dataloader if enabled.
func (app *App) FindOneNC(ctx context.Context, id uuid.UUID) (*notificationchannel.Channel, error) {
	loader := loadersFrom(ctx).NC
	if loader == nil {
		return app.NCStore.FindOne(ctx, id)
	}

	return loader.FetchOne(ctx, id.String())
}

func (app *App) FindOnePolicy(ctx context.Context, id string) (*escalation.Policy, error) {
	loader := loadersFrom(ctx).EP
	if loader == nil {
		organizationID, err := app.rootReadScope(ctx, assignment.TargetTypeEscalationPolicy, id)
		if err != nil {
			return nil, err
		}
		return app.PolicyStore.FindOnePolicyTx(ctx, nil, id, organizationID)
	}

	return loader.FetchOne(ctx, id)
}

func (app *App) FindOneService(ctx context.Context, id string) (*service.Service, error) {
	loader := loadersFrom(ctx).Service
	if loader == nil {
		organizationID, err := app.rootReadScope(ctx, assignment.TargetTypeService, id)
		if err != nil {
			return nil, err
		}
		return app.ServiceStore.FindOne(ctx, id, organizationID)
	}

	return loader.FetchOne(ctx, id)
}

func (app *App) FindOneAlertState(ctx context.Context, alertID int) (*alert.State, error) {
	if err := app.authorizeAlert(ctx, alertID); err != nil {
		return nil, err
	}

	loader := loadersFrom(ctx).AlertState
	if loader == nil {
		epState, err := app.AlertStore.State(ctx, []int{alertID})
		if err != nil {
			return nil, err
		}
		if len(epState) == 0 {
			return nil, errors.New("no current epState for alert")
		}
		return &epState[0], nil
	}

	return loader.FetchOne(ctx, alertID)
}

func (app *App) FindOneAlert(ctx context.Context, id int) (*alert.Alert, error) {
	organizationID, err := app.alertTargetScope(ctx, id)
	if err != nil {
		return nil, err
	}
	loader := loadersFrom(ctx).Alert
	if loader == nil {
		return app.AlertStore.FindOneScoped(ctx, id, organizationID)
	}

	return loader.FetchOne(ctx, id)
}

func (app *App) FindOneHeartbeatMonitor(ctx context.Context, id string) (*heartbeat.Monitor, error) {
	loader := loadersFrom(ctx).Heartbeat
	if loader == nil {
		hb, err := app.HeartbeatStore.FindMany(ctx, []string{id})
		if err != nil {
			return nil, err
		}
		if len(hb) == 0 {
			return nil, nil
		}
		return &hb[0], nil
	}

	return loader.FetchOne(ctx, id)
}
