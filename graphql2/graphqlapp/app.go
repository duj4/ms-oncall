package graphqlapp

import (
	context "context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/99designs/gqlgen/graphql/errcode"
	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/apollotracing"
	"github.com/99designs/gqlgen/graphql/handler/extension"
	"github.com/99designs/gqlgen/graphql/handler/lru"
	"github.com/99designs/gqlgen/graphql/handler/transport"
	"github.com/pkg/errors"
	"github.com/target/goalert/alert"
	"github.com/target/goalert/alert/alertlog"
	"github.com/target/goalert/alert/alertmetrics"
	"github.com/target/goalert/apikey"
	"github.com/target/goalert/auth"
	"github.com/target/goalert/auth/authlink"
	"github.com/target/goalert/auth/basic"
	"github.com/target/goalert/calsub"
	"github.com/target/goalert/config"
	"github.com/target/goalert/escalation"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/heartbeat"
	"github.com/target/goalert/integrationkey"
	"github.com/target/goalert/keyring"
	"github.com/target/goalert/label"
	"github.com/target/goalert/limit"
	"github.com/target/goalert/notice"
	"github.com/target/goalert/notification"
	"github.com/target/goalert/notification/nfydest"
	"github.com/target/goalert/notification/slack"
	"github.com/target/goalert/notification/twilio"
	"github.com/target/goalert/notificationchannel"
	"github.com/target/goalert/oncall"
	"github.com/target/goalert/override"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/schedule"
	"github.com/target/goalert/schedule/rotation"
	"github.com/target/goalert/schedule/rule"
	"github.com/target/goalert/service"
	"github.com/target/goalert/swo"
	"github.com/target/goalert/timezone"
	"github.com/target/goalert/user"
	"github.com/target/goalert/user/contactmethod"
	"github.com/target/goalert/user/favorite"
	"github.com/target/goalert/user/notificationrule"
	"github.com/target/goalert/util/calllimiter"
	"github.com/target/goalert/util/errutil"
	"github.com/target/goalert/util/log"
	"github.com/target/goalert/validation"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/gqlerror"
)

// DeletionCursorSigner uses an already initialized application keyring. Sign and
// Verify must operate in memory; Preview never initializes or rotates keys.
type DeletionCursorSigner interface {
	Sign([]byte) ([]byte, error)
	Verify([]byte, []byte) (bool, bool)
}

type App struct {
	PreviewSigner     DeletionCursorSigner
	DB                *sql.DB
	AuthBasicStore    *basic.Store
	UserStore         *user.Store
	CMStore           *contactmethod.Store
	NRStore           *notificationrule.Store
	NCStore           *notificationchannel.Store
	AlertStore        *alert.Store
	AlertMetricsStore *alertmetrics.Store
	AlertLogStore     *alertlog.Store
	ServiceStore      *service.Store
	FavoriteStore     *favorite.Store
	PolicyStore       *escalation.Store
	ScheduleStore     *schedule.Store
	CalSubStore       *calsub.Store
	RotationStore     *rotation.Store
	OnCallStore       *oncall.Store
	IntKeyStore       *integrationkey.Store
	LabelStore        *label.Store
	RuleStore         *rule.Store
	OverrideStore     *override.Store
	ConfigStore       *config.Store
	LimitStore        *limit.Store
	SlackStore        *slack.ChannelSender
	HeartbeatStore    *heartbeat.Store
	NoticeStore       *notice.Store
	APIKeyStore       *apikey.Store

	AuthLinkStore *authlink.Store

	NotificationManager *notification.Manager

	AuthHandler *auth.Handler

	NotificationStore *notification.Store
	Twilio            *twilio.Config

	TimeZoneStore *timezone.Store

	EncryptionKeys keyring.Keys

	SWO *swo.Manager

	DestReg *nfydest.Registry
}

type fieldErr struct {
	FieldName string `json:"fieldName"`
	Message   string `json:"message"`
}

type apolloTracer struct {
	apollotracing.Tracer
	shouldTrace func(context.Context) bool
}

func (a apolloTracer) InterceptField(ctx context.Context, next graphql.Resolver) (res interface{}, err error) {
	if !a.shouldTrace(ctx) {
		return next(ctx)
	}

	return a.Tracer.InterceptField(ctx, next)
}

func (a apolloTracer) InterceptResponse(ctx context.Context, next graphql.ResponseHandler) *graphql.Response {
	if !a.shouldTrace(ctx) {
		return next(ctx)
	}

	return a.Tracer.InterceptResponse(ctx, next)
}

func isGQLValidation(gqlErr *gqlerror.Error) bool {
	if gqlErr == nil {
		return false
	}

	var numErr *strconv.NumError
	if errors.As(gqlErr, &numErr) {
		return true
	}

	if strings.HasPrefix(gqlErr.Message, "json request body") || strings.HasPrefix(gqlErr.Message, "could not get json request body:") || strings.HasPrefix(gqlErr.Message, "could not read request body:") {
		var body string
		gqlErr.Message, body, _ = strings.Cut(gqlErr.Message, " body:") // remove body
		if !strings.HasPrefix(strings.TrimSpace(body), "{") {
			// Make the error more readable for common JSON errors.
			gqlErr.Message = "json request body could not be decoded: body must be an object, missing '{'"
		}

		return true
	}

	if gqlErr.Extensions == nil {
		return false
	}

	_, ok := gqlErr.Extensions["code"].(graphql2.ErrorCode)
	if ok {
		return true
	}

	code, ok := gqlErr.Extensions["code"].(string)
	if !ok {
		return false
	}

	switch code {
	case errcode.ValidationFailed, errcode.ParseFailed:
		// These are gqlgen validation errors.
		return true
	}

	return false
}

func (a *App) Handler() http.Handler {
	h := handler.New(
		graphql2.NewExecutableSchema(graphql2.Config{
			Resolvers: a,
			Directives: graphql2.DirectiveRoot{
				Experimental: Experimental,
			},
		}),
	)

	h.AddTransport(transport.Websocket{
		KeepAlivePingInterval: 10 * time.Second,
	})
	h.AddTransport(transport.Options{})
	h.AddTransport(transport.GET{})
	h.AddTransport(transport.POST{})
	h.AddTransport(transport.MultipartForm{})
	h.SetQueryCache(lru.New[*ast.QueryDocument](1000))
	h.Use(extension.Introspection{})
	h.Use(extension.AutomaticPersistedQuery{
		Cache: lru.New[string](100),
	})

	type hasTraceKey int
	h.Use(apolloTracer{Tracer: apollotracing.Tracer{}, shouldTrace: func(ctx context.Context) bool {
		enabled, _ := ctx.Value(hasTraceKey(1)).(bool)
		if !enabled || !graphql.HasOperationContext(ctx) {
			return false
		}
		directory, _ := directoryOperation(ctx)
		return !directory && !permission.IsPersonalKey(ctx) && !authSubjectDeleteOperation(ctx) && !sessionDiagnosticOperation(ctx) && !productAuditDiagnosticsSelected(ctx)
	}})

	h.SetRecoverFunc(func(ctx context.Context, recovered any) error {
		if directory, _ := directoryOperation(ctx); directory {
			return directoryUnavailable
		}
		if permission.IsPersonalKey(ctx) {
			return errors.New("GraphQL operation failed")
		}
		if f := graphql.GetFieldContext(ctx); f != nil && f.Object == "Query" && (f.Field.Name == "deletionPreview" || f.Field.Name == "previewUpdateEscalationPolicy" || f.Field.Name == "previewUpdateEscalationPolicyStep" || f.Field.Name == "previewUpdateScheduleTarget" || f.Field.Name == "previewUpdateRotation" || f.Field.Name == "previewUpdateService" || f.Field.Name == "previewSetTemporarySchedule" || f.Field.Name == "previewClearTemporarySchedules") {
			return previewUnavailable()
		}
		if sessionDiagnosticSelected(ctx) {
			selectSessionDiagnostics(ctx)
			return errors.New("GraphQL operation failed")
		}
		if productAuditDiagnosticsSelected(ctx) {
			return errors.New("GraphQL operation failed")
		}
		return graphql.DefaultRecover(ctx, recovered)
	})
	h.Use(apikey.Middleware{})
	h.AroundOperations(func(ctx context.Context, next graphql.OperationHandler) graphql.ResponseHandler {
		if _, overBudget := directoryOperation(ctx); overBudget {
			return graphql.OneShot(graphql.ErrorResponse(ctx, "on-call directory query exceeds the request budget"))
		}
		selectSessionDiagnostics(ctx)
		return next(ctx)
	})

	h.AroundFields(func(ctx context.Context, next graphql.Resolver) (res interface{}, err error) {
		defer func() {
			err := recover()
			if err != nil {
				panic(err)
			}
		}()
		fieldCtx := graphql.GetFieldContext(ctx)
		selectSessionDiagnostics(ctx)
		if authSubjectDeleteField(ctx) || authSubjectDeleteOperation(ctx) {
			if state, ok := ctx.Value(authSubjectDeleteLogKey{}).(*atomic.Bool); ok {
				state.Store(true)
			}
		}
		if permission.IsPersonalKey(ctx) && fieldCtx.Object != "Query" && fieldCtx.Object != "Mutation" {
			if err := personalField(fieldCtx.Object, fieldCtx.Field.Name); err != nil {
				return nil, err
			}
		}
		if err := defaultHumanOperation(ctx, fieldCtx.Object, fieldCtx.Field.Name, fieldCtx.Args); err != nil {
			if fieldCtx.Object == "Mutation" && fieldCtx.Field.Name == "updateService" {
				recordServiceUpdateAdmissionDenial(ctx, a.DB, fieldCtx.Args, err)
			}
			return nil, err
		}

		start := time.Now()
		res, err = next(ctx)
		errVal := "0"
		if err != nil {
			errVal = "1"
		}
		if fieldCtx.IsMethod {
			metricResolverHist.
				WithLabelValues(fmt.Sprintf("%s.%s", fieldCtx.Object, fieldCtx.Field.Name), errVal).
				Observe(time.Since(start).Seconds())
		}
		if err == nil && fieldCtx.Object == "Mutation" {
			if productAuditDiagnosticsSelected(ctx) {
				ctx = productAuditDiagnosticContext(ctx)
			} else {
				ctx = scheduleTargetUpdateDiagnosticContext(epUpdateDiagnosticContext(sessionDiagnosticContext(authSubjectDeleteDiagnosticContext(rotationUpdateDiagnosticContext(scheduleUpdateDiagnosticContext(serviceUpdateDiagnosticContext(ctx)))))))
			}
			ctx = log.WithFields(ctx, log.Fields{
				"MutationName": fieldCtx.Field.Name,
			})
			if fieldCtx.Field.Name == "updateService" || fieldCtx.Field.Name == "updateSchedule" || fieldCtx.Field.Name == "updateRotation" {
				ctx = log.WithField(ctx, "MutationResult", "success")
			}
			log.Logf(ctx, "Mutation.")
		}

		return res, err
	})

	h.Use(&errSkipHandler{})

	h.SetErrorPresenter(func(ctx context.Context, err error) *gqlerror.Error {
		if errors.Is(err, errDirectoryOrganizationUnavailable) {
			return &gqlerror.Error{
				Message:    errDirectoryOrganizationUnavailable.Error(),
				Path:       graphql.GetPath(ctx),
				Extensions: map[string]interface{}{"code": "DIRECTORY_ORGANIZATION_UNAVAILABLE"},
			}
		}
		if f := graphql.GetFieldContext(ctx); f != nil && f.Object == "Mutation" && (f.Field.Name == "deleteAll" || f.Field.Name == "updateEscalationPolicy" || f.Field.Name == "updateEscalationPolicyStep" || f.Field.Name == "updateScheduleTarget" || f.Field.Name == "updateRotation" || f.Field.Name == "updateService" || f.Field.Name == "setTemporarySchedule" || f.Field.Name == "clearTemporarySchedules") {
			if typed, ok := deletionSafetyError(err); ok {
				return deletionPreviewGraphQLError(ctx, typed)
			}
		}
		if f := graphql.GetFieldContext(ctx); f != nil && f.Object == "Query" && (f.Field.Name == "deletionPreview" || f.Field.Name == "previewUpdateRotation" || f.Field.Name == "previewUpdateService" || f.Field.Name == "previewSetTemporarySchedule" || f.Field.Name == "previewClearTemporarySchedules") {
			return deletionPreviewGraphQLError(ctx, err)
		}
		if graphql.GetFieldContext(ctx) == nil || sessionDiagnosticOperation(ctx) {
			if state, ok := ctx.Value(sessionDiagnosticKey{}).(*atomic.Bool); ok {
				state.Store(true)
			}
		}
		if f := graphql.GetFieldContext(ctx); f != nil && f.Object == "Mutation" && (f.Field.Name == "endAllAuthSessionsByCurrentUser" || f.Field.Name == "deleteAll" && sessionDiagnosticSelected(ctx)) {
			err = sessionAuditSafeError(err)
		}
		if graphql.GetFieldContext(ctx) == nil || authSubjectDeleteOperation(ctx) {
			if state, ok := ctx.Value(authSubjectDeleteLogKey{}).(*atomic.Bool); ok {
				state.Store(true)
			}
		}
		if authSubjectDeleteField(ctx) {
			err = authSubjectDeleteSafeError(err)
		}
		if errors.Is(err, errAlreadySet) {
			// This error just indicates that a field error has already been set on the context
			// it should not be returned to the client.
			return &gqlerror.Error{
				Extensions: map[string]interface{}{
					"skip": true,
				},
			}
		}

		if errors.Is(err, context.Canceled) {

			if limited, num := calllimiter.WasLimited(ctx); limited {
				return &gqlerror.Error{
					Message: fmt.Sprintf("Request canceled: external call limit reached for this request. Total calls: %d", num),
				}
			}

			return &gqlerror.Error{
				Message: "Request canceled.",
			}
		}

		var argErr *nfydest.DestArgError
		if errors.As(err, &argErr) {
			return &gqlerror.Error{
				Message: argErr.Err.Error(),
				Path:    graphql.GetPath(ctx),
				Extensions: map[string]interface{}{
					"code":    graphql2.ErrorCodeInvalidDestFieldValue,
					"fieldID": argErr.FieldID,
				},
			}
		}

		var paramErr *nfydest.ActionParamError
		if errors.As(err, &paramErr) {
			return &gqlerror.Error{
				Message: paramErr.Err.Error(),
				Path:    graphql.GetPath(ctx),
				Extensions: map[string]interface{}{
					"code": graphql2.ErrorCodeInvalidMapFieldValue,
					"key":  paramErr.ParamID,
				},
			}
		}

		err = errutil.MapDBError(err)
		var gqlErr *gqlerror.Error

		isUnsafe, safeErr := errutil.ScrubError(err)
		if !errors.As(err, &gqlErr) {
			gqlErr = &gqlerror.Error{
				Message: safeErr.Error(),
			}
		}

		if isUnsafe && !isGQLValidation(gqlErr) {
			// context.Canceled is caused by normal things like closing a browser tab.
			if !errors.Is(err, context.Canceled) {
				diagnosticCtx := productAuditDiagnosticContext(ctx)
				if diagnosticCtx == ctx {
					diagnosticCtx = scheduleTargetUpdateDiagnosticContext(epUpdateDiagnosticContext(sessionDiagnosticContext(authSubjectDeleteDiagnosticContext(rotationUpdateDiagnosticContext(scheduleUpdateDiagnosticContext(serviceUpdateDiagnosticContext(ctx)))))))
				}
				diagnosticErr := scheduleTargetUpdateDiagnosticError(ctx, epUpdateDiagnosticError(ctx, sessionDiagnosticError(ctx, authSubjectDeleteDiagnosticError(ctx, err))))
				log.Log(diagnosticCtx, productAuditDiagnosticError(ctx, diagnosticErr))
			}
			gqlErr.Message = safeErr.Error()
		}

		var multiFieldErr validation.MultiFieldError
		var singleFieldErr validation.FieldError
		if errors.As(err, &multiFieldErr) {
			errs := make([]fieldErr, len(multiFieldErr.FieldErrors()))
			for i, err := range multiFieldErr.FieldErrors() {
				errs[i].FieldName = err.Field()
				errs[i].Message = err.Reason()
			}
			gqlErr.Message = "Multiple fields failed validation."
			gqlErr.Extensions = map[string]interface{}{
				"isMultiFieldError": true,
				"fieldErrors":       errs,
			}
		} else if errors.As(err, &singleFieldErr) {
			type reasonable interface {
				Reason() string
			}
			msg := singleFieldErr.Error()
			if rs, ok := singleFieldErr.(reasonable); ok {
				msg = rs.Reason()
			}
			gqlErr.Message = msg
			gqlErr.Extensions = map[string]interface{}{
				"fieldName":    singleFieldErr.Field(),
				"isFieldError": true,
			}
		}

		var mapErr graphql2.MapValueError
		if errors.As(err, &mapErr) {
			gqlErr.Message = mapErr.Err.Error()
			gqlErr.Extensions = map[string]interface{}{
				"code": "INVALID_MAP_FIELD_VALUE",
				"key":  mapErr.Key,
			}
		}

		return gqlErr
	})

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()

		// ensure some sort of auth before continuing
		err := permission.LimitCheckAny(ctx)
		if errutil.HTTPError(ctx, w, err) {
			return
		}

		ctx = a.registerLoaders(ctx)
		defer a.closeLoaders(ctx)

		if req.URL.Query().Get("trace") == "1" && permission.Admin(ctx) {
			ctx = context.WithValue(ctx, hasTraceKey(1), true)
		}

		h.ServeHTTP(w, req.WithContext(ctx))
	})
}
