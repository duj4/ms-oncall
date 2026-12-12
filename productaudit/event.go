// Package productaudit records approved mutation facts in the business
// transaction. It only accepts typed identities and closed operation codes.
package productaudit

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/util/log"
)

var ErrUnavailable = errors.New("product audit persistence unavailable")
var ErrCommitUnknown = errors.New("mutation commit could not be confirmed")

// CommitOutcome classifies the observed Commit result. A transport failure or
// a canceled wait cannot establish that the business transaction rolled back.
func CommitOutcome(err error) (outcome, reason string) {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && len(pg.Code) == 5 && (pg.Code[:2] == "23" || pg.Code == "40001" || pg.Code == "40P01" || pg.Code == "P0001") {
		return "tx_failed", "commit_rejected"
	}
	return "commit_unknown", "commit_unconfirmed"
}

type Operation string

const (
	PolicyUpdate                  Operation = "escalation_policy.update"
	StepCreate                    Operation = "escalation_policy_step.create"
	StepUpdate                    Operation = "escalation_policy_step.update"
	ActionCreate                  Operation = "escalation_policy_action.create"
	ScheduleTargetUpdate          Operation = "schedule_target.update"
	ScheduleRuleCreate            Operation = "schedule_rule.create"
	ScheduleRuleUpdate            Operation = "schedule_rule.update"
	ContactMethodCreate           Operation = "contact_method.create"
	ContactMethodUpdate           Operation = "contact_method.update"
	ContactMethodSendVerification Operation = "contact_method.send_verification"
	ContactMethodVerify           Operation = "contact_method.verify"
	ContactMethodTest             Operation = "contact_method.test"
	NotificationRuleCreate        Operation = "notification_rule.create"
	UserOverrideCreate            Operation = "user_override.create"
	UserOverrideUpdate            Operation = "user_override.update"
	UserCreate                    Operation = "user.create"
	UserUpdate                    Operation = "user.update"
	AuthSubjectAdd                Operation = "auth_subject.add"
	BasicAuthCreate               Operation = "basic_auth.create"
	BasicAuthUpdate               Operation = "basic_auth.update"
	IntegrationKeyCreate          Operation = "integration_key.create"
	IntegrationKeyRevoke          Operation = "integration_key.revoke"
	PersonalKeyCreate             Operation = "personal_key.create"
	PersonalKeyRevoke             Operation = "personal_key.revoke"
	FavoriteSet                   Operation = "favorite.set"
	FavoriteUnset                 Operation = "favorite.unset"
	AlertFeedbackUpdate           Operation = "alert.feedback_update"
	PlatformConfigUpdate          Operation = "platform_config.update"
	SystemLimitsUpdate            Operation = "system_limits.update"
)

const (
	DirectoryPlatform         Operation = "on_call_directory.platform_update"
	DirectoryOrganization     Operation = "on_call_directory.organization_update"
	DirectorySchedulePublish  Operation = "on_call_directory.schedule_publish"
	DirectoryScheduleWithdraw Operation = "on_call_directory.schedule_withdraw"
	DirectoryContactPublish   Operation = "on_call_directory.contact_publish"
	DirectoryContactWithdraw  Operation = "on_call_directory.contact_withdraw"
	DirectoryContactPrivate   Operation = "on_call_directory.contact_private"
)

const (
	OrganizationExpiryRecipientsUpdate Operation = "organization.expiry_recipients.update"
	ServiceExpiryRecipientsUpdate      Operation = "service.expiry_recipients.update"
)

type Actor struct {
	Kind, Source, Role, OrganizationRole string
	ID, HomeOrganizationID               uuid.UUID
	RepresentedHumanID                   uuid.UUID
}

// HumanActor uses current request admission. Unknown authority must never be
// attributed to a request input, role flag, or the object being changed.
func HumanActor(ctx context.Context) Actor {
	ec, err := executioncontext.CheckHumanAuthority(ctx)
	if err != nil {
		return Actor{Kind: "unknown", Source: "unknown", Role: "unknown", OrganizationRole: "unknown"}
	}
	return actorFromContext(ec)
}

// BusinessActor records the actual principal of an authorized business request.
func BusinessActor(ctx context.Context) Actor {
	if !permission.IsPersonalKey(ctx) {
		return HumanActor(ctx)
	}
	ec, err := executioncontext.CheckPersonalKeyAuthority(ctx)
	if err != nil {
		return Actor{Kind: "unknown", Source: "unknown", Role: "unknown", OrganizationRole: "unknown"}
	}
	return actorFromContext(ec)
}

const PersonalKeyAuthoritySource = permission.PersonalKeyAuthoritySource

func actorFromContext(ec *executioncontext.ExecutionContext) Actor {
	home, _ := ec.HomeOrganizationID()
	represented, _ := executioncontext.RepresentedHumanID(ec)
	return ActorFromCurrentAuthority(uuid.MustParse(ec.ActualActorID()), represented, home,
		ec.Privileges().OrganizationRole(), ec.Privileges().PlatformAdmin())
}

// ActorFromCurrentAuthority builds an audit projection from corroborated
// authority. A represented User is set only for an actual Personal Key.
func ActorFromCurrentAuthority(actorID, represented, home uuid.UUID, orgRole organization.OrganizationRole, platform bool) Actor {
	role := "org_member"
	switch {
	case platform:
		role = "platform_admin"
	case orgRole == organization.OrganizationRoleAdmin:
		role = "org_admin"
	}
	kind, source := "human", "current_local_user_organization_at_admission"
	if represented != uuid.Nil {
		kind, source = "machine", PersonalKeyAuthoritySource
	}
	return Actor{Kind: kind, Source: source, Role: role, OrganizationRole: string(orgRole),
		ID: actorID, HomeOrganizationID: home, RepresentedHumanID: represented}
}

type Correlation struct {
	RequestID, AttemptID uuid.UUID
}

func NewCorrelation(ctx context.Context) Correlation {
	id, err := uuid.Parse(log.RequestID(ctx))
	if err != nil || id == uuid.Nil {
		id = uuid.New()
	}
	return Correlation{RequestID: id, AttemptID: uuid.New()}
}

type correlationKey struct{}

func WithCorrelation(ctx context.Context, c Correlation) context.Context {
	return context.WithValue(ctx, correlationKey{}, c)
}

func CorrelationFor(ctx context.Context) Correlation {
	if current, ok := ctx.Value(correlationKey{}).(Correlation); ok {
		return current
	}
	return NewCorrelation(ctx)
}

type Target struct {
	ID, OrganizationID, OwnerID, ParentID uuid.UUID
	// ResourceVersion is the persisted revision for a platform configuration.
	ResourceVersion int
	SequenceID      int64
	NoChange        bool
	// RelatedType describes the referenced resource for Favorites, or the
	// actual schedule target kind for a ScheduleTarget update.
	RelatedType string
	// RelatedID is the persisted Schedule or Rotation referenced by an Action.
	RelatedID uuid.UUID
	// Fields is a closed presence mask populated by the owning operation.
	Fields int
}

type Event struct {
	Operation
	Actor
	Correlation
	Target
	Outcome, Reason string
}

func Nullable(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}

func Append(ctx context.Context, tx *sql.Tx, e Event) error {
	if tx == nil {
		return ErrUnavailable
	}
	var revision, sequence any
	if e.SequenceID != 0 {
		sequence = e.SequenceID
	}
	if e.ResourceVersion != 0 {
		revision = e.ResourceVersion
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO product_audit_events
		(event_id, request_id, attempt_id, operation, actor_kind, actor_id,
		 authority_source, authority_role, organization_role, actor_home_organization_id,
		 target_id, target_organization_id, target_owner_id, parent_id,
		 related_type, resource_version, field_mask, outcome, reason_code, occurred_at, target_sequence_id, related_id, represented_human_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,nullif($15,''),$16,$17,$18,$19,$20,$21,$22,$23)`,
		uuid.New(), e.RequestID, e.AttemptID, e.Operation, e.Kind, Nullable(e.Actor.ID),
		e.Source, e.Role, e.OrganizationRole, Nullable(e.HomeOrganizationID), Nullable(e.Target.ID),
		Nullable(e.OrganizationID), Nullable(e.OwnerID), Nullable(e.ParentID), e.RelatedType, revision, e.Fields,
		e.Outcome, e.Reason, time.Now(), sequence, Nullable(e.RelatedID), Nullable(e.RepresentedHumanID))
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func Committed(ctx context.Context, tx *sql.Tx, op Operation, c Correlation, target Target) error {
	return Append(ctx, tx, Event{Operation: op, Actor: BusinessActor(ctx), Correlation: c, Target: target,
		Outcome: "committed", Reason: "applied"})
}
