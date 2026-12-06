package graphqlapp

import (
	context "context"
	"database/sql"
	"sort"

	"github.com/99designs/gqlgen/graphql"
	"github.com/google/uuid"
	"github.com/target/goalert/auth/basic"
	"github.com/target/goalert/calsub"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/notification/twilio"
	"github.com/target/goalert/schedule"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"

	"github.com/pkg/errors"
	"github.com/target/goalert/assignment"
	"github.com/target/goalert/escalation"
	"github.com/target/goalert/executioncontext"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/search"
	"github.com/target/goalert/user"
	"github.com/target/goalert/user/contactmethod"
	"github.com/target/goalert/user/notificationrule"
)

type (
	User App
)

func (a *App) User() graphql2.UserResolver { return (*User)(a) }

func (a *User) OnCallOverview(ctx context.Context, obj *user.User) (*graphql2.OnCallOverview, error) {
	err := permission.LimitCheckAny(ctx, permission.User)
	if err != nil {
		return nil, err
	}
	id, err := validate.ParseUUID("UserID", obj.ID)
	if err != nil {
		return nil, err
	}
	organizationID, err := rootStoreOrganizationID(ctx)
	if err != nil {
		return nil, err
	}
	organizationScope := uuid.NullUUID{}
	if organizationID != nil {
		organizationScope = uuid.NullUUID{UUID: *organizationID, Valid: true}
	}

	data, err := gadb.New(a.DB).GQLUserOnCallOverview(ctx, gadb.GQLUserOnCallOverviewParams{
		UserID:         id,
		OrganizationID: organizationScope,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return &graphql2.OnCallOverview{ServiceAssignments: []graphql2.OnCallServiceAssignment{}}, nil
	}
	if err != nil {
		return nil, err
	}

	svcCount := make(map[uuid.UUID]struct{})
	var overview graphql2.OnCallOverview
	for _, svc := range data {
		svcCount[svc.ServiceID] = struct{}{}
		overview.ServiceAssignments = append(overview.ServiceAssignments, graphql2.OnCallServiceAssignment{
			StepNumber:           int(svc.StepNumber),
			EscalationPolicyID:   svc.PolicyID.String(),
			EscalationPolicyName: svc.PolicyName,
			ServiceID:            svc.ServiceID.String(),
			ServiceName:          svc.ServiceName,
		})
	}
	overview.ServiceCount = len(svcCount)

	// sort by service name, then step number
	sort.Slice(overview.ServiceAssignments, func(i, j int) bool {
		a := overview.ServiceAssignments[i]
		b := overview.ServiceAssignments[j]

		if a.ServiceName != b.ServiceName {
			return a.ServiceName < b.ServiceName
		}

		return a.StepNumber < b.StepNumber
	})

	return &overview, nil
}

func (a *User) Sessions(ctx context.Context, obj *user.User) ([]graphql2.UserSession, error) {
	sess, err := a.AuthHandler.FindAllUserSessions(ctx, obj.ID)
	if err != nil {
		return nil, err
	}

	out := make([]graphql2.UserSession, len(sess))
	for i, s := range sess {
		out[i] = graphql2.UserSession{
			ID:           s.ID,
			UserAgent:    s.UserAgent,
			CreatedAt:    s.CreatedAt,
			LastAccessAt: s.LastAccessAt,
			Current:      isCurrentSession(ctx, s.ID),
		}
	}

	return out, nil
}

func isCurrentSession(ctx context.Context, sessID string) bool {
	src := permission.Source(ctx)
	if src == nil {
		return false
	}
	if src.Type != permission.SourceTypeAuthProvider {
		return false
	}

	return src.ID == sessID
}

func (a *User) AuthSubjects(ctx context.Context, obj *user.User) ([]user.AuthSubject, error) {
	return a.UserStore.FindAllAuthSubjectsForUser(ctx, obj.ID)
}

func (a *User) Role(ctx context.Context, usr *user.User) (graphql2.UserRole, error) {
	return graphql2.UserRole(usr.Role), nil
}

func (a *User) ContactMethods(ctx context.Context, obj *user.User) ([]contactmethod.ContactMethod, error) {
	org, err := rootStoreOrganizationID(ctx)
	if err != nil {
		return nil, err
	}
	cm, _, err := a.CMStore.FindAll(ctx, a.DB, obj.ID, org)
	return cm, err
}

func (a *User) NotificationRules(ctx context.Context, obj *user.User) ([]notificationrule.NotificationRule, error) {
	org, err := rootStoreOrganizationID(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.CMStore.AuthorizeUser(ctx, a.DB, obj.ID, org); err != nil {
		return nil, err
	}
	return a.NRStore.FindAll(ctx, obj.ID)
}

func (a *User) CalendarSubscriptions(ctx context.Context, obj *user.User) ([]calsub.Subscription, error) {
	return a.CalSubStore.FindAllByUser(ctx, obj.ID)
}

func (a *User) OnCallSteps(ctx context.Context, obj *user.User) ([]escalation.Step, error) {
	organizationID, err := rootStoreOrganizationID(ctx)
	if err != nil {
		return nil, err
	}
	return a.PolicyStore.FindAllOnCallStepsForUserTx(ctx, nil, obj.ID, organizationID)
}

func (a *User) AssignedSchedules(ctx context.Context, obj *user.User) (schedules []schedule.Schedule, err error) {
	organizationID, err := rootStoreOrganizationID(ctx)
	if err != nil {
		return nil, err
	}

	err = withContextTx(ctx, a.DB, func(ctx context.Context, tx *sql.Tx) error {
		err = validate.UUID("UserID", obj.ID)
		if err != nil {
			return err
		}
		_uid, err := uuid.Parse(obj.ID)
		if err != nil {
			return err
		}
		uid := uuid.NullUUID{
			Valid: true,
			UUID:  _uid,
		}

		// get list of schedules user is on as a direct assignment, or indirectly from a rotation
		schedules, err = (*App)(a).ScheduleStore.FindManyByUserID(ctx, tx, uid, organizationID)
		if err != nil {
			return err
		}

		return nil
	})

	return schedules, err
}

func (a *Mutation) CreateBasicAuth(ctx context.Context, input graphql2.CreateBasicAuthInput) (bool, error) {
	if err := permission.CheckCredentialIssuer(ctx); err != nil {
		return false, err
	}
	pw, err := a.AuthBasicStore.NewHashedPassword(ctx, input.Password)
	if err != nil {
		return false, err
	}

	err = withProductAuditTx(ctx, a.DB, productaudit.BasicAuthCreate, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		identity, err := authorizeDefaultUserTargetSnapshot(ctx, tx, input.UserID)
		if err != nil {
			return err
		}
		target.existing(identity)
		if err := a.AuthBasicStore.CreateTx(ctx, tx, input.UserID, input.Username, pw); err != nil {
			return err
		}
		if err := fillBasicAuthAuditTarget(ctx, tx, input.UserID, &target.Target); err != nil {
			return err
		}
		target.failure = target.Target
		target.failure.SequenceID = 0 // The new credential row is still pending commit.
		return nil
	})
	if err != nil {
		return false, err
	}

	return true, nil
}

func (a *Mutation) UpdateBasicAuth(ctx context.Context, input graphql2.UpdateBasicAuthInput) (bool, error) {
	if err := permission.CheckCredentialIssuer(ctx); err != nil {
		return false, err
	}
	var validatedPW basic.ValidatedPassword
	var err error
	if input.OldPassword != nil {
		if *input.OldPassword == input.Password {
			return false, validation.NewFieldError("Password", "Cannot match OldPassword")
		}
		validatedPW, err = a.AuthBasicStore.ValidatePassword(ctx, *input.OldPassword)
		if err != nil {
			return false, err
		}
	}
	pw, err := a.AuthBasicStore.NewHashedPassword(ctx, input.Password)
	if err != nil {
		return false, err
	}

	err = withProductAuditTx(ctx, a.DB, productaudit.BasicAuthUpdate, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		if err := authorizeDefaultUserTarget(ctx, tx, input.UserID); err != nil {
			return err
		}
		if err := permission.LimitCheckAny(ctx, permission.Admin, permission.MatchUser(input.UserID)); err != nil {
			return err
		}
		if err := validate.UUID("UserID", input.UserID); err != nil {
			return err
		}
		var identity productaudit.Target
		err := fillBasicAuthAuditTarget(ctx, tx, input.UserID, &identity)
		if err == nil {
			target.existing(identity)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := a.AuthBasicStore.UpdateTx(ctx, tx, input.UserID, validatedPW, pw); err != nil {
			return err
		}
		if target.ID == uuid.Nil {
			return fillBasicAuthAuditTarget(ctx, tx, input.UserID, &target.Target)
		}
		return nil
	})
	if err != nil {
		return false, err
	}

	return true, nil
}

func (a *Mutation) CreateUser(ctx context.Context, input graphql2.CreateUserInput) (*user.User, error) {
	var newUser *user.User

	// NOTE input.username must be validated before input.name
	// user's name defaults to input.username and a user must be created before an auth_basic_user
	err := validate.Username("Username", input.Username)
	if err != nil {
		return nil, err
	}

	pass, err := a.AuthBasicStore.NewHashedPassword(ctx, input.Password)
	if err != nil {
		return nil, err
	}

	// user default values
	usr := &user.User{
		Name: input.Username,
		Role: permission.RoleUser,
	}

	if input.Name != nil {
		usr.Name = *input.Name
	}

	if input.Email != nil {
		usr.Email = *input.Email
	}

	if input.Role != nil {
		usr.Role = permission.Role(*input.Role)
	}

	err = withProductAuditTx(ctx, a.DB, productaudit.UserCreate, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		var err error
		newUser, err = a.UserStore.InsertTx(ctx, tx, usr)
		if err != nil {
			return err
		}
		if input.Favorite != nil && *input.Favorite {
			err = a.setCreateFavorite(ctx, tx, assignment.UserTarget(newUser.ID))
			if err != nil {
				return err
			}
		}
		err = a.AuthBasicStore.CreateTx(ctx, tx, newUser.ID, input.Username, pass)
		if err != nil {
			return err
		}
		target.Target, err = auditedUserTarget(ctx, tx, newUser.ID)
		target.Fields = auditFieldMask(input.Name != nil, input.Email != nil, input.Role != nil)
		return err
	})

	return newUser, err
}

func (a *Mutation) UpdateUser(ctx context.Context, input graphql2.UpdateUserInput) (bool, error) {
	if permission.IsPersonalKey(ctx) {
		ec, err := executioncontext.CheckPersonalKeyAuthority(ctx)
		if err != nil {
			return false, err
		}
		if input.Role != nil || input.ID != executioncontext.RepresentedUserID(ec).String() {
			return false, permission.NewAccessDenied("Personal API Key can only update its owner's profile")
		}
	}
	err := withProductAuditTx(ctx, a.DB, productaudit.UserUpdate, func(ctx context.Context, tx *sql.Tx, target *productAuditTarget) error {
		if err := authorizeDefaultUserTarget(ctx, tx, input.ID); err != nil {
			return err
		}
		usr, err := a.UserStore.FindOneTx(ctx, tx, input.ID, true)
		if err != nil {
			return err
		}

		if input.Role != nil {
			if err := permission.LimitCheckAny(ctx, permission.System, permission.Admin); err != nil {
				return err
			}
		}
		if err := permission.LimitCheckAny(ctx, permission.System, permission.Admin, permission.MatchUser(usr.ID)); err != nil {
			return err
		}
		identity, err := auditedUserTarget(ctx, tx, usr.ID)
		if err != nil {
			return err
		}
		target.existing(identity)
		target.Fields = auditFieldMask(input.Name != nil, input.Email != nil, input.Role != nil)
		if input.Role != nil {
			err = a.UserStore.SetUserRoleTx(ctx, tx, input.ID, permission.Role(*input.Role))
			if err != nil {
				return err
			}
		}

		if input.Name != nil {
			usr.Name = *input.Name
		}
		if input.Email != nil {
			usr.Email = *input.Email
		}

		if err := a.UserStore.UpdateTx(ctx, tx, usr); err != nil {
			return err
		}
		return nil
	})
	return err == nil, err
}

func (q *Query) Users(ctx context.Context, opts *graphql2.UserSearchOptions, first *int, after, searchStr *string) (conn *graphql2.UserConnection, err error) {
	if opts == nil {
		opts = &graphql2.UserSearchOptions{
			First:  first,
			After:  after,
			Search: searchStr,
		}
	}

	var searchOpts user.SearchOptions
	searchOpts.FavoritesUserID = permission.UserID(ctx)
	if opts.Search != nil {
		searchOpts.Search = *opts.Search
	}
	searchOpts.Omit = opts.Omit
	if opts.After != nil && *opts.After != "" {
		err = search.ParseCursor(*opts.After, &searchOpts)
		if err != nil {
			return nil, errors.Wrap(err, "parse cursor")
		}
	}
	if opts.First != nil {
		searchOpts.Limit = *opts.First
	}
	if searchOpts.Limit == 0 {
		searchOpts.Limit = 15
	}
	if opts.CMType != nil && opts.CMValue != nil {
		d, err := CompatCMTypeValToDest(*opts.CMType, *opts.CMValue)
		if err != nil {
			return nil, err
		}

		searchOpts.DestType = d.Type
		searchOpts.DestArgs = d.Args
	} else if opts.CMType != nil { // type only
		d, err := CompatCMTypeValToDest(*opts.CMType, "")
		if err != nil {
			return nil, err
		}

		searchOpts.DestType = d.Type
	} else if opts.CMValue != nil && *opts.CMValue != "" { // value only (assume phone number for compatibility)
		searchOpts.DestArgs = map[string]string{twilio.FieldPhoneNumber: *opts.CMValue}
	}
	if opts.Dest != nil {
		searchOpts.DestType = opts.Dest.Type
		searchOpts.DestArgs = opts.Dest.Args
	}
	if opts.FavoritesOnly != nil {
		searchOpts.FavoritesOnly = *opts.FavoritesOnly
	}
	if opts.FavoritesFirst != nil {
		searchOpts.FavoritesFirst = *opts.FavoritesFirst
	}

	org, pa, err := userProfileScope(ctx)
	if err != nil {
		return nil, err
	}
	// Global User management does not broaden destination-filtered CM reads.
	if pa && searchOpts.DestType == "" && len(searchOpts.DestArgs) == 0 {
		org = nil
	}
	// A target-filtered selector is operational affiliation, independent of the
	// PA's existing global Profile directory. Cursor data never chooses scope.
	if opts.TargetOrganizationID != nil {
		org, err = (*App)(q).rootListScope(ctx, opts.TargetOrganizationID)
		if err != nil {
			return nil, err
		}
	}
	if org != nil {
		searchOpts.OrganizationID = *org
	}
	searchOpts.Limit++
	users, err := q.UserStore.Search(ctx, &searchOpts)
	if err != nil {
		return nil, err
	}

	conn = new(graphql2.UserConnection)
	conn.PageInfo = &graphql2.PageInfo{}
	if len(users) == searchOpts.Limit {
		users = users[:len(users)-1]
		conn.PageInfo.HasNextPage = true
	}
	if len(users) > 0 {
		last := users[len(users)-1]
		searchOpts.After.Name = last.Name

		cur, err := search.Cursor(searchOpts)
		if err != nil {
			return conn, err
		}
		conn.PageInfo.EndCursor = &cur
	}
	conn.Nodes = users
	return conn, err
}

func (a *Query) User(ctx context.Context, id *string) (*user.User, error) {
	var userID string
	if id != nil {
		userID = *id
	} else {
		userID = permission.UserID(ctx)
	}
	if userRelationshipSelection(ctx) {
		// Preserve existing scoped business projections without materializing
		// a foreign profile or placing a partial User in the profile loader.
		if err := permission.LimitCheckAny(ctx, permission.User); err != nil {
			return nil, err
		}
		if err := validate.UUID("UserID", userID); err != nil {
			return nil, err
		}
		var ref user.User
		err := a.DB.QueryRowContext(ctx, `SELECT id FROM users WHERE id=$1`, userID).Scan(&ref.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return &ref, nil
	}
	return (*App)(a).FindOneUser(ctx, userID)
}

// These existing relationship resolvers each enforce their own Organization
// scope. This is not a foreign Profile field allowlist (G-CM-FIELDS).
func userRelationshipSelection(ctx context.Context) bool {
	if graphql.GetFieldContext(ctx) == nil || !graphql.HasOperationContext(ctx) {
		return false
	}
	relationship := false
	for _, field := range graphql.CollectFieldsCtx(ctx, []string{"User"}) {
		switch field.Name {
		case "id", "__typename":
		case "onCallSteps", "onCallOverview", "assignedSchedules":
			relationship = true
		default:
			return false
		}
	}
	return relationship
}
func (a *User) IsFavorite(ctx context.Context, raw *user.User) (bool, error) {
	return raw.IsUserFavorite(), nil
}
