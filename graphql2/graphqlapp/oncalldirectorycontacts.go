package graphqlapp

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"
	"github.com/target/goalert/gadb"
	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/integrationkey/expiryrecipient"
	"github.com/target/goalert/oncalldirectory"
	"github.com/target/goalert/organization"
	"github.com/target/goalert/permission"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/util/sqlutil"
	"github.com/target/goalert/validation"
	"github.com/target/goalert/validation/validate"
)

const directoryContactColumns = "id, dest, type, value, private, pending, disabled, directory_verified_at IS NOT NULL, directory_purpose, directory_grant_home, directory_authority_version"

type directoryContact struct {
	id             uuid.UUID
	dest           gadb.DestV1
	legacyType     string
	legacyValue    string
	private        bool
	pending        bool
	disabled       bool
	verified       bool
	purpose        sql.NullString
	grantHome      uuid.NullUUID
	grantAuthority sql.NullInt64
}

func (c *directoryContact) scan(row interface{ Scan(...any) error }) error {
	return row.Scan(&c.id, &c.dest, &c.legacyType, &c.legacyValue, &c.private, &c.pending,
		&c.disabled, &c.verified, &c.purpose, &c.grantHome, &c.grantAuthority)
}

func (c directoryContact) eligible(purpose string, policy expiryrecipient.Policy) (oncalldirectory.Contact, bool) {
	if c.private || c.pending || c.disabled || !c.verified {
		return oncalldirectory.Contact{}, false
	}
	return oncalldirectory.ProjectContact(c.dest, c.legacyType, c.legacyValue, purpose, policy)
}

func (c directoryContact) status(settings graphql2.OnCallDirectoryPlatformSettings, home uuid.UUID, version int64, policy expiryrecipient.Policy) graphql2.ContactDirectoryPublication {
	out := graphql2.ContactDirectoryPublication{
		ContactMethodID: c.id.String(), AvailablePurposes: []graphql2.ContactDirectoryPurpose{},
		State: graphql2.ContactDirectoryStateNotPublished,
	}
	if c.purpose.Valid {
		purpose := graphql2.ContactDirectoryPurpose(c.purpose.String)
		out.Purpose = &purpose
	}
	purposes := oncalldirectory.PurposesFor(c.dest)
	if settings.Enabled {
		for _, purpose := range purposes {
			if _, allowed := c.eligible(purpose, policy); allowed {
				out.AvailablePurposes = append(out.AvailablePurposes, graphql2.ContactDirectoryPurpose(purpose))
			}
		}
	}
	reason := ""
	switch {
	case c.purpose.Valid && (!c.grantHome.Valid || c.grantHome.UUID != home || !c.grantAuthority.Valid || c.grantAuthority.Int64 != version):
		out.State, reason = graphql2.ContactDirectoryStateReconfirmationRequired, "authority_changed"
		if len(purposes) > 0 && !c.private && (!c.verified || c.pending || c.disabled) {
			reason = "verify"
		}
	case c.private:
		out.State, reason = graphql2.ContactDirectoryStateIneligible, "private"
	case len(purposes) == 0:
		out.State, reason = graphql2.ContactDirectoryStateIneligible, "unsupported"
	case !c.verified || c.pending || c.disabled:
		out.State, reason = graphql2.ContactDirectoryStateIneligible, "verify"
		if c.purpose.Valid {
			out.State = graphql2.ContactDirectoryStateTemporarilyHidden
		}
	case !settings.Enabled:
		reason = "global_pause"
		if c.purpose.Valid {
			out.State = graphql2.ContactDirectoryStateTemporarilyHidden
		}
	case len(out.AvailablePurposes) == 0:
		out.State, reason = graphql2.ContactDirectoryStateIneligible, "address_policy"
		if c.purpose.Valid {
			out.State = graphql2.ContactDirectoryStateTemporarilyHidden
		}
	case c.purpose.Valid:
		out.State = graphql2.ContactDirectoryStatePublished
	}
	if reason != "" {
		out.Reason = &reason
	}
	return out
}

func directoryAuthorityVersion(ctx context.Context, tx *sql.Tx, owner uuid.UUID) (int64, error) {
	var version int64
	if err := tx.QueryRowContext(ctx, "SELECT personal_key_authority_version FROM users WHERE id=$1", owner).Scan(&version); err != nil {
		return 0, directoryUnavailable
	}
	return version, nil
}

func (q *Query) MyContactDirectoryPublications(ctx context.Context) ([]graphql2.ContactDirectoryPublication, error) {
	tx, err := directoryReadTx(ctx, q.DB)
	if err != nil {
		return nil, err
	}
	defer sqlutil.Rollback(ctx, "Directory contact settings", tx)
	actor, err := directoryActor(ctx, tx, false)
	if err != nil {
		return nil, err
	}
	if actor.Classification != organization.ClassificationNormal {
		return nil, permission.NewAccessDenied("Directory self-service is unavailable")
	}
	settings, err := loadDirectoryPlatform(ctx, tx, "")
	if err != nil {
		return nil, err
	}
	policy, err := expiryrecipient.NewPolicy(settings.AllowedWorkDomains)
	if err != nil {
		return nil, directoryUnavailable
	}
	version, err := directoryAuthorityVersion(ctx, tx, actor.UserID)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+directoryContactColumns+" FROM user_contact_methods WHERE user_id=$1 ORDER BY id", actor.UserID)
	if err != nil {
		return nil, directoryUnavailable
	}
	defer rows.Close()
	contacts := []graphql2.ContactDirectoryPublication{}
	for rows.Next() {
		var c directoryContact
		if err := c.scan(rows); err != nil {
			return nil, directoryUnavailable
		}
		contacts = append(contacts, c.status(settings, actor.OrganizationID, version, policy))
	}
	if rows.Err() != nil || tx.Commit() != nil {
		return nil, directoryUnavailable
	}
	return contacts, nil
}

func (m *Mutation) SetMyContactDirectoryPublication(ctx context.Context, contactMethodID string, purpose *graphql2.ContactDirectoryPurpose) (*graphql2.ContactDirectoryPublication, error) {
	id, err := validate.ParseUUID("contactMethodID", contactMethodID)
	if err != nil {
		return nil, err
	}
	operation := productaudit.DirectoryContactPublish
	if purpose == nil {
		operation = productaudit.DirectoryContactWithdraw
	}
	var result graphql2.ContactDirectoryPublication
	err = withProductAuditTx(ctx, m.DB, operation, func(ctx context.Context, tx *sql.Tx, audit *productAuditTarget) error {
		// Withdrawal needs neither current platform settings nor the old grant's
		// continuing authority. Publication holds the global gate until commit.
		var settings graphql2.OnCallDirectoryPlatformSettings
		var policy expiryrecipient.Policy
		if purpose != nil {
			settings, err = loadDirectoryPlatform(ctx, tx, " FOR SHARE")
			if err != nil {
				return err
			}
			if !settings.Enabled {
				return permission.NewAccessDenied("Directory publication is paused")
			}
			policy, err = expiryrecipient.NewPolicy(settings.AllowedWorkDomains)
			if err != nil {
				return directoryUnavailable
			}
		}
		readActor, err := directoryActor(ctx, tx, false)
		if err != nil {
			return err
		}
		if readActor.Classification != organization.ClassificationNormal {
			return permission.NewAccessDenied("Directory self-service is unavailable")
		}
		var contact directoryContact
		err = contact.scan(tx.QueryRowContext(ctx, "SELECT "+directoryContactColumns+
			" FROM user_contact_methods WHERE id=$1 AND user_id=$2 FOR UPDATE", id, readActor.UserID))
		if errors.Is(err, sql.ErrNoRows) {
			return permission.NewAccessDenied("contact method is unavailable")
		}
		if err != nil {
			return err
		}
		actor, err := directoryActor(ctx, tx, true)
		if err != nil {
			return err
		}
		version, err := directoryAuthorityVersion(ctx, tx, actor.UserID)
		if err != nil {
			return err
		}
		audit.existing(productaudit.Target{ID: id, OwnerID: actor.UserID, OrganizationID: actor.OrganizationID})
		if purpose == nil {
			audit.NoChange = !contact.purpose.Valid
			if !audit.NoChange {
				if _, err := tx.ExecContext(ctx, "UPDATE user_contact_methods SET directory_purpose=NULL, directory_grant_home=NULL, directory_authority_version=NULL WHERE id=$1", id); err != nil {
					return err
				}
			}
			result = graphql2.ContactDirectoryPublication{ContactMethodID: id.String(),
				State: graphql2.ContactDirectoryStateNotPublished, AvailablePurposes: []graphql2.ContactDirectoryPurpose{}}
			return nil
		}
		if _, allowed := contact.eligible(string(*purpose), policy); !allowed {
			return validation.NewFieldError("purpose", "contact method is ineligible for publication")
		}
		audit.NoChange = contact.purpose.Valid && contact.purpose.String == string(*purpose) &&
			contact.grantHome.Valid && contact.grantHome.UUID == actor.OrganizationID &&
			contact.grantAuthority.Valid && contact.grantAuthority.Int64 == version
		if !audit.NoChange {
			_, err := tx.ExecContext(ctx, "UPDATE user_contact_methods SET directory_purpose=$1, directory_grant_home=$2, directory_authority_version=$3 WHERE id=$4",
				*purpose, actor.OrganizationID, version, id)
			if err != nil {
				return err
			}
		}
		contact.purpose = sql.NullString{String: string(*purpose), Valid: true}
		contact.grantHome = uuid.NullUUID{UUID: actor.OrganizationID, Valid: true}
		contact.grantAuthority = sql.NullInt64{Int64: version, Valid: true}
		result = contact.status(settings, actor.OrganizationID, version, policy)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}
