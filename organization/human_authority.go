package organization

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/target/goalert/permission"
)

// CurrentHumanOrganization is request-admission identity, not OnCall affiliation.
// Default assignments are included only when their complete persisted relation
// is valid. Operational consumers continue to use CurrentUserOrganizationsQuery.
type CurrentHumanOrganization struct {
	UserID         uuid.UUID
	UserRole       permission.Role
	OrganizationID uuid.UUID
	Classification Classification
	Role           OrganizationRole
}

const currentHumanAuthorityFrom = `
 FROM public.users u
 JOIN public.user_organization_assignments a ON a.user_id=u.id
 JOIN public.organizations o ON o.id=a.effective_organization_id
   AND o.classification=a.effective_organization_classification
 LEFT JOIN public.normal_organizations n ON n.organization_id=o.id`

const currentHumanAuthorityFilter = `u.role IN ('user','admin') AND (
   (o.classification='NORMAL' AND o.id<>'` + DefaultOrganizationID + `'
    AND n.organization_id=a.effective_normal_organization_id
    AND n.organization_id=o.id AND n.organization_classification=o.classification
    AND a.organization_role IN ('ORG_ADMIN','ORG_MEMBER')
    AND a.mapping_outcome='EXACTLY_ONE' AND a.matched_count=1)
   OR
   (o.classification='DEFAULT' AND o.id='` + DefaultOrganizationID + `'
    AND o.canonical_name='` + DefaultOrganizationCanonicalName + `'
    AND n.organization_id IS NULL AND a.effective_normal_organization_id IS NULL
    AND a.organization_role='NONE'
    AND ((a.mapping_outcome='ZERO' AND a.matched_count=0)
      OR (a.mapping_outcome='MULTIPLE' AND a.matched_count>1)))
 )`

// CurrentHumanOrganizationsQuery is the canonical valid Human/Home relation.
const CurrentHumanOrganizationsQuery = `SELECT u.id AS user_id, u.role AS user_role,
 o.id AS organization_id, o.classification, a.organization_role` +
	currentHumanAuthorityFrom + " WHERE " + currentHumanAuthorityFilter

// FindCurrentHumanOrganization observes current user role and the complete Home
// assignment in one statement. Absence and contradictions grant no authority.
func (s *Store) FindCurrentHumanOrganization(ctx context.Context, id uuid.UUID) (*CurrentHumanOrganization, error) {
	return findCurrentHumanOrganization(ctx, s.db, id)
}

// FindCurrentHumanOrganizationTx observes authority on the mutation or read
// transaction that uses it.
func FindCurrentHumanOrganizationTx(ctx context.Context, tx *sql.Tx, id uuid.UUID) (*CurrentHumanOrganization, error) {
	return findCurrentHumanOrganization(ctx, tx, id)
}

func findCurrentHumanOrganization(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id uuid.UUID) (*CurrentHumanOrganization, error) {
	if id == uuid.Nil {
		return nil, ErrInvalidInput
	}
	var value CurrentHumanOrganization
	err := db.QueryRowContext(ctx, CurrentHumanOrganizationsQuery+" AND u.id=$1", id).Scan(&value.UserID, &value.UserRole, &value.OrganizationID, &value.Classification, &value.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read current Human authority: %w", err)
	}
	if value.UserID != id {
		return nil, ErrInvariantViolation
	}
	return &value, nil
}

const administratorEmails = `
	SELECT cm.id, cm.dest->'Args'->>'email_address'` + currentHumanAuthorityFrom + `
	JOIN user_contact_methods cm ON cm.user_id=u.id
	WHERE ` + currentHumanAuthorityFilter + ` AND NOT cm.pending AND NOT cm.disabled
		AND cm.dest->>'Type'='builtin-smtp-email'
		AND jsonb_typeof(cm.dest->'Args'->'email_address')='string'
		AND ((o.id=$1 AND a.organization_role='ORG_ADMIN') OR
			(u.role='admin' AND (NOT $2 OR o.id=$1)))`

// OpenCurrentAdministratorEmails is internal to expiry delivery. It applies the
// same persisted Human authority contract used at request admission. UIK
// uses the Home restriction for every administrator, including PlatformAdmins.
func OpenCurrentAdministratorEmails(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, homeOnly bool) (*sql.Rows, error) {
	return tx.QueryContext(ctx, administratorEmails+" ORDER BY cm.id", orgID, homeOnly)
}

// LockCurrentAdministratorEmail revalidates and locks the one matching source,
// including the current role, Home assignment and verified contact method.
func LockCurrentAdministratorEmail(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, homeOnly bool, methodID uuid.UUID) (string, error) {
	var id uuid.UUID
	var address string
	err := tx.QueryRowContext(ctx, administratorEmails+" AND cm.id=$3 FOR SHARE OF u,a,cm", orgID, homeOnly, methodID).Scan(&id, &address)
	return address, err
}
