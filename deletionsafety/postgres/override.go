package postgres

import (
	ds "github.com/target/goalert/deletionsafety"
	"github.com/target/goalert/util/sqlutil"
)

// An explicit deletion retains the Schedule and User records. A historical
// User may lack current staffing eligibility, but the stored endpoints and
// window must still identify a structurally valid Override.
func (c *collector) validateUserOverrides(ids []string) error {
	var invalid bool
	err := c.queryRow(` SELECT EXISTS(
 SELECT FROM public.user_overrides o
 LEFT JOIN public.schedules s ON s.id=o.tgt_schedule_id
 LEFT JOIN public.users a ON a.id=o.add_user_id
 LEFT JOIN public.users r ON r.id=o.remove_user_id
 WHERE o.id=ANY($1::uuid[]) AND (s.id IS NULL
 OR (o.add_user_id IS NULL AND o.remove_user_id IS NULL)
 OR o.add_user_id=o.remove_user_id
 OR (o.add_user_id IS NOT NULL AND a.id IS NULL)
 OR (o.remove_user_id IS NOT NULL AND r.id IS NULL)
 OR NOT isfinite(o.start_time) OR NOT isfinite(o.end_time)
 OR o.start_time<'0001-01-01'::timestamptz OR o.end_time>='10000-01-01'::timestamptz
 OR o.end_time<=o.start_time))`, sqlutil.StringArray(ids)).Scan(&invalid)
	if err != nil {
		return err
	}
	if invalid {
		return unavailable()
	}
	return nil
}

func (c *collector) collectOverrideRemoval(ids []string) error {
	for _, p := range projections(ds.ResourceUserOverride) {
		var err error
		switch p.relation {
		case ds.RelationshipOverrideCoverage:
			// Bind both stored endpoints without giving either an impact edge
			// unless it is visible in this scope.
			p.references = "jsonb_build_array(jsonb_build_object('Kind'," + number(ds.ResourceUser) +
				",'ID',o.add_user_id),jsonb_build_object('Kind'," + number(ds.ResourceUser) + ",'ID',o.remove_user_id))"
			err = c.read(p, ids, false)
		case ds.RelationshipOverrideAddUser, ds.RelationshipOverrideRemoveUser:
			// The coverage edge already binds the full row. Each outgoing
			// edge carries only its own eligible endpoint.
			p.references = "'[]'::jsonb"
			err = c.readRemovedTargetImpact(p, ids)
		default:
			return unavailable()
		}
		if err != nil {
			return err
		}
	}
	return nil
}
