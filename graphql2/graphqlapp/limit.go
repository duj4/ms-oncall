package graphqlapp

import (
	"context"
	"database/sql"

	"github.com/target/goalert/graphql2"
	"github.com/target/goalert/limit"
	"github.com/target/goalert/productaudit"
	"github.com/target/goalert/validation"
)

func (q *Query) SystemLimits(ctx context.Context) ([]graphql2.SystemLimit, error) {
	limits, err := q.LimitStore.All(ctx)
	if err != nil {
		return nil, err
	}
	return graphql2.MapLimitValues(limits), nil
}
func (m *Mutation) SetSystemLimits(ctx context.Context, input []graphql2.SystemLimitInput) (bool, error) {
	err := withProductAuditTx(ctx, m.DB, productaudit.SystemLimitsUpdate, func(ctx context.Context, tx *sql.Tx, target *productaudit.Target) error {
		l := limit.Limits{}
		l, err := graphql2.ApplyLimitValues(l, input)
		if err != nil {
			return validation.NewFieldError("input", "invalid system limit")
		}

		for id, max := range l {
			err = m.LimitStore.UpdateLimitsTx(ctx, tx, string(id), max)
			if err != nil {
				return err
			}
		}
		for i, field := range graphql2.MapLimitValues(nil) {
			if _, ok := l[field.ID]; ok {
				target.Fields |= 1 << i
			}
		}
		target.NoChange = len(l) == 0
		return nil
	})
	return err == nil, err
}
