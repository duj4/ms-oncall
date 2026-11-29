package smoke

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestD08SQLPollDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		deadline, _ := ctx.Deadline()
		calls := 0
		returned := false
		err := t1Poll(ctx, time.Millisecond, func(queryCtx context.Context) (bool, error) {
			got, ok := queryCtx.Deadline()
			require.True(t, ok)
			require.Equal(t, deadline, got)
			calls++
			if calls == 2 {
				<-queryCtx.Done()
				returned = true
				return false, queryCtx.Err()
			}
			return false, nil
		})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, 2, calls)
		require.True(t, returned, "poll returned before its query callback")
	})
}
