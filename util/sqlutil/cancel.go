package sqlutil

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

// CanceledBeforeSend checks the concrete error chain returned by pgx.
// pgx 5.10 returns context.Canceled directly for an interrupted read, or
// errTimeout -> contextAlreadyDoneError -> Canceled before sending. Neither
// errors.Is nor SafeToRetry alone excludes joined errors and deadlines.
func CanceledBeforeSend(err error) bool {
	inner := errors.Unwrap(err)
	return inner != nil && errors.Unwrap(inner) == context.Canceled &&
		pgconn.Timeout(err) && !pgconn.Timeout(inner) && pgconn.SafeToRetry(err)
}
