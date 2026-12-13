package sqlutil

import (
	"context"
	"errors"
	"reflect"

	"github.com/jackc/pgx/v5/pgconn"
)

// CanceledBeforeSend checks the concrete error chain returned by pgx.
// pgx 5.10 returns context.Canceled directly for an interrupted read, or
// errTimeout -> contextAlreadyDoneError -> Canceled before sending. Neither
// errors.Is nor SafeToRetry alone excludes joined errors and deadlines.
func CanceledBeforeSend(err error) bool {
	if !pgErrorType(err, "errTimeout") {
		return false
	}
	inner := errors.Unwrap(err)
	return pgErrorType(inner, "contextAlreadyDoneError") &&
		errors.Unwrap(inner) == context.Canceled &&
		pgconn.Timeout(err) && !pgconn.Timeout(inner) && pgconn.SafeToRetry(err)
}

// Both wrappers are private in the pinned pgx. A different driver shape
// must fail closed, even when it implements Timeout or SafeToRetry.
func pgErrorType(err error, name string) bool {
	t := reflect.TypeOf(err)
	return t != nil && t.Kind() == reflect.Pointer && t.Elem().PkgPath() == reflect.TypeFor[pgconn.PgError]().PkgPath() && t.Elem().Name() == name
}
