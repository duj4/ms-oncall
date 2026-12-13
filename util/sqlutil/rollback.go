package sqlutil

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/target/goalert/util/log"
)

// Rollback will roll back the transaction, logging any potential errors other than ErrTxDone and ErrConnDone,
// which are expected.
//
// Primarily, it's intended to be used with defer as an alternative to calling defer tx.Rollback() which
// ignores ALL errors.
func Rollback(ctx context.Context, errMsg string, tx *sql.Tx) {
	err := tx.Rollback()
	switch err {
	case nil, sql.ErrTxDone, sql.ErrConnDone:
	default:
		log.Log(ctx, fmt.Errorf("%s: tx rollback: %w", errMsg, err))
	}
}

type Tx interface {
	Rollback(ctx context.Context) error
}

// RollbackContext provides the same functionality as Rollback, but for a pgx.Tx.
func RollbackContext(ctx context.Context, errMsg string, tx Tx) {
	err := tx.Rollback(ctx)
	switch err {
	case nil, pgx.ErrTxClosed:
	default:
		log.Log(ctx, fmt.Errorf("%s: tx rollback: %w", errMsg, err))
	}
}
