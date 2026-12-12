package engine

import (
	"database/sql"

	"github.com/target/goalert/util"
)

type backend struct {
	db *sql.DB

	trackStatus *sql.Stmt
}

func newBackend(db *sql.DB) (*backend, error) {
	p := &util.Prepare{DB: db}

	return &backend{
		db: db,

		trackStatus: p.P(`
			insert into alert_status_subscriptions (channel_id, contact_method_id, alert_id, last_alert_status)
			values ($1, $2, $3, 'triggered')
		`),
	}, p.Err
}
