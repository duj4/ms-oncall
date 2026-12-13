package app

import (
	"context"
	"errors"
	"net/http"
)

// Track the entire middleware stack, including panic cleanup, response
// compression and the last synchronous log write. A disconnected client
// or an idle connection need not mean the application has finished.
func (app *App) trackRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !app.requests.Begin() {
			http.Error(w, "server shutting down", http.StatusServiceUnavailable)
			return
		}
		defer app.requests.Done()
		next.ServeHTTP(w, r.WithContext(app.requests.Request(r.Context())))
	})
}

func (app *App) stopHTTP(ctx context.Context) error {
	app.requests.Stop()
	var err error
	if app.srv != nil {
		err = app.srv.Shutdown(ctx)
		if err != nil {
			err = errors.Join(err, app.srv.Close())
		}
	}
	app.requests.Wait()
	return err
}
