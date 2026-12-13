package app

import (
	"context"
	stderrors "errors"
	"net"
	"os"
	"reflect"
	"time"

	"github.com/pkg/errors"
)

// ShutdownDone signals when the owner can release shared resources.
func (app *App) ShutdownDone() <-chan struct{} { return app.mgr.ShutdownDone() }

// Shutdown will cause the App to begin a graceful shutdown, using
// the provided context for any cleanup operations.
func (app *App) Shutdown(ctx context.Context) error {
	app.requests.Stop()
	return app.mgr.Shutdown(app.Context(ctx))
}

// Preserve both the caller's budget failure and the final cleanup result.
// A timed-out waiter cannot authorize releasing the owner's resources.
func shutdownAndWait(ctx context.Context, owner interface {
	Shutdown(context.Context) error
	ShutdownDone() <-chan struct{}
}) error {
	err := owner.Shutdown(ctx)
	<-owner.ShutdownDone()
	if err != nil && err == ctx.Err() {
		return stderrors.Join(err, owner.Shutdown(context.WithoutCancel(ctx)))
	}
	return err
}

func (app *App) _Shutdown(ctx context.Context) error {
	app.serveOnce.Do(func() {}) // prevent a late launch after joining Serve
	var errs []error
	closeListener := func(l net.Listener, label string) {
		if l == nil {
			return
		}
		if err := l.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, errors.Wrap(err, label))
		}
	}
	if app.swoCallbacks != nil {
		app.swoCallbacks.detach()
	}
	if app.closeStatus != nil {
		app.closeStatus()
	}
	if app.hSrv != nil {
		app.hSrv.Shutdown()
	}

	type shutdownable interface{ Shutdown(context.Context) error }

	shut := func(sh shutdownable, msg string) {
		if sh == nil {
			return
		}
		t := reflect.TypeOf(sh)
		if reflect.ValueOf(sh) == reflect.Zero(t) {
			// check for nil pointer
			return
		}
		err := sh.Shutdown(ctx)
		if err != nil {
			errs = append(errs, errors.Wrap(err, msg))
		}
	}

	if app.sysAPISrv != nil {
		waitCh := make(chan struct{})
		go func() {
			defer close(waitCh)
			app.sysAPISrv.GracefulStop()
		}()
		select {
		case <-ctx.Done():
		case <-waitCh:
		}
		app.sysAPISrv.Stop()
		<-waitCh
	}

	// It's important to shutdown the HTTP server first
	// so things like message responses are handled before
	// shutting down things like the engine or notification manager
	// that would still need to process them.
	smtpDone := make(chan error, 1)
	if app.smtpsrv != nil {
		go func() { smtpDone <- app.smtpsrv.Shutdown(ctx) }()
	} else {
		close(smtpDone)
	}
	if err := app.stopHTTP(ctx); err != nil {
		errs = append(errs, errors.Wrap(err, "HTTP server"))
	}
	if err := <-smtpDone; err != nil {
		errs = append(errs, errors.Wrap(err, "SMTP receiver server"))
	}
	// A server that has not entered Serve yet does not own the prepared socket.
	closeListener(app.l, "close HTTP listener")
	closeListener(app.smtpsrvL, "close SMTP listener")
	closeListener(app.sysAPIL, "close System API listener")
	app.ui.stop()
	if app.engineDone == nil {
		shut(app.Engine, "engine")
	} else {
		if err := shutdownAndWait(ctx, app.Engine); err != nil {
			errs = append(errs, errors.Wrap(err, "engine"))
		}
		<-app.engineDone
	}
	app.riverLogs.Stop()
	app.riverLogs.Wait()
	// The listener and reloader own their final DB reads and log records.
	// Let the waiter time out, but never abandon the actual stop request.
	if app.events != nil {
		if err := app.events.Shutdown(context.WithoutCancel(ctx)); err != nil {
			errs = append(errs, errors.Wrap(err, "event listener"))
		}
	}
	app.serving.Wait()
	shut(app.SessionKeyring, "session keyring")
	shut(app.OAuthKeyring, "oauth keyring")
	shut(app.APIKeyring, "API keyring")
	shut(app.AuthLinkKeyring, "auth link keyring")
	shut(app.NonceStore, "nonce store")
	if app.ConfigStore != nil {
		if err := app.ConfigStore.Shutdown(context.WithoutCancel(ctx)); err != nil {
			errs = append(errs, errors.Wrap(err, "config store"))
		}
	}

	// All callers that can acquire a connection have now joined. A timed
	// transaction finalizer (including database/sql automatic rollback) can
	// still own a borrowed connection. OpenDBFromPool keeps no idle ones.
	for app.db.Stats().InUse != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if app.httpClient != nil {
		app.httpClient.CloseIdleConnections()
	}
	err := app.db.Close()
	if err != nil {
		errs = append(errs, errors.Wrap(err, "close database"))
	}

	if err := ctx.Err(); err != nil {
		errs = append(errs, err)
	}
	return stderrors.Join(errs...)
}

var shutdownSignals = []os.Signal{os.Interrupt}

const shutdownTimeout = time.Minute * 2
