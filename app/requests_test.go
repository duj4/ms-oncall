package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app/lifecycle"
	"github.com/target/goalert/internal/workgroup"
)

func TestRequestChildrenAndPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := new(App)
		exit, child := make(chan struct{}), make(chan struct{})
		handler := a.trackRequests(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			defer func() { <-exit; workgroup.Go(r.Context(), func() { <-child }) }()
			panic(http.ErrAbortHandler)
		}))
		call := func() int {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
			return w.Code
		}
		recovered := make(chan any, 1)
		go func() { defer func() { recovered <- recover() }(); call() }()
		synctest.Wait()
		stop := make(chan error, 1)
		go func() { stop <- a.stopHTTP(t.Context()) }()
		synctest.Wait()
		require.Equal(t, http.StatusServiceUnavailable, call())
		pending := func() {
			synctest.Wait()
			select {
			case <-stop:
				t.Fatal("HTTP request released early")
			default:
			}
		}
		pending()
		close(exit)
		require.Equal(t, http.ErrAbortHandler, <-recovered)
		pending()
		close(child)
		require.NoError(t, <-stop)
		require.NoError(t, a.stopHTTP(t.Context()))
	})
}

func TestRequestAdmissionRace(t *testing.T) {
	var a App
	var returned, rejected atomic.Int32
	gate, release := make(chan struct{}), make(chan struct{})
	handler := a.trackRequests(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		returned.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	var wg sync.WaitGroup
	call := func() {
		<-gate
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		switch w.Code {
		case http.StatusServiceUnavailable:
			rejected.Add(1)
		case http.StatusNoContent:
		default:
			t.Error("unexpected admission status")
		}
	}
	for range 128 {
		wg.Go(call)
	}
	close(gate)
	a.requests.Stop()
	call()
	close(release)
	require.NoError(t, a.stopHTTP(t.Context()))
	before := returned.Load()
	wg.Wait()
	require.Equal(t, before, returned.Load())
	require.Positive(t, rejected.Load())
	require.Equal(t, int32(129), before+rejected.Load())
}

func TestShutdownRejectsPauseAndResume(t *testing.T) {
	m := lifecycle.NewManager(func(context.Context) error { return nil }, func(context.Context) error { return nil }, lifecycle.WithPreparedResources())
	unexpected := func(context.Context) error { t.Fatal("callback after shutdown"); return nil }
	require.NoError(t, m.SetPauseResumer(lifecycle.PauseResumerFunc(unexpected, unexpected)))
	require.NoError(t, m.Shutdown(t.Context()))
	require.NoError(t, m.Shutdown(t.Context()))
	require.ErrorIs(t, m.Pause(t.Context()), lifecycle.ErrShutdown)
	require.ErrorIs(t, m.Resume(t.Context()), lifecycle.ErrShutdown)
}

func TestConfigReadUncertainFailure(t *testing.T) {
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	expired, finish := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer finish()
	foreign, abort := context.WithCancelCause(t.Context())
	abort(errors.New("external stop"))
	fault := &pgconn.PgError{Code: "55P03"}
	for _, ctx := range []context.Context{t.Context(), stopped, expired, foreign} {
		for _, err := range []error{nil, fault, context.Canceled, context.DeadlineExceeded, errors.Join(context.Canceled), errors.Join(context.Canceled, fault)} {
			require.False(t, canceledConfigRead(ctx, true, err))
			require.Equal(t, ctx == stopped && err == context.Canceled, canceledConfigRead(ctx, false, err))
		}
	}
}
