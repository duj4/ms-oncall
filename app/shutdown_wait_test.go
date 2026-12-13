package app

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/app/lifecycle"
)

func TestShutdownAndWaitPreservesLateFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		fault := errors.New("failed to release a resource")
		manager := lifecycle.NewManager(nil, func(ctx context.Context) error {
			close(entered)
			<-release
			return errors.Join(ctx.Err(), fault)
		}, lifecycle.WithPreparedResources())
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		result := make(chan error, 1)
		go func() { result <- shutdownAndWait(ctx, manager) }()
		<-entered
		synctest.Wait()
		select {
		case <-result:
			t.Error("owner released a resource while cleanup was running")
		default:
		}
		close(release)
		err := <-result
		require.ErrorIs(t, err, fault)
		require.ErrorIs(t, err, context.Canceled)
	})
}
