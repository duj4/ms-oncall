package twilio

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/internal/workgroup"
	"github.com/target/goalert/util/log"
)

func TestVoiceLateError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g workgroup.Group
		var b bytes.Buffer
		logger := log.NewLogger()
		logger.SetOutput(&b)
		require.True(t, g.Begin())
		ctx, cancel := context.WithCancel(g.Request(logger.BackgroundContext()))
		release := make(chan struct{})
		err := doDeadline(ctx, func() error {
			<-release
			return errors.Join(context.Canceled, errors.New("write failed"))
		})
		require.ErrorIs(t, err, errVoiceTimeout)
		cancel()
		g.Stop()
		g.Done()
		joined := make(chan struct{})
		go func() { g.Wait(); close(joined) }()
		synctest.Wait()
		select {
		case <-joined:
			t.Fatal("lost late result")
		default:
		}
		close(release)
		<-joined
		require.Contains(t, b.String(), "write failed")
	})
}
