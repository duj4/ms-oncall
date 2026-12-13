package message

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
	"github.com/target/goalert/util/log"
)

func TestWaitForSendersJoinsAfterCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var output bytes.Buffer
		logger := log.NewLogger()
		logger.SetOutput(&output)
		ctx, cancel := context.WithCancel(logger.BackgroundContext())
		results := make(chan error)
		done := make(chan error, 1)
		go func() { done <- waitForSenders(ctx, results, 2) }()
		results <- nil
		cancel()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("released the shared connection before the last sender")
		default:
		}
		results <- errors.Join(context.Canceled, errors.New("late sender failure"))
		require.Error(t, <-done)
		require.Contains(t, output.String(), "late sender failure")
	})
}
