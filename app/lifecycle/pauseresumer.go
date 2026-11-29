package lifecycle

import (
	"context"

	"errors"
	"fmt"
)

// A PauseResumer controls the work of a lifecycle participant.
type PauseResumer interface {
	// Pause returns nil only after work has stopped. On error the
	// transition owner may call Resume to undo any partial pause.
	Pause(context.Context) error

	// Resume returns nil only after restoring normal operation. It must
	// tolerate retries and a Pause that only partially completed.
	Resume(context.Context) error
}

type prFunc struct{ pause, resume func(context.Context) error }

func (p prFunc) Pause(ctx context.Context) error  { return p.pause(ctx) }
func (p prFunc) Resume(ctx context.Context) error { return p.resume(ctx) }

var _ PauseResumer = prFunc{}

// PauseResumerFunc is a convenience method that takes a pause and resume func
// and returns a PauseResumer.
func PauseResumerFunc(pause, resume func(context.Context) error) PauseResumer {
	return prFunc{pause: pause, resume: resume}
}

// MultiPauseResume runs the participants in parallel and joins all callbacks.
// The owning Manager compensates a failed pause with a fresh Resume budget.
func MultiPauseResume(pr ...PauseResumer) PauseResumer {
	pause := func(ctx context.Context) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		return runParticipants(pr, func(p PauseResumer) error {
			err := p.Pause(ctx)
			if err != nil {
				cancel()
				return fmt.Errorf("pause participant: %w", err)
			}
			return nil
		})
	}
	resume := func(ctx context.Context) error {
		return runParticipants(pr, func(p PauseResumer) error {
			if err := p.Resume(ctx); err != nil {
				return fmt.Errorf("resume participant: %w", err)
			}
			return nil
		})
	}
	return PauseResumerFunc(pause, resume)
}

func runParticipants(pr []PauseResumer, operation func(PauseResumer) error) error {
	results := make(chan error, len(pr))
	for _, p := range pr {
		go func() { results <- operation(p) }()
	}
	var errs []error
	for range pr {
		if err := <-results; err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
