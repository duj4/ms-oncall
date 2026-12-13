//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const (
	processStopBudget = 3 * time.Second
	outputDrainBudget = 2 * time.Second
	maxCommandOutput  = 16 << 20
)

type processReceipt struct {
	PipeUnverified bool `json:"pipe_unverified,omitempty"`
	Truncated      bool `json:"truncated,omitempty"`
	Started        bool "json:\"started\""
	ExitCode       *int "json:\"exit_code\""
	GroupGone      bool "json:\"process_group_gone\""
	OutputComplete bool "json:\"output_complete\""
}

type streamCapture struct {
	file     *os.File
	done     chan error
	buffer   bytes.Buffer
	overflow bool
}

func (s *streamCapture) Write(p []byte) (int, error) {
	length := len(p)
	if remaining := maxCommandOutput - s.buffer.Len(); length > remaining {
		s.overflow = true
		p = p[:remaining]
	}
	_, _ = s.buffer.Write(p)
	return length, nil
}

type ownedProcess struct {
	cmd    *exec.Cmd
	done   chan struct{}
	err    error
	output [2]*streamCapture
}

// startProcess keeps the actual child and its inherited descriptors in a
// private process group. Wait reaps the leader independently of pipe draining.
func startProcess(env []string, executable string, args ...string) (*ownedProcess, error) {
	p := &ownedProcess{cmd: exec.Command(executable, args...), done: make(chan struct{})}
	p.cmd.Env = env
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var readers, writers [2]*os.File
	started := false
	defer func() {
		for i, writer := range writers {
			if writer != nil {
				_ = writer.Close()
			}
			if !started && readers[i] != nil {
				_ = readers[i].Close()
			}
		}
	}()
	for i := range readers {
		var err error
		readers[i], writers[i], err = os.Pipe()
		if err != nil {
			return nil, err
		}
	}
	p.cmd.Stdout, p.cmd.Stderr = writers[0], writers[1]
	if err := p.cmd.Start(); err != nil {
		return nil, err
	}
	started = true
	for i, reader := range readers {
		stream := &streamCapture{file: reader, done: make(chan error, 1)}
		p.output[i] = stream
		go func() {
			_, err := io.Copy(stream, reader)
			stream.done <- errors.Join(err, reader.Close())
		}()
	}
	go func() {
		p.err = p.cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *ownedProcess) groupGone() bool {
	return errors.Is(syscall.Kill(-p.cmd.Process.Pid, 0), syscall.ESRCH)
}

func (p *ownedProcess) killGroup() error {
	err := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func (p *ownedProcess) finish(ctx context.Context) (processReceipt, error) {
	result := processReceipt{Started: true}
	var err error
	select {
	case <-p.done:
	case <-ctx.Done():
		err = errors.Join(ctx.Err(), p.killGroup())
	}

	reap, cancel := context.WithTimeout(context.Background(), processStopBudget)
	defer cancel()
	select {
	case <-p.done:
		code := p.cmd.ProcessState.ExitCode()
		result.ExitCode = &code
		err = errors.Join(err, p.err)
	case <-reap.Done():
		err = errors.Join(err, errors.New("process leader exit could not be verified"))
	}
	if !p.groupGone() {
		err = errors.Join(err, errors.New("process group survived its leader"), p.killGroup())
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for !p.groupGone() && reap.Err() == nil {
			select {
			case <-reap.Done():
			case <-ticker.C:
			}
		}
	}
	result.GroupGone = p.groupGone()
	if !result.GroupGone {
		err = errors.Join(err, errors.New("process group exit could not be verified"))
	}

	// A descriptor can outlive the group. In that case we close our reader,
	// preserve the work directory, and report incomplete output and ownership.
	drain, stopDrain := context.WithTimeout(context.Background(), outputDrainBudget)
	defer stopDrain()
	result.OutputComplete = true
	for _, stream := range p.output {
		var readErr error
		select {
		case readErr = <-stream.done:
		case <-drain.Done():
			_ = stream.file.Close()
			<-stream.done
			readErr = errors.New("output pipe did not reach EOF")
		}
		if readErr != nil {
			result.PipeUnverified = true
			result.OutputComplete = false
			err = errors.Join(err, readErr)
		}
		if stream.overflow {
			result.Truncated = true
			result.OutputComplete = false
			err = errors.Join(err, errors.New("command output exceeded its capture limit"))
		}
	}
	return result, err
}

func runCommand(ctx context.Context, env []string, executable string, args ...string) (*ownedProcess, processReceipt, error) {
	if err := ctx.Err(); err != nil {
		return nil, processReceipt{}, err
	}
	p, err := startProcess(env, executable, args...)
	if err != nil {
		return nil, processReceipt{}, err
	}
	report, err := p.finish(ctx)
	return p, report, err
}

func (p *ownedProcess) stdout() []byte {
	if p == nil {
		return nil
	}
	return p.output[0].buffer.Bytes()
}

// Forward only after the child has been reaped and no reader depends on a
// user-provided writer. A stalled destination cannot extend the runner's
// budget or prevent resource cleanup. The CLI exits if forwarding times out.
func forwardOutput(ctx context.Context, dst io.Writer, content []byte) error {
	if len(content) == 0 {
		return nil
	}
	written := make(chan error, 1)
	go func() {
		n, err := dst.Write(content)
		if err == nil && n != len(content) {
			err = io.ErrShortWrite
		}
		written <- err
	}()
	select {
	case err := <-written:
		return err
	case <-ctx.Done():
		return fmt.Errorf("forward command output: %w", ctx.Err())
	}
}
