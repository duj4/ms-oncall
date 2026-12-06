//go:build !linux

package pgtest

import "os"

func (a *Admission) PublishRun(string, string, int) (*os.File, error) { return nil, ErrRun }
func (a *Admission) testRun() (string, error)                         { return "", ErrRun }
