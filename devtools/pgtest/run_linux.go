//go:build linux

package pgtest

import (
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type runGrant struct {
	Identity  Identity
	Pattern   string
	Directory fileID
	Socket    fileID
	Package   string
	Group     int
}

type fileID struct{ Device, Inode uint64 }

func identify(info os.FileInfo) fileID {
	attr := info.Sys().(*syscall.Stat_t)
	return fileID{uint64(attr.Dev), uint64(attr.Ino)}
}

func (a *Admission) grantPath() string {
	return filepath.Join(a.id.SocketDir, ".test-run")
}

// PublishRun binds this instance to a Go test process group and selection.
// The Runner holds the record lock until all supervised test processes exit.
func (a *Admission) PublishRun(pattern, packageDir string, group int) (*os.File, error) {
	if err := a.checkSocket(); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(a.id.SocketDir, ".pending-run-")
	if err != nil {
		return nil, ErrRun
	}
	defer func() { _ = os.Remove(f.Name()) }()
	lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	g := runGrant{Identity: a.id, Pattern: pattern, Group: group, Package: packageDir,
		Directory: identify(a.directory), Socket: identify(a.socket)}
	if unix.FcntlFlock(f.Fd(), unix.F_SETLK, &lock) != nil ||
		json.NewEncoder(f).Encode(g) != nil || os.Link(f.Name(), a.grantPath()) != nil {
		_ = f.Close()
		return nil, ErrRun
	}
	return f, nil
}

func (a *Admission) testRun() (string, error) {
	if err := a.checkSocket(); err != nil {
		return "", err
	}
	// Go can start its test binary before the Runner publishes the group.
	deadline := time.Now().Add(time.Second)
	for {
		fd, err := unix.Open(a.grantPath(), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err == nil {
			f := os.NewFile(uintptr(fd), a.grantPath())
			defer func() { _ = f.Close() }()
			return a.verifyGrant(f)
		}
		if !errors.Is(err, os.ErrNotExist) || time.Now().After(deadline) {
			return "", ErrRun
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (a *Admission) verifyGrant(f *os.File) (string, error) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return "", ErrRun
	}
	var grant runGrant
	dec := json.NewDecoder(io.LimitReader(f, 64*1024))
	dec.DisallowUnknownFields()
	if dec.Decode(&grant) != nil || dec.Decode(new(any)) != io.EOF || grant.Identity != a.id ||
		grant.Pattern == "" || grant.Directory != identify(a.directory) || grant.Socket != identify(a.socket) {
		return "", ErrRun
	}
	group, err := unix.Getpgid(0)
	if err != nil || grant.Group <= 1 || grant.Group != group || grant.Group != os.Getppid() {
		return "", ErrRun
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", ErrRun
	}
	cwd, err = filepath.EvalSymlinks(cwd)
	if err != nil || cwd != grant.Package {
		return "", ErrRun
	}

	// F_GETLK returns the kernel's PID for the writer, not a claimed PID
	// in the file. Require the actual Go command's parent to own this lock.
	lock := unix.Flock_t{Type: unix.F_RDLCK, Whence: io.SeekStart}
	if unix.FcntlFlock(f.Fd(), unix.F_GETLK, &lock) != nil || lock.Type != unix.F_WRLCK ||
		lock.Pid <= 1 || procParent(grant.Group) != int(lock.Pid) {
		return "", ErrRun
	}
	runner, err := buildinfo.ReadFile("/proc/" + strconv.Itoa(int(lock.Pid)) + "/exe")
	if err != nil || runner.Path != "github.com/target/goalert/devtools/pgtest/cmd/pgtest" {
		return "", ErrRun
	}
	return grant.Pattern, nil
}

func procParent(pid int) int {
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return 0
	}
	for line := range strings.SplitSeq(string(status), "\n") {
		if parent, found := strings.CutPrefix(line, "PPid:"); found {
			pid, _ := strconv.Atoi(strings.TrimSpace(parent))
			return pid
		}
	}
	return 0
}
