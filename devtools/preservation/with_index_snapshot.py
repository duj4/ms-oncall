#!/usr/bin/env python3
"""Run a foreground verification command with a disposable Git Index.

Run from the root of an isolated, full checkout after Preservation START.
For example:

    python3 devtools/preservation/with_index_snapshot.py -- make help
    python3 devtools/preservation/with_index_snapshot.py -- env GIT_OPTIONAL_LOCKS=0 git --no-optional-locks diff --check

Index refreshes made by Git descendants apply to the snapshot. Keep authorized
staging outside this command. Use it for tools that operate on a single checkout
and inherit their environment. Use it with non-interactive commands that wait
for their subprocesses. Ctrl-C waits for the command to finish before checking
the Index and releasing temporary state. The enclosing Preservation window
still governs the repository.
"""

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


BLOCKED = 125
GIT_LAYOUT_ENV = (
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
)


def index_identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def read_index(path):
    lock = path.with_name("index.lock")
    if os.path.lexists(lock):
        raise RuntimeError(f"Index lock exists at {lock}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise RuntimeError(f"expected a regular Index at {path}")
        data = source.read()
        after = os.fstat(source.fileno())
    identity = index_identity(before)
    if (identity != index_identity(after)
            or identity != index_identity(path.lstat())
            or os.path.lexists(lock)):
        raise RuntimeError(f"Index changed while capturing {path}")
    return identity, data


def require_full_index(gitdir):
    if next(gitdir.glob("sharedindex.*"), None) is not None:
        raise RuntimeError(f"shared Index storage present at {gitdir}")


def wait_for_command(command, env):
    process = subprocess.Popen(command, env=env, start_new_session=True)
    interrupted = False
    while True:
        try:
            result = process.wait()
            break
        except KeyboardInterrupt:
            # Keep the snapshot available to the foreground command and its
            # subprocesses while the command finishes in its own session.
            interrupted = True
    if interrupted:
        return 130
    return result if result >= 0 else 128 - result


@contextmanager
def temporary_index(repo, data):
    temp_root = Path(os.environ.get("TMPDIR", ""))
    if not temp_root.is_absolute():
        raise RuntimeError("set TMPDIR to the approved absolute temporary directory")
    temp_root = temp_root.resolve(strict=True)
    if temp_root == repo or repo in temp_root.parents:
        raise RuntimeError("TMPDIR must be outside the checkout")

    try:
        config_count = int(os.environ.get("GIT_CONFIG_COUNT", "0"))
        if config_count < 0:
            raise ValueError
    except ValueError:
        raise RuntimeError("invalid GIT_CONFIG_COUNT") from None

    with tempfile.TemporaryDirectory(prefix="git-index-snapshot-", dir=temp_root) as scratch:
        private = Path(scratch) / "index"
        private.write_bytes(data)
        env = {
            **os.environ,
            "GIT_INDEX_FILE": str(private),
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_CONFIG_COUNT": str(config_count + 1),
            f"GIT_CONFIG_KEY_{config_count}": "core.splitIndex",
            f"GIT_CONFIG_VALUE_{config_count}": "false",
        }
        yield private, env


def run(command):
    if any(name in os.environ for name in GIT_LAYOUT_ENV):
        raise RuntimeError("unset Git layout overrides before taking an Index snapshot")

    repo = Path.cwd()
    gitdir = repo / ".git"
    if (not gitdir.is_dir() or gitdir.is_symlink()
            or os.path.lexists(gitdir / "commondir")):
        raise RuntimeError("run from the root of an isolated, full checkout")
    require_full_index(gitdir)

    live = gitdir / "index"
    original = read_index(live)
    with temporary_index(repo, original[1]) as (_, env):
        try:
            return wait_for_command(command, env)
        finally:
            if read_index(live) != original:
                raise RuntimeError(f"live Index changed during verification at {live}")
            require_full_index(gitdir)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    command = parser.parse_args().command
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        parser.error("provide a verification command after --")
    try:
        return run(command)
    except (OSError, RuntimeError) as error:
        print(f"Preservation HOLD: {error}", file=sys.stderr)
        return BLOCKED


if __name__ == "__main__":
    sys.exit(main())
