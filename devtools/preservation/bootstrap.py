"""Create one isolated checkout, preserve its pre-Git state, then verify it."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


COLLECTOR_SHA256 = "9b1e4bd2c522467a77308c8caa7eac3912433fa491a898910f99e104c6058afd"
TEMP_ROOT = Path("/home/dujas/codex-tmp")


class Stop(RuntimeError):
    """A failed bootstrap is terminal for this checkout and evidence directory."""


def require(condition, message):
    if not condition:
        raise Stop(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def encode_json(data):
    return (json.dumps(data, sort_keys=True, ensure_ascii=True) + "\n").encode()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create_evidence(path, data):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def canonical(path):
    require(path.is_absolute() and path.resolve() == path, f"expected a canonical absolute path: {path}")
    return path


def load_collector(path):
    path = canonical(path)
    source = path.read_bytes()
    require(sha256(source) == COLLECTOR_SHA256, "approved collector SHA-256 mismatch")
    collector = {}
    exec(compile(source, str(path), "exec"), collector)
    return collector


@contextmanager
def isolated_git_environment():
    inherited = {key: value for key, value in os.environ.items() if key.startswith("GIT_")}
    local = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    for key in inherited:
        del os.environ[key]
    os.environ.update(local)
    try:
        yield
    finally:
        for key in local:
            del os.environ[key]
        os.environ.update(inherited)


def capture_mounts(checkout):
    """Keep the backing mount and any mounted paths inside the checkout."""
    ancestors = []
    nested = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mountpoint = Path(re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), line.split()[4]))
        if checkout.is_relative_to(mountpoint):
            ancestors.append((len(mountpoint.parts), line))
        elif mountpoint.is_relative_to(checkout):
            nested.append(line)
    require(ancestors, "cannot identify the backing mount")
    depth = max(depth for depth, _ in ancestors)
    return {
        "namespace": os.readlink("/proc/self/ns/mnt"),
        "backing_mounts": [line for level, line in ancestors if level == depth],
        "nested_mounts": nested,
    }


class Bootstrap:
    def __init__(self, args, collector):
        self.args = args
        self.collector = collector
        self.log = args.evidence / "events.jsonl"
        self.phase = "NEW"
        self.sequence = 0
        self.clone_result = None
        self.clone_logged = False
        self.manifest = None

    def record(self, event, **details):
        entry = {
            "seq": self.sequence + 1,
            "time": subprocess.check_output(
                ["date", "+%Y-%m-%d %H:%M:%S %:z"],
                env={**os.environ, "TZ": "Asia/Shanghai"}, text=True,
            ).strip(),
            "event": event,
            **details,
        }
        with self.log.open("ab") as stream:
            stream.write(encode_json(entry))
            stream.flush()
            os.fsync(stream.fileno())
        self.sequence += 1
        self.phase = event

    def clone(self, command):
        env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
        result = subprocess.run(command, env=env, capture_output=True, timeout=600)
        return {
            "argv": command,
            "GIT_OPTIONAL_LOCKS": "0",
            "exit_code": result.returncode,
            "stdout": os.fsdecode(result.stdout),
            "stderr": os.fsdecode(result.stderr),
        }

    def log_clone_result(self):
        if self.clone_result is not None and not self.clone_logged:
            self.record("CLONE_RESULT", **self.clone_result)
            self.clone_logged = True

    def capture_original(self):
        checkout = self.args.checkout
        gitdir = checkout / ".git"
        index = gitdir / "index"
        require(self.phase == "CLONE_REQUESTED", "original collection called out of order")
        require(stat.S_ISDIR(gitdir.lstat().st_mode), "clone has no independent .git directory")
        require(stat.S_ISREG(index.lstat().st_mode), "clone has no regular index")
        index_info, index_bytes = self.collector["raw_indexes"]([str(checkout)])
        raw_index = index_bytes.get(str(checkout), b"")
        require(len(raw_index) >= 12 and raw_index.startswith(b"DIRC"), "original Git index is missing or incomplete")
        self.log_clone_result()
        self.record("INDEX_CAPTURED", sha256=sha256(raw_index))

        for name in ("index.lock", "commondir", "objects/info/alternates", "objects/info/http-alternates"):
            require(not os.path.lexists(gitdir / name), f"unsupported Git storage: {name}")
        require(not list(gitdir.glob("sharedindex.*")), "split index is unsupported")
        require(stat.S_ISDIR((gitdir / "objects").lstat().st_mode), "Git object storage is missing")
        require(stat.S_ISDIR((gitdir / "refs").lstat().st_mode), "Git refs directory is missing")
        require(stat.S_ISREG((gitdir / "config").lstat().st_mode), "Git configuration is missing")
        mounts = capture_mounts(checkout)
        require(not mounts["nested_mounts"], "unexpected mount inside newly cloned checkout")
        entries = self.collector["fs_snapshot"]([str(checkout)])
        require(str(checkout) in entries and str(gitdir) in entries, "incomplete filesystem inventory")
        require(not any(item.get("absent") for item in entries.values()), "entry disappeared during original collection")
        require(
            not any(Path(path).name == ".git" and path != str(gitdir) for path in entries),
            "unsupported nested Git storage",
        )
        metadata = index_info[str(checkout)]
        require(
            all(entries.get(str(index), {}).get(key) == value for key, value in metadata.items()
                if key not in ("path", "bytes"))
            and entries[str(index)]["size"] == metadata["bytes"],
            "index identity differs between raw and filesystem collection",
        )

        refs_root = gitdir / "refs"
        identity_paths = [gitdir / "HEAD"]
        identity_paths += [Path(path) for path, item in entries.items()
                           if Path(path).is_relative_to(refs_root) and item["type"] != stat.S_IFDIR]
        if str(gitdir / "packed-refs") in entries:
            identity_paths.append(gitdir / "packed-refs")
        refs = {}
        for path in identity_paths:
            identity = entries.get(str(path), {})
            require(identity.get("type") == stat.S_IFREG and "sha256" in identity,
                    f"missing or unsupported ref identity: {path.relative_to(gitdir)}")
            data = path.read_bytes()
            require(sha256(data) == identity["sha256"], "ref changed during original collection")
            refs[str(path.relative_to(gitdir))] = data.hex()
        require(refs["HEAD"], "clone has an empty HEAD")
        require(len(refs) > 1, "clone has no loose or packed refs")
        require(self.collector["raw_indexes"]([str(checkout)]) == (index_info, index_bytes),
                "index changed during original collection")
        self.record("FILESYSTEM_CAPTURED", entries=len(entries))
        return {
            "index.raw": raw_index,
            "index.json": encode_json(index_info),
            "filesystem.json": encode_json(entries),
            "head-and-refs.json": encode_json(refs),
            "mounts.json": encode_json(mounts),
        }

    def persist_original(self, files):
        require(self.phase == "FILESYSTEM_CAPTURED", "raw evidence persistence called out of order")
        self.manifest = {name: sha256(data) for name, data in files.items()}
        for name, data in files.items():
            create_evidence(self.args.evidence / name, data)
        create_evidence(self.args.evidence / "original-manifest.json", encode_json(self.manifest))
        sync_directory(self.args.evidence)
        self.record("ORIGINAL_PERSISTED", manifest_sha256=sha256(encode_json(self.manifest)))

    def verify_identity(self):
        require(self.phase == "ORIGINAL_PERSISTED",
                "GIT GATE CLOSED: original Index and filesystem evidence must be persisted first")
        evidence = self.args.evidence
        require(
            (evidence / "original-manifest.json").read_bytes() == encode_json(self.manifest)
            and all(sha256((evidence / name).read_bytes()) == digest for name, digest in self.manifest.items()),
            "original evidence changed before Git identity verification",
        )
        self.record("GIT_GATE_OPEN")
        identity = self.identity_query("rev-parse", "HEAD", "HEAD^{tree}").splitlines()
        require(len(identity) == 2 and identity[0] == self.args.parent, "parent mismatch")
        require(identity[1] == self.args.tree, "tree mismatch")
        branch = self.identity_query("symbolic-ref", "--quiet", "--short", "HEAD").strip()
        require(branch == self.args.branch, "branch mismatch")
        ordered_parents = self.identity_query("rev-parse", "HEAD^@").splitlines()
        self.identity_query("show-ref", "--head")
        self.identity_query("worktree", "list", "--porcelain")
        status = self.identity_query("status", "--porcelain=v1", "--untracked-files=all", "--ignored=matching")
        require(not status, "new checkout has unexpected working-tree entries")
        after_index, after_raw = self.collector["raw_indexes"]([str(self.args.checkout)])
        require(
            encode_json(after_index) == (evidence / "index.json").read_bytes()
            and after_raw.get(str(self.args.checkout)) == (evidence / "index.raw").read_bytes(),
            "original Git index changed during identity verification",
        )
        self.record("IDENTITY_VERIFIED", branch=branch, parent=identity[0], tree=identity[1],
                    ordered_parents=ordered_parents)

    def identity_query(self, *args):
        require(self.phase in ("GIT_GATE_OPEN", "GIT_RESULT"),
                "GIT GATE CLOSED: identity subcommand refused")
        result = self.collector["rogit"](self.args.checkout, *args)
        self.record("GIT_RESULT", **result)
        require(result["exit_code"] == 0, f"git {args[0]} failed")
        return result["stdout"]

    def run(self):
        require(self.phase == "NEW", "bootstrap can run only once")
        args = self.args
        args.evidence.mkdir(mode=0o700)
        sync_directory(args.evidence.parent)
        try:
            formal = args.formal_start.read_bytes()
            require(formal, "formal START evidence is empty")
            self.record("PREREQUISITES", formal_start=str(args.formal_start),
                        formal_sha256=sha256(formal), source=str(args.source), checkout=str(args.checkout),
                        branch=args.branch, parent=args.parent, tree=args.tree)
            sync_directory(args.evidence)
            command = ["git", "--no-optional-locks", "clone", "--template=", "--no-local",
                       "--upload-pack=env GIT_OPTIONAL_LOCKS=0 git --no-optional-locks upload-pack",
                       "--branch", args.branch, "--",
                       str(args.source), str(args.checkout)]
            with isolated_git_environment():
                self.record("CLONE_REQUESTED", argv=command, GIT_OPTIONAL_LOCKS="0")
                self.clone_result = self.clone(command)
                require(self.clone_result["exit_code"] == 0, "git clone failed")
                self.persist_original(self.capture_original())
                self.verify_identity()
        except (Exception, KeyboardInterrupt) as error:
            self.log_clone_result()
            self.record("STOP", reason=str(error))
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "checkout", "evidence", "collector", "formal-start"):
        parser.add_argument("--" + arg, type=Path, required=True)
    for arg in ("branch", "parent", "tree"):
        parser.add_argument("--" + arg, required=True)
    args = parser.parse_args()

    try:
        for path in (args.source, args.checkout, args.evidence, args.formal_start):
            canonical(path)
        for path in (args.checkout, args.evidence):
            require(path != TEMP_ROOT and path.is_relative_to(TEMP_ROOT), "outputs must be under codex-tmp")
            require(path.parent.is_dir() and not os.path.lexists(path), f"destination must be new: {path}")
        require(args.checkout.parent == args.evidence.parent and args.checkout != args.evidence,
                "checkout and evidence must be separate siblings")
        require(not args.checkout.parent.is_relative_to(args.source)
                and not args.source.is_relative_to(args.checkout.parent), "clone source overlaps task outputs")
        require(args.source.is_dir(), "expected a local directory as clone source")
        require(args.formal_start.is_file(), "formal START record must exist")
        require(args.branch and not args.branch.startswith("-") and "\n" not in args.branch, "invalid branch")
        for oid in (args.parent, args.tree):
            require(bool(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid)), "invalid canonical Git object ID")
        Bootstrap(args, load_collector(args.collector)).run()
    except (Stop, OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        print(f"STOP: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
