"""Verify and seal the final state of one quiesced, independent checkout."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from bootstrap import capture_mounts, create_evidence, encode_json, load_collector, sync_directory
from with_index_snapshot import BLOCKED, GIT_LAYOUT_ENV, read_index, require_full_index, temporary_index


INDEX_FIELDS = ("device", "inode", "st_mode", "uid", "gid", "size", "mtime_ns", "ctime_ns")
EVIDENCE_FILES = (
    "index-before.raw", "index-after.raw", "index-after.json", "filesystem-before.json",
    "filesystem-after.json", "verification.json",
)
GIT_OVERRIDES = (*GIT_LAYOUT_ENV, "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                 "GIT_NAMESPACE", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
                 "GIT_SHALLOW_FILE", "GIT_GRAFT_FILE")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def record(directory, name, value):
    create_evidence(directory / name, encode_json(value))
    sync_directory(directory)


def index_info(snapshot):
    identity, raw = snapshot
    return {"sha256": digest(raw), **dict(zip(INDEX_FIELDS, identity))}


def timestamp():
    return subprocess.check_output(
        ["date", "+%Y-%m-%d %H:%M:%S %:z"],
        env={**os.environ, "TZ": "Asia/Shanghai"}, text=True,
    ).strip()


def layout(repo):
    gitdir = repo / ".git"
    require(not any(name in os.environ for name in GIT_OVERRIDES), "Git storage or config override present")
    require(gitdir.is_dir() and not gitdir.is_symlink(), "expected an independent .git directory")
    for name in ("commondir", "worktrees", "shallow", "objects/info/alternates", "objects/info/http-alternates"):
        require(not os.path.lexists(gitdir / name), f"unsupported Git layout at {name}")
    require(not any((gitdir / "objects/pack").glob("*.promisor")), "partial Git object storage is unsupported")
    for name in ("objects", "objects/info", "refs"):
        path = gitdir / name
        require(path.is_dir() and not path.is_symlink(), f"missing or shared Git storage at {name}")
    require_full_index(gitdir)
    return gitdir


def filesystem(repo, gitdir, collect):
    mounts = capture_mounts(repo)
    require(not mounts["nested_mounts"], "mounted paths inside this checkout are unsupported")
    entries = collect([repo])
    require(str(repo) in entries and str(gitdir / "index") in entries, "incomplete filesystem evidence")
    for name, item in entries.items():
        path = Path(name)
        require(not item.get("absent"), f"path disappeared during filesystem collection: {name}")
        if path.is_relative_to(gitdir):
            kind = item["type"]
            require(kind in (stat.S_IFDIR, stat.S_IFREG), f"unsupported Git storage entry: {name}")
            if kind == stat.S_IFREG:
                require(path.lstat().st_nlink == 1, f"shared Git storage entry: {name}")
        elif path != gitdir:
            require(path.name != ".git", f"nested Git storage: {name}")
    return {"entries": entries, "mounts": mounts}


def git_checks(repo, env, expected, files, commands):
    env = {**env, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"}

    def git(*args, discard_stdout=False):
        argv = ["git", "--no-optional-locks", "-C", str(repo),
                "-c", "core.fileMode=true", "-c", "core.fsmonitor=false",
                "-c", "core.ignoreStat=false", "-c", "core.trustctime=true", *args]
        command = {"argv": argv, "exit": None}
        commands.append(command)
        stdout = subprocess.DEVNULL if discard_stdout else subprocess.PIPE
        result = subprocess.run(argv, env=env, stdout=stdout, stderr=subprocess.PIPE)
        command.update(exit=result.returncode, stdout=None if discard_stdout else os.fsdecode(result.stdout),
                       stderr=os.fsdecode(result.stderr))
        require(result.returncode == 0, f"git {args[0]} exited {result.returncode}")
        return result.stdout

    gitdir = str(repo / ".git")
    require(git("rev-parse", "--path-format=absolute", "--show-toplevel", "--absolute-git-dir",
                "--git-common-dir").decode().splitlines() == [str(repo), gitdir, gitdir],
            "Git resolved a different worktree or storage path")
    require(git("rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines() ==
            [expected["head"], expected["head_tree"]], "unexpected HEAD or committed Tree")
    require(git("rev-parse", "--symbolic-full-name", "HEAD").decode().strip() == expected["ref"],
            "unexpected HEAD ref")
    git("show-ref", "--head")
    git("worktree", "list", "--porcelain")
    for option in ("-v", "-f"):
        require(all(row.startswith(b"H ") for row in git("ls-files", option, "-z").split(b"\0") if row),
                "unsupported Index flags or non-stage-zero entry")
    tracked = git("ls-files", "--stage", "-z")
    for row in filter(None, tracked.split(b"\0")):
        header, name = row.split(b"\t", 1)
        mode, _, stage = header.split()
        item = files["entries"].get(str(repo / os.fsdecode(name)), {})
        require(stage == b"0", f"unmerged Index path: {os.fsdecode(name)}")
        if mode == b"120000":
            require(item.get("type") == stat.S_IFLNK, f"unexpected file type: {os.fsdecode(name)}")
        else:
            expected_mode = {b"100644": 0o644, b"100755": 0o755}.get(mode)
            require(expected_mode is not None and item.get("type") == stat.S_IFREG
                    and item.get("mode") == expected_mode, f"unexpected mode or file type: {os.fsdecode(name)}")
    require(not git("ls-files", "--others", "-z"), "unexpected untracked or ignored paths")
    git("diff", "--cached", "--exit-code", "--no-ext-diff", "--no-textconv", expected["staged_tree"], "--",
        discard_stdout=True)
    git("diff", "--exit-code", "--no-ext-diff", "--no-textconv", "--", discard_stdout=True)
    git("diff", "--cached", "--check", "--")
    git("fsck", "--full", "--no-dangling")


def verify_evidence(repo, evidence, receipt, current):
    """Verify actual persisted evidence and confirm the live Index in a non-Git read."""
    require(json.loads((evidence / "receipt.json").read_bytes()) == receipt, "receipt changed")
    data = (evidence / "manifest.json").read_bytes()
    require(digest(data) == receipt["manifest_sha256"], "manifest hash differs from receipt")
    manifest = json.loads(data)
    require(set(manifest) == set(EVIDENCE_FILES), "incomplete evidence manifest")
    for name, expected in manifest.items():
        require(digest((evidence / name).read_bytes()) == expected, f"evidence hash differs: {name}")
    require(receipt["checkout"] == str(repo), "receipt checkout differs")
    index = layout(repo) / "index"
    require(index_info(current) == receipt["index"], "Index metadata or hash differs from receipt")
    require(all(read_index(evidence / name)[1] == current[1]
                for name in ("index-before.raw", "index-after.raw")), "raw Index differs from receipt")
    require(read_index(index) == current, "live Index changed after final snapshot")


def verify_frozen_index(repo, evidence, receipt_sha256):
    require(receipt_sha256 and re.fullmatch(r"[0-9a-f]{64}", receipt_sha256),
            "require receipt hash from a successful freeze command")
    require(not (evidence / "hold.json").exists(), "prior END is on HOLD")
    seal = json.loads((evidence / "seal.json").read_bytes())
    raw = (evidence / "receipt.json").read_bytes()
    require(seal == {"proposed_receipt_sha256": receipt_sha256} and digest(raw) == receipt_sha256,
            "receipt hash differs from the successful freeze binding")
    verify_evidence(repo, evidence, json.loads(raw), read_index(layout(repo) / "index"))


def freeze(repo, evidence, expected, collect):
    """Keep both Index samples even when Git fails or the samples disagree."""
    gitdir = layout(repo)
    index = gitdir / "index"
    initial = read_index(index)
    create_evidence(evidence / "index-before.raw", initial[1])
    before = filesystem(repo, gitdir, collect)
    record(evidence, "filesystem-before.json", before)
    require(read_index(index) == initial, "Index changed while collecting pre-Git filesystem evidence")
    commands = []
    private_result = {}
    try:
        with temporary_index(repo, initial[1]) as (private, env):
            try:
                git_checks(repo, env, expected, before, commands)
            finally:
                private_result = {"path": str(private)}
                if private.is_file():
                    private_result["sha256"] = digest(private.read_bytes())
                    private_result["changed"] = private_result["sha256"] != digest(initial[1])
    finally:
        record(evidence, "verification.json", {"commands": commands, "private_index": private_result,
                                               "expected": expected, "before": index_info(initial)})
        final = read_index(index)
        create_evidence(evidence / "index-after.raw", final[1])
        record(evidence, "index-after.json", index_info(final))
        require(final == initial, "canonical Index changed during Git verification")
    after = filesystem(repo, gitdir, collect)
    record(evidence, "filesystem-after.json", after)
    require(after == before, "checkout filesystem or mount changed during verification")
    manifest = {name: digest((evidence / name).read_bytes()) for name in EVIDENCE_FILES}
    record(evidence, "manifest.json", manifest)
    receipt = {"checkout": str(repo), "index": index_info(final),
               "manifest_sha256": digest((evidence / "manifest.json").read_bytes()),
               "time": timestamp(), "time_source": "Asia/Shanghai"}
    record(evidence, "receipt.json", receipt)
    require(filesystem(repo, gitdir, collect) == after, "checkout changed after final evidence was persisted")
    verify_evidence(repo, evidence, receipt, final)
    receipt_sha256 = digest(encode_json(receipt))
    record(evidence, "seal.json", {"proposed_receipt_sha256": receipt_sha256})
    require(filesystem(repo, gitdir, collect) == after, "checkout changed while persisting the seal")
    verify_frozen_index(repo, evidence, receipt_sha256)
    return receipt_sha256


def record_hold(repo, evidence, reason):
    failure = {"status": "HOLD", "reason": reason}
    if (evidence / "index-before.raw").is_file():
        try:
            observed = read_index(repo / ".git/index")
            create_evidence(evidence / "index-at-hold.raw", observed[1])
            failure["index_at_hold"] = index_info(observed)
        except (OSError, RuntimeError) as error:
            failure["index_at_hold_error"] = str(error)
    record(evidence, "hold.json", failure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("freeze", "verify-index"))
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--collector", type=Path)
    parser.add_argument("--head")
    parser.add_argument("--head-tree")
    parser.add_argument("--staged-tree")
    parser.add_argument("--ref", help="Expected full branch ref, or HEAD for a detached checkout")
    parser.add_argument("--receipt-sha256", help="Hash printed by a successful freeze")
    parser.add_argument("--quiesced", action="store_true", help="Confirm that all checkout writers have stopped")
    args = parser.parse_args()
    evidence = args.evidence
    created = False
    try:
        for path in (args.checkout, evidence):
            require(path.is_absolute() and path == path.resolve(), "expected canonical absolute paths")
        require(not evidence.is_relative_to(args.checkout), "evidence must be outside the checkout")
        if args.operation == "verify-index":
            verify_frozen_index(args.checkout, evidence, args.receipt_sha256)
        else:
            ids = (args.head, args.head_tree, args.staged_tree or args.head_tree)
            require(args.quiesced and args.ref and args.collector, "require quiescence and approved identities")
            require(all(oid and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid) for oid in ids),
                    "expected full object IDs")
            collect = load_collector(args.collector)["fs_snapshot"]
            evidence.mkdir(mode=0o700)
            created = True
            expected = dict(zip(("head", "head_tree", "staged_tree"), ids), ref=args.ref)
            print(freeze(args.checkout, evidence, expected, collect), flush=True)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        reason = str(error) or "interrupted"
        print(f"Preservation HOLD: {reason}", file=sys.stderr)
        if created:
            try:
                record_hold(args.checkout, evidence, reason)
            except OSError as evidence_error:
                print(f"Could not persist HOLD evidence: {evidence_error}", file=sys.stderr)
        return BLOCKED
    return 0


if __name__ == "__main__":
    sys.exit(main())
