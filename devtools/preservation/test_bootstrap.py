"""Independent tiny Git fixtures for workspace-bootstrap ordering and failure paths."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zlib

import bootstrap


MAKEFILE = b"""\
include generated.mk
shell_check := $(shell printf 'parsed\\n' > shell-ran)
revision := $(shell GIT_OPTIONAL_LOCKS=0 git --no-optional-locks rev-parse HEAD > implicit-git)
$(file >file-ran,parsed)
generated.mk: trigger
	@printf '# regenerated\\n' > generated.mk
.PHONY: tool
tool:
	@touch tool-ran
"""
ORIGINAL_GENERATED = b"# original include\n"
MAKE_SENTINELS = ("shell-ran", "implicit-git", "file-ran", "tool-ran")
BRANCH = "test-branch"


def create_source(source):
    """Create committed Git objects without querying any new repo before capture."""
    objects = source / "objects"
    objects.mkdir(parents=True)

    def save_object(kind, data):
        raw = kind.encode() + b" " + str(len(data)).encode() + b"\0" + data
        oid = hashlib.sha1(raw).hexdigest()
        directory = objects / oid[:2]
        directory.mkdir(exist_ok=True)
        (directory / oid[2:]).write_bytes(zlib.compress(raw))
        return oid

    files = {
        "Makefile": ("100644", MAKEFILE),
        "generated.mk": ("100644", ORIGINAL_GENERATED),
        "pointer": ("120000", b"trigger"),
        "trigger": ("100644", b"regenerator input\n"),
    }
    tree = save_object("tree", b"".join(
        f"{mode} {name}".encode() + b"\0" + bytes.fromhex(save_object("blob", data))
        for name, (mode, data) in sorted(files.items())
    ))
    parent = save_object("commit", (
        f"tree {tree}\nauthor Fixture <fixture@example.invalid> 1 +0000\n"
        "committer Fixture <fixture@example.invalid> 1 +0000\n\nSynthetic origin\n"
    ).encode())
    heads = source / "refs" / "heads"
    heads.mkdir(parents=True)
    (heads / BRANCH).write_text(parent + "\n")
    (source / "HEAD").write_text(f"ref: refs/heads/{BRANCH}\n")
    return parent, tree


class BootstrapTest(unittest.TestCase):
    def setUp(self):
        self.case = WORK / self._testMethodName
        self.case.mkdir()
        self.args = SimpleNamespace(
            source=SOURCE, branch=BRANCH, parent=PARENT, tree=TREE,
            checkout=self.case / "checkout", evidence=self.case / "evidence",
            formal_start=FORMAL_START,
        )
        self.collector = dict(COLLECTOR)
        self.runner = bootstrap.Bootstrap(self.args, self.collector)
        self.calls = []

    def events(self):
        return [json.loads(line) for line in self.runner.log.read_bytes().splitlines()]

    def observe_git(self, command, *args, **kwargs):
        if command[0] != "git":
            return REAL_RUN(command, *args, **kwargs)
        self.assertEqual(command[1], "--no-optional-locks")
        self.assertEqual(kwargs["env"]["GIT_OPTIONAL_LOCKS"], "0")
        stages = [event["event"] for event in self.events()]
        if command[2] == "clone":
            self.assertEqual(stages[-1], "CLONE_REQUESTED")
            self.assertFalse(self.args.checkout.exists())
        else:
            self.assertEqual(command[2:4], ["-C", str(self.args.checkout)])
            self.assertIn("GIT_GATE_OPEN", stages)
            self.assertLess(stages.index("INDEX_CAPTURED"), stages.index("FILESYSTEM_CAPTURED"))
            self.assertLess(stages.index("FILESYSTEM_CAPTURED"), stages.index("ORIGINAL_PERSISTED"))
            self.assertLess(stages.index("ORIGINAL_PERSISTED"), stages.index("GIT_GATE_OPEN"))
            evidence = self.args.evidence
            manifest = json.loads((evidence / "original-manifest.json").read_bytes())
            self.assertTrue(all(
                hashlib.sha256((evidence / name).read_bytes()).hexdigest() == digest
                for name, digest in manifest.items()
            ))
            self.assertEqual((evidence / "index.raw").read_bytes(),
                             (self.args.checkout / ".git/index").read_bytes())
        result = REAL_RUN(command, *args, **kwargs)
        self.calls.append(command)
        record = {"argv": command, "durable_events_at_launch": stages, "exit_code": result.returncode,
                  "stdout": os.fsdecode(result.stdout), "stderr": os.fsdecode(result.stderr)}
        with (self.case / "subprocesses.jsonl").open("ab") as stream:
            stream.write(bootstrap.encode_json(record))
        return result

    def assert_stopped(self, error, queries=0):
        expected = ["clone", *(["rev-parse"] if queries else [])]
        with patch.object(subprocess, "run", self.observe_git):
            with self.assertRaisesRegex((bootstrap.Stop, OSError), error):
                self.runner.run()
        events = self.events()
        self.assertEqual(events[-1]["event"], "STOP")
        self.assertIn(error, events[-1]["reason"])
        self.assertEqual([command[2] if command[2] == "clone" else command[4] for command in self.calls], expected)
        self.assertEqual(sum(event["event"] == "GIT_RESULT" for event in events), queries)
        self.assertNotIn("IDENTITY_VERIFIED", [event["event"] for event in events])
        before_retry = self.runner.log.read_bytes()
        with self.assertRaisesRegex(bootstrap.Stop, "only once"):
            self.runner.run()
        self.assertEqual(self.runner.log.read_bytes(), before_retry)

    def test_normal_path(self):
        with patch.object(subprocess, "run", self.observe_git):
            self.runner.run()
        events = self.events()
        self.assertEqual([event["event"] for event in events], [
            "PREREQUISITES", "CLONE_REQUESTED", "CLONE_RESULT", "INDEX_CAPTURED",
            "FILESYSTEM_CAPTURED", "ORIGINAL_PERSISTED", "GIT_GATE_OPEN", "GIT_RESULT",
            "GIT_RESULT", "GIT_RESULT", "GIT_RESULT", "GIT_RESULT", "GIT_RESULT", "IDENTITY_VERIFIED",
        ])
        self.assertEqual([event["seq"] for event in events], list(range(1, len(events) + 1)))
        self.assertEqual([command[4] for command in self.calls[1:]],
                         ["rev-parse", "symbolic-ref", "rev-parse", "show-ref", "worktree", "status"])
        evidence = self.args.evidence
        self.assertEqual(json.loads((evidence / "head-and-refs.json").read_bytes())["HEAD"],
                         f"ref: refs/heads/{BRANCH}\n".encode().hex())
        files = json.loads((evidence / "filesystem.json").read_bytes())
        self.assertEqual(files[str(self.args.checkout / "pointer")]["symlink"], "trigger")
        self.assertEqual(files[str(self.args.checkout)]["type"], stat.S_IFDIR)
        self.assertTrue(json.loads((evidence / "mounts.json").read_bytes())["backing_mounts"])
        self.assertTrue((self.args.checkout / "Makefile").is_file())
        self.assertEqual((self.args.checkout / "generated.mk").read_bytes(), ORIGINAL_GENERATED)
        self.assertTrue(all(not (self.args.checkout / name).exists() for name in MAKE_SENTINELS))

    def test_index_failure(self):
        self.collector["raw_indexes"] = fail("injected index read failure")
        self.assert_stopped("injected index read failure")

    def test_filesystem_failure(self):
        self.collector["fs_snapshot"] = fail("injected filesystem read failure")
        self.assert_stopped("injected filesystem read failure")

    def test_persistence_failure(self):
        original = bootstrap.create_evidence

        def write(path, data):
            if path.name == "original-manifest.json":
                raise OSError("injected evidence persistence failure")
            original(path, data)

        with patch.object(bootstrap, "create_evidence", write):
            self.assert_stopped("injected evidence persistence failure")
        self.assertTrue((self.args.evidence / "index.raw").exists())
        self.assertFalse((self.args.evidence / "original-manifest.json").exists())

    def test_evidence_changed_after_persistence(self):
        original = self.runner.persist_original

        def modify(files):
            original(files)
            (self.args.evidence / "index.raw").write_bytes(b"synthetic damage")

        with patch.object(self.runner, "persist_original", modify):
            self.assert_stopped("original evidence changed")

    def test_incomplete_clone(self):
        # Inject a missing mandatory Git object-storage directory after real clone exit 0.
        original = self.runner.capture_original

        def remove_storage():
            storage = self.args.checkout / ".git" / "objects"
            storage.rename(storage.with_name("fixture-removed-objects"))
            original()

        with patch.object(self.runner, "capture_original", remove_storage):
            self.assert_stopped("objects")
        self.assertEqual(next(e for e in self.events() if e["event"] == "CLONE_RESULT")["exit_code"], 0)
        self.assertNotIn("ORIGINAL_PERSISTED", [event["event"] for event in self.events()])

    def test_clone_failure(self):
        self.args.source = self.case / "invalid-source"
        self.args.source.mkdir()
        self.assert_stopped("git clone failed")
        self.assertNotEqual(next(e for e in self.events() if e["event"] == "CLONE_RESULT")["exit_code"], 0)

    def test_parent_mismatch(self):
        self.args.parent = "0" * 40
        self.assert_stopped("parent mismatch", queries=1)

    def test_tree_mismatch(self):
        self.args.tree = "0" * 40
        self.assert_stopped("tree mismatch", queries=1)

    def test_early_identity_attempt(self):
        with patch.object(self.runner, "capture_original", self.runner.verify_identity):
            self.assert_stopped("GIT GATE CLOSED")
        self.assertEqual([event["event"] for event in self.events()],
                         ["PREREQUISITES", "CLONE_REQUESTED", "CLONE_RESULT", "STOP"])
        self.assertFalse((self.args.evidence / "index.raw").exists())

    def test_make_dry_run_side_effect_positive_control(self):
        with patch.object(subprocess, "run", self.observe_git):
            self.runner.run()
        checkout = self.args.checkout
        self.assertEqual((checkout / "generated.mk").read_bytes(), ORIGINAL_GENERATED)
        self.assertTrue(all(not (checkout / name).exists() for name in MAKE_SENTINELS))

        # Deliberate positive control only. The disposable fixture was verified above.
        os.utime(checkout / "generated.mk", (1, 1))
        cmd = ["make", "-n", "tool"]
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("MAKE", "GIT_"))}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        result = REAL_RUN(cmd, cwd=checkout, env=env, capture_output=True, timeout=30)
        (self.case / "make-result.json").write_bytes(bootstrap.encode_json({
            "argv": cmd, "exit_code": result.returncode, "stdout": os.fsdecode(result.stdout),
            "stderr": os.fsdecode(result.stderr),
        }))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((checkout / "generated.mk").read_bytes(), b"# regenerated\n")
        self.assertEqual((checkout / "implicit-git").read_text().strip(), self.args.parent)
        self.assertTrue((checkout / "shell-ran").is_file())
        self.assertTrue((checkout / "file-ran").is_file())
        self.assertFalse((checkout / "tool-ran").exists())


def fail(message):
    def injected_failure(*_args, **_kwargs):
        raise OSError(message)
    return injected_failure


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True, help="new case directory under preflight workspace")
    parser.add_argument("--collector", type=Path, required=True)
    args = parser.parse_args()
    WORK = bootstrap.canonical(args.work)
    bootstrap.require(WORK.is_relative_to(bootstrap.TEMP_ROOT), "test work must be under codex-tmp")
    COLLECTOR = bootstrap.load_collector(args.collector)
    WORK.mkdir()
    SOURCE = WORK / "source"
    PARENT, TREE = create_source(SOURCE)
    FORMAL_START = WORK / "synthetic-start.json"
    FORMAL_START.write_bytes(bootstrap.encode_json({
        "synthetic": True, "index": "absent in bare source",
        "entries": COLLECTOR["fs_snapshot"]([str(SOURCE)]), "parent": PARENT, "tree": TREE,
    }))
    REAL_RUN = subprocess.run
    unittest.main(argv=[sys.argv[0]], verbosity=2)
