import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import verify_checkout_end as verifier
from with_index_snapshot import read_index


COLLECTOR = None


class CheckoutEndTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="test-checkout-end-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.evidence = self.root / "end"
        self.index = self.repo / ".git/index"
        self.file = self.repo / "PROJECT_STATUS.md"
        self.env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": os.devnull}
        self.git("init", "--template=", "-b", "main")
        self.file.write_bytes(b"Existing record\n")
        self.git("add", "--", self.file.name)
        self.git("-c", "user.name=Synthetic", "-c", "user.email=synthetic@example.invalid",
                 "commit", "-m", "Initial record")
        self.head = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")
        self.staged_tree = self.tree
        self.completed_receipt = None

    def git(self, *args):
        return subprocess.run(["git", "--no-optional-locks", "-C", str(self.repo), *args],
                              env=self.env, capture_output=True, check=True, text=True).stdout.strip()

    def run_end(self, operation="freeze"):
        args = [operation, "--checkout", str(self.repo), "--evidence", str(self.evidence)]
        if operation == "freeze":
            args += ["--collector", str(COLLECTOR), "--head", self.head, "--head-tree", self.tree,
                     "--staged-tree", self.staged_tree, "--ref", "refs/heads/main", "--quiesced"]
        elif self.completed_receipt:
            args += ["--receipt-sha256", self.completed_receipt]
        errors = io.StringIO()
        output = io.StringIO()
        with (patch.object(sys, "argv", ["verify_checkout_end.py", *args]),
              contextlib.redirect_stderr(errors), contextlib.redirect_stdout(output)):
            result = verifier.main()
        if operation == "freeze":
            self.completed_receipt = output.getvalue().strip() or None
            if result == 0:
                self.assertRegex(self.completed_receipt, r"^[0-9a-f]{64}$")
            else:
                self.assertIsNone(self.completed_receipt)
        return result, errors.getvalue()

    def success(self):
        identity = read_index(self.index)
        self.assertEqual(self.run_end(), (0, ""))
        self.assertEqual(read_index(self.index), identity)
        self.assertEqual((self.evidence / "index-after.raw").read_bytes(), identity[1])
        self.assertEqual(self.run_end("verify-index"), (0, ""))
        return json.loads((self.evidence / "verification.json").read_bytes())

    def hold(self, reason):
        result, stderr = self.run_end()
        self.assertEqual(result, verifier.BLOCKED, stderr)
        self.assertIn(reason, stderr)
        self.assertTrue((self.evidence / "hold.json").is_file())
        self.assertFalse((self.evidence / "seal.json").exists())

    def stale_stat(self):
        content = self.file.read_bytes()
        old_time = self.file.stat().st_mtime_ns
        self.file.write_bytes(content)
        os.utime(self.file, ns=(old_time, old_time - 2_000_000_000))

    def test_clean_checkout_and_next_init_b(self):
        self.success()

    def test_project_reviewer_and_replay_append(self):
        original = self.file.read_bytes()
        self.file.write_bytes(original + b"New record\n")
        self.git("add", "--", self.file.name)
        self.staged_tree = self.git("write-tree")
        patch_data = self.git("diff", "--cached", "--binary", "--full-index") + "\n"
        self.success()
        replay = self.root / "replay"
        self.git("clone", "--no-local", "--template=",
                 "--upload-pack=env GIT_OPTIONAL_LOCKS=0 git --no-optional-locks upload-pack",
                 "--branch", "main", str(self.repo), str(replay))
        self.repo = replay
        self.evidence = self.root / "replay-end"
        self.index = replay / ".git/index"
        patch_path = self.root / "accepted.patch"
        patch_path.write_text(patch_data)
        self.git("apply", "--index", str(patch_path))
        self.assertEqual(self.git("write-tree"), self.staged_tree)
        self.assertEqual((replay / self.file.name).read_bytes(), original + b"New record\n")
        self.success()

    def test_approved_file_mode_change(self):
        self.file.chmod(0o755)
        self.git("add", "--", self.file.name)
        self.staged_tree = self.git("write-tree")
        self.success()

    def test_same_content_stat_refresh_occurs_only_on_copy(self):
        self.stale_stat()
        result = self.success()
        self.assertTrue(result["private_index"]["changed"])

    def test_inode_replacement_during_verification(self):
        original = verifier.git_checks

        def replace(*args):
            original(*args)
            alternative = self.index.with_name("replacement")
            alternative.write_bytes(self.index.read_bytes())
            alternative.replace(self.index)

        with patch.object(verifier, "git_checks", side_effect=replace):
            self.hold("canonical Index changed during Git verification")
        self.assertEqual((self.evidence / "index-before.raw").read_bytes(),
                         (self.evidence / "index-after.raw").read_bytes())

    def test_skip_flags_unchanged_tree_but_changed_raw_index(self):
        original = verifier.git_checks

        def change(*args):
            original(*args)
            self.git("update-index", "--assume-unchanged", "--", self.file.name)
            self.assertEqual(self.git("write-tree"), self.tree)

        with patch.object(verifier, "git_checks", side_effect=change):
            self.hold("canonical Index changed during Git verification")
        self.assertNotEqual((self.evidence / "index-before.raw").read_bytes(),
                            (self.evidence / "index-after.raw").read_bytes())

    def test_unapproved_staged_content(self):
        line = b"{synthetic unapproved content}\n"
        self.file.write_bytes(line)
        self.git("add", "--", self.file.name)
        self.hold("git diff exited 1")
        self.assert_rejected_diff_has_no_patch(line)

    def test_unapproved_working_content(self):
        line = b"{synthetic unapproved content}\n"
        self.file.write_bytes(line)
        self.hold("git diff exited 1")
        self.assert_rejected_diff_has_no_patch(line)

    def assert_rejected_diff_has_no_patch(self, line):
        evidence = (self.evidence / "verification.json").read_bytes()
        self.assertNotIn(line.strip(), evidence)
        command = json.loads(evidence)["commands"][-1]
        self.assertEqual(command["exit"], 1)
        self.assertIsNone(command["stdout"])

    def test_unapproved_mode_and_type(self):
        self.file.chmod(0o666)
        self.hold("unexpected mode or file type")
        self.evidence = self.root / "symlink-end"
        self.file.unlink()
        self.file.symlink_to("not-tracked")
        self.hold("unexpected mode or file type")

    def test_missing_locked_and_unsupported_index(self):
        self.index.with_name("index.lock").touch()
        self.hold("Index lock")
        self.index.with_name("index.lock").unlink()
        self.evidence = self.root / "split-end"
        self.index.with_name("sharedindex.synthetic").touch()
        self.hold("shared Index")
        self.index.with_name("sharedindex.synthetic").unlink()
        self.evidence = self.root / "missing-end"
        self.index.unlink()
        self.hold("No such file")

    def test_changes_during_index_read(self):
        fstat = os.fstat

        def replace(fd):
            identity = fstat(fd)
            tmp = self.index.with_name("replacement")
            tmp.write_bytes(self.index.read_bytes())
            tmp.replace(self.index)
            return identity

        with patch("with_index_snapshot.os.fstat", side_effect=replace):
            self.hold("Index changed while capturing")

    def test_changes_after_receipt_written(self):
        record = verifier.record

        def mutate(directory, name, value):
            record(directory, name, value)
            if name == "receipt.json":
                self.git("update-index", "--assume-unchanged", "--", self.file.name)

        with patch.object(verifier, "record", side_effect=mutate):
            self.hold("checkout changed after final evidence was persisted")
        self.assertTrue((self.evidence / "receipt.json").is_file())
        self.assertEqual((self.evidence / "index-at-hold.raw").read_bytes(), self.index.read_bytes())
        self.assertNotEqual((self.evidence / "index-after.raw").read_bytes(), self.index.read_bytes())
        self.assertEqual(self.run_end("verify-index")[0], verifier.BLOCKED)

    def test_next_init_b_rejects_live_or_receipt_mismatch_and_missing_raw(self):
        self.success()
        raw = (self.evidence / "index-after.raw").read_bytes()
        (self.evidence / "index-after.raw").unlink()
        self.assertEqual(self.run_end("verify-index")[0], verifier.BLOCKED)
        (self.evidence / "index-after.raw").write_bytes(raw)
        self.git("update-index", "--assume-unchanged", "--", self.file.name)
        self.assertEqual(self.run_end("verify-index")[0], verifier.BLOCKED)

    def test_changes_while_persisting_seal_invalidate_the_result(self):
        record = verifier.record

        def mutate(directory, name, value):
            record(directory, name, value)
            if name == "seal.json":
                self.git("update-index", "--assume-unchanged", "--", self.file.name)

        with patch.object(verifier, "record", side_effect=mutate):
            exit_code, stderr = self.run_end()
        self.assertEqual(exit_code, verifier.BLOCKED, stderr)
        self.assertIn("checkout changed while persisting the seal", stderr)
        self.assertTrue((self.evidence / "seal.json").is_file())
        self.assertTrue((self.evidence / "hold.json").is_file())
        self.assertEqual((self.evidence / "index-at-hold.raw").read_bytes(), self.index.read_bytes())
        self.assertEqual(self.run_end("verify-index")[0], verifier.BLOCKED)

    def test_interruption_after_proposal_has_no_completion_hash(self):
        with patch.object(verifier, "verify_frozen_index", side_effect=KeyboardInterrupt):
            exit_code, stderr = self.run_end()
        self.assertEqual(exit_code, verifier.BLOCKED, stderr)
        self.assertTrue((self.evidence / "seal.json").is_file())
        self.assertIsNone(self.completed_receipt)
        self.assertEqual(self.run_end("verify-index")[0], verifier.BLOCKED)

    def test_next_init_b_requires_successful_foreground_receipt_hash(self):
        self.success()
        self.completed_receipt = None
        self.assertEqual(self.run_end("verify-index")[0], verifier.BLOCKED)
        self.completed_receipt = "0" * 64
        self.assertEqual(self.run_end("verify-index")[0], verifier.BLOCKED)

    def test_rejects_redirected_worktree(self):
        other = self.root / "foreign"
        other.mkdir()
        self.git("config", "core.worktree", str(other))
        self.hold("Git resolved a different worktree")

    def test_rejects_shallow_and_promisor_storage(self):
        shallow = self.repo / ".git/shallow"
        shallow.write_text(self.head + "\n")
        self.hold("unsupported Git layout at shallow")
        shallow.unlink()
        self.evidence = self.root / "partial-end"
        (self.repo / ".git/objects/pack/pack-synthetic.promisor").touch()
        self.hold("partial Git object storage")

    def test_next_init_b_rejects_symlink_raw_and_modified_receipt(self):
        self.success()
        final = self.evidence / "index-after.raw"
        raw = final.read_bytes()
        final.unlink()
        final.symlink_to(self.index)
        self.assertEqual(self.run_end("verify-index")[0], verifier.BLOCKED)
        final.unlink()
        final.write_bytes(raw)
        receipt = self.evidence / "receipt.json"
        changed = json.loads(receipt.read_bytes())
        changed["index"]["sha256"] = "0" * 64
        receipt.write_bytes(verifier.encode_json(changed))
        self.assertEqual(self.run_end("verify-index")[0], verifier.BLOCKED)

    def test_command_interruption_keeps_hold_evidence(self):
        with patch.object(verifier, "git_checks", side_effect=KeyboardInterrupt):
            self.hold("interrupted")
        self.assertTrue((self.evidence / "index-after.raw").is_file())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--collector", type=Path, required=True)
    arguments, remainder = parser.parse_known_args()
    COLLECTOR = arguments.collector
    unittest.main(argv=[sys.argv[0], *remainder])
