import os
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from with_index_snapshot import BLOCKED, read_index


TOOL = Path(__file__).with_name("with_index_snapshot.py").resolve()
GIT = ("git", "--no-optional-locks")


class IndexSnapshotTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="test-index-snapshot-")
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "checkout"
        self.repo.mkdir()
        self.env = {**os.environ, "TMPDIR": self.tmp.name, "GIT_OPTIONAL_LOCKS": "0"}
        self.git("init", "--template=")
        self.index = self.repo / ".git" / "index"
        self.file = self.repo / "tracked"
        self.file.write_text("original\n")
        self.git("add", "--", "tracked")

    def git(self, *args):
        return subprocess.run([*GIT, *args], cwd=self.repo, env=self.env,
                              check=True, capture_output=True, text=True).stdout

    def guard(self, *command):
        return subprocess.run([sys.executable, "-B", str(TOOL), "--", *command],
                              cwd=self.repo, env=self.env, check=False,
                              capture_output=True, text=True)

    def make_stat_stale(self):
        content = self.file.read_bytes()
        mtime = self.file.stat().st_mtime_ns
        self.file.write_bytes(content)
        os.utime(self.file, ns=(mtime, mtime - 2_000_000_000))

    def test_refresh_isolated_with_same_byte_rewrite(self):
        original = read_index(self.index)
        self.make_stat_stale()
        result = self.guard(sys.executable, "-B", "-c", """
from pathlib import Path
import os
import signal
import subprocess
index = Path(os.environ["GIT_INDEX_FILE"])
assert index != Path.cwd() / ".git/index"
assert os.environ["GIT_OPTIONAL_LOCKS"] == "0"
old = index.read_bytes()
subprocess.run(["git", "--no-optional-locks", "update-index", "--refresh"], check=True)
assert index.read_bytes() != old
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(read_index(self.index), original)

    def test_live_replacement_fails_closed_even_with_same_bytes(self):
        original = read_index(self.index)
        result = self.guard(sys.executable, "-B", "-c", """
from pathlib import Path
index = Path(".git/index")
replacement = index.with_name("replacement")
replacement.write_bytes(index.read_bytes())
replacement.replace(index)
""")
        self.assertEqual(result.returncode, BLOCKED)
        self.assertIn("live Index changed", result.stderr)
        self.assertNotEqual(read_index(self.index)[0], original[0])
        self.assertEqual(read_index(self.index)[1], original[1])

    def test_live_stage_and_tree_remain_available_after_verification(self):
        self.file.write_text("updated\n")
        result = self.guard(*GIT, "status", "--short")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("AM tracked", result.stdout)
        self.git("add", "--", "tracked")
        tree = self.git("write-tree").strip()
        self.assertEqual(self.git("show", f"{tree}:tracked"), "updated\n")

    def test_conflicting_environment_and_lock_block_execution(self):
        missing = self.repo / "should-not-exist"
        command = (sys.executable, "-B", "-c", f"open({str(missing)!r}, 'w')")
        self.env["GIT_INDEX_FILE"] = str(self.index)
        self.assertEqual(self.guard(*command).returncode, BLOCKED)
        del self.env["GIT_INDEX_FILE"]
        self.index.with_name("index.lock").touch()
        self.assertEqual(self.guard(*command).returncode, BLOCKED)
        self.assertFalse(missing.exists())

    def test_inherited_split_index_is_disabled(self):
        self.git("config", "core.splitIndex", "true")
        initial = read_index(self.index)
        self.make_stat_stale()
        result = self.guard(*GIT, "diff", "--check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(read_index(self.index), initial)
        self.assertEqual(list(self.index.parent.glob("sharedindex.*")), [])

    def test_new_shared_index_fails_closed(self):
        initial = read_index(self.index)
        self.make_stat_stale()
        result = self.guard(*GIT, "-c", "core.splitIndex=true", "diff", "--check")
        self.assertEqual(result.returncode, BLOCKED)
        self.assertIn("shared Index storage present", result.stderr)
        self.assertEqual(read_index(self.index), initial)
        self.assertTrue(list(self.index.parent.glob("sharedindex.*")))

    def test_interrupt_keeps_snapshot_until_child_exits(self):
        child = """
import os
from pathlib import Path
import time
index = Path(os.environ["GIT_INDEX_FILE"])
Path("ready").write_text(str(index))
deadline = time.monotonic() + 5
while not Path("release").exists() and time.monotonic() < deadline:
    time.sleep(0.01)
Path("child-observed").write_text(str(index.is_file()))
"""
        command = [
            sys.executable, "-B", str(TOOL), "--",
            "bash", "-c", '"$@" & wait "$!"', "foreground-test",
            sys.executable, "-B", "-c", child,
        ]
        ready = self.repo / "ready"
        with subprocess.Popen(command, cwd=self.repo, env=self.env, start_new_session=True) as proc:
            deadline = time.monotonic() + 5
            try:
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                index = Path(ready.read_text())
                os.killpg(proc.pid, signal.SIGINT)
                with self.assertRaises(subprocess.TimeoutExpired):
                    proc.wait(timeout=0.4)
                self.assertTrue(index.is_file())
            finally:
                (self.repo / "release").touch()
            self.assertEqual(proc.wait(timeout=5), 130)
        self.assertEqual((self.repo / "child-observed").read_text(), "True")
        self.assertFalse(index.exists())

    def test_child_failure_is_preserved(self):
        result = self.guard(sys.executable, "-B", "-c", "raise SystemExit(17)")
        self.assertEqual(result.returncode, 17)


if __name__ == "__main__":
    unittest.main()
