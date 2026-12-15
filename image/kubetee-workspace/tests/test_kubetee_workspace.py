# SPDX-License-Identifier: Apache-2.0
"""Unit tests for kubetee_workspace, with a stand-in restic and agent.

Linux only. Run as `python3 -I image/kubetee-workspace/tests/test_kubetee_workspace.py`.
With KUBETEE_TEST_REQUIRE_LANDLOCK=1 the tests fail where Landlock is missing
instead of skipping the confinement checks.
"""

import hashlib
import importlib.util
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROGRAM = HERE.parent / "kubetee_workspace.py"
_spec = importlib.util.spec_from_file_location("kubetee_workspace", PROGRAM)
kw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(kw)

LANDLOCK = kw.landlock_abi() >= 1
if os.environ.get("KUBETEE_TEST_REQUIRE_LANDLOCK") == "1" and not LANDLOCK:
    raise SystemExit("Landlock is unavailable here, and KUBETEE_TEST_REQUIRE_LANDLOCK=1")


def wait_for(predicate, timeout=30.0, what="a condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.1)
    raise AssertionError(f"timed out waiting for {what}")


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def within(path, directory):
    return path == directory or path.startswith(directory.rstrip("/") + "/")


class Fixture:
    """One customer: a repository server, credentials, and a sandbox started many times."""

    def __init__(self, test, bucket_exists=True):
        self.test = test
        self.root = Path(tempfile.mkdtemp(prefix="kt-workspace-"))
        test.addCleanup(shutil.rmtree, self.root, True)
        self.home = self.root / "home"
        (self.home / "bin").mkdir(parents=True)
        restic = self.home / "bin" / "restic"
        restic.write_text(f"#!{sys.executable} -I\n" + (HERE / "fake_restic.py").read_text())
        restic.chmod(0o755)
        self.agent_ctl = self.root / "agent-ctl"
        self.agent_ctl.write_text(f"#!{sys.executable} -I\n" + (HERE / "agent_ctl.py").read_text())
        self.agent_ctl.chmod(0o755)
        self.credentials = {
            "endpoint": "https://s3.test.invalid",
            "bucket": "workspace-test",
            "access_key_id": "AKTEST" + secrets.token_hex(8),
            "secret_access_key": secrets.token_hex(20),
            "repository_key": secrets.token_hex(32),
        }
        server = {
            "access_key_id": self.credentials["access_key_id"],
            "secret_access_key": self.credentials["secret_access_key"],
            "region": "decentralized",
        }
        (self.home / "server.json").write_text(json.dumps(server))
        (self.home / "store").mkdir()
        if bucket_exists:
            (self.home / "store" / self.credentials["bucket"]).mkdir()
        self.sandbox = self.root / "sandbox"
        self.sandbox.mkdir()
        self.temporary = self.root / "tmp"
        self.temporary.mkdir()
        self.runs = 0

    def secret_values(self):
        return [
            self.credentials["access_key_id"],
            self.credentials["secret_access_key"],
            self.credentials["repository_key"],
        ]

    def calls(self):
        path = self.home / "calls.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines()]

    def commands(self):
        return [call["command"] for call in self.calls()]

    def wipe_sandbox(self):
        shutil.rmtree(self.sandbox)
        self.sandbox.mkdir()

    def start(self, control=None, mode="run", **settings):
        self.runs += 1
        return Run(self, self.runs, control, mode, settings)


class Run:
    """One start of the sandbox: the wrapper process and its control directory."""

    def __init__(self, fixture, number, control, mode, settings):
        self.fixture = fixture
        self.control = control or Path(f"/dev/shm/kt-workspace-{secrets.token_hex(6)}")
        fixture.test.addCleanup(shutil.rmtree, self.control, True)
        self.reports_dir = fixture.root / f"reports-{number}"
        self.reports_dir.mkdir()
        self.log_path = fixture.root / f"wrapper-{number}.log"
        self.environment = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "TMPDIR": str(fixture.temporary),
            "KUBETEE_WORKSPACE_HOME": str(fixture.home),
            "KUBETEE_WORKSPACE_CONTROL_DIR": str(self.control),
            "KUBETEE_WORKSPACE_SANDBOX": str(fixture.sandbox),
            "KUBETEE_WORKSPACE_INTERVAL_SECONDS": "5",
            "KUBETEE_WORKSPACE_STOP_SECONDS": "15",
            "KUBETEE_WORKSPACE_CONFINE": "require" if LANDLOCK else "off",
            "KUBETEE_WORKSPACE_AGENT_CTL": str(fixture.agent_ctl),
            "KT_TEST_AGENT": str(HERE / "agent.py"),
            "KT_TEST_REPORTS": str(self.reports_dir),
        }
        self.environment.update({key: str(value) for key, value in settings.items()})
        if mode == "run":
            agent = [sys.executable, "-I", str(HERE / "agent.py"), str(self.reports_dir)]
            command = [sys.executable, "-I", str(PROGRAM), "run", "--", *agent]
        else:
            command = [sys.executable, "-I", str(PROGRAM), "agent", "serve"]
        with self.log_path.open("wb") as log:
            self.process = subprocess.Popen(command, env=self.environment, stderr=log)
        fixture.test.addCleanup(self.kill)

    def kill(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()

    def cli(self, *arguments, document=None, environment=None):
        return subprocess.run(
            [sys.executable, "-I", str(PROGRAM), *arguments],
            env=dict(self.environment, **(environment or {})),
            input=json.dumps(document) if document is not None else None,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    def unlock(self, credentials=None):
        document = credentials or self.fixture.credentials
        return self.cli("unlock", "--from-stdin", document=document)

    def unlock_from_terminal(self):
        """Run `unlock` on a terminal, typing the fixture's answers ahead."""
        credentials = self.fixture.credentials
        answers = [
            credentials["endpoint"],
            "",
            credentials["bucket"],
            "",
            credentials["access_key_id"],
            credentials["secret_access_key"],
            credentials["repository_key"],
        ]
        primary, secondary = os.openpty()
        try:
            os.write(primary, "".join(f"{answer}\n" for answer in answers).encode())
            return subprocess.run(
                [sys.executable, "-I", str(PROGRAM), "unlock"],
                env=self.environment,
                stdin=secondary,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        finally:
            os.close(secondary)
            os.close(primary)

    def status(self):
        try:
            return json.loads((self.control / "status.json").read_text())
        except (OSError, ValueError):
            return {}

    def state(self):
        return self.status().get("state")

    def wait_state(self, state, timeout=30.0):
        return wait_for(lambda: self.state() == state, timeout, f"state {state}")

    def reports(self):
        return [json.loads(path.read_text()) for path in sorted(self.reports_dir.glob("report-*"))]

    def log(self):
        return self.log_path.read_text()

    def stop(self, timeout=60):
        self.process.send_signal(signal.SIGTERM)
        return self.process.wait(timeout=timeout)

    def assert_no_secret(self, *texts):
        visible = [self.log(), json.dumps(self.status()), *texts]
        for value in self.fixture.secret_values():
            for text in visible:
                self.fixture.test.assertNotIn(value, text)


class CredentialsTest(unittest.TestCase):
    def test_defaults_and_location(self):
        key = "AB" * 32
        credentials = kw.Credentials(
            {
                "bucket": "my-bucket",
                "access_key_id": "access",
                "secret_access_key": "secret-value",
                "repository_key": key,
            }
        )
        self.assertEqual(credentials.endpoint, "https://s3.hippius.com")
        self.assertEqual(credentials.region, "decentralized")
        self.assertEqual(credentials.prefix, "kubetee-workspace")
        self.assertEqual(credentials.repository_key, key.lower())
        self.assertEqual(
            credentials.repository(), "s3:https://s3.hippius.com/my-bucket/kubetee-workspace"
        )
        self.assertNotIn("secret-value", repr(credentials))
        self.assertNotIn("secret-value", json.dumps(credentials.location()))

    def test_refuses_bad_values_without_repeating_them(self):
        good = {
            "bucket": "my-bucket",
            "access_key_id": "access-id-123",
            "secret_access_key": "secret-value-123",
            "repository_key": "ab" * 32,
        }
        cases = [
            ({"repository_key": "cd" * 16}, "repository_key"),
            ({"repository_key": "zz" * 32}, "repository_key"),
            ({"secret_access_key": "short"}, "secret_access_key"),
            ({"endpoint": "http://s3.example.com"}, "endpoint"),
            ({"endpoint": "https://s3.example.com/path"}, "endpoint"),
            ({"endpoint": "https://user@s3.example.com"}, "endpoint"),
            ({"bucket": "Bad_Bucket"}, "bucket"),
            ({"prefix": "a/../b"}, "prefix"),
            ({"region": "us east"}, "region"),
            ({"token": "x"}, "unknown"),
            ({"bucket": 5}, "bucket"),
        ]
        for change, word in cases:
            with self.subTest(change=change):
                with self.assertRaises(kw.WorkspaceError) as caught:
                    kw.Credentials(dict(good, **change))
                message = str(caught.exception)
                self.assertIn(word, message)
                for field in ("access_key_id", "secret_access_key", "repository_key"):
                    self.assertNotIn(good[field], message)
        with self.assertRaises(kw.WorkspaceError):
            kw.Credentials(["not", "an", "object"])


class MountTest(unittest.TestCase):
    def test_parse_and_find_the_filesystem(self):
        text = (
            "22 1 0:20 / / rw - overlay overlay rw\n"
            "23 22 0:21 / /dev/shm rw,nosuid - tmpfs shm rw\n"
            "24 22 0:22 / /sand\\040box rw - tmpfs tmpfs rw\n"
            "not a mountinfo line\n"
        )
        mounts = kw.parse_mountinfo(text)
        self.assertIn(("/sand box", "tmpfs"), mounts)
        self.assertEqual(kw.filesystem_of("/dev/shm/kubetee-workspace", mounts), "tmpfs")
        self.assertEqual(kw.filesystem_of("/dev/shmother", mounts), "overlay")
        self.assertEqual(kw.filesystem_of("/tmp/x", mounts), "overlay")


class GrantPathsTest(unittest.TestCase):
    def test_everything_but_the_private_paths(self):
        root = Path(tempfile.mkdtemp(prefix="kt-grant-"))
        self.addCleanup(shutil.rmtree, root, True)
        private = root / "outer" / "private"
        private.mkdir(parents=True)
        (root / "outer" / "sibling").mkdir()
        (root / "open").mkdir()
        (root / "link").symlink_to(private)
        granted = kw.grant_paths([str(private)])
        real_private = os.path.realpath(private)
        for path in granted:
            real = os.path.realpath(path)
            self.assertFalse(within(real, real_private), path)
            self.assertFalse(within(real_private, real), path)
        self.assertIn(str(root / "open"), granted)
        self.assertIn(str(root / "outer" / "sibling"), granted)
        self.assertNotIn(str(root / "link"), granted)

    def test_unlistable_directories_use_known_names(self):
        missing = "/kt-no-such-directory"
        children = kw._children(missing, [(f"{missing}/mounted/deeper", "tmpfs")], {missing: ["c"]})
        self.assertEqual(children, ["c", "mounted"])


class SupervisorTest(unittest.TestCase):
    def test_holds_the_agent_until_unlocked_and_saves_on_a_timer(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        time.sleep(1.5)
        self.assertEqual(run.reports(), [])
        self.assertEqual(run.status()["agent"], "not_started")
        self.assertEqual(list(fixture.sandbox.iterdir()), [])

        result = run.unlock()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(run.state(), "running")
        report = wait_for(run.reports, what="the agent's report")[0]
        self.assertEqual(report["workspace"], {})
        self.assertEqual(fixture.commands()[:3], ["version", "cat", "init"])
        self.assertEqual(run.status()["backup"]["bucket"], "workspace-test")

        wait_for(lambda: (run.status().get("last_snapshot") or {}).get("id"), 20, "a snapshot")
        self.assertIn("backup", fixture.commands())

        for call in fixture.calls()[1:]:
            self.assertIn("--no-cache", call["argv"])
            self.assertIn("--json", call["argv"])
            self.assertIn("--quiet", call["argv"])
            self.assertEqual(call["options"]["--pack-size"], ["16"])
            self.assertIn("s3.bucket-lookup=path", call["options"]["-o"])
            self.assertIn("s3.region=decentralized", call["options"]["-o"])
            self.assertIn("s3.connections=2", call["options"]["-o"])
            for name in ("RESTIC_PASSWORD", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
                self.assertIn(name, call["environment"])
            self.assertFalse([name for name in call["environment"] if name.startswith("KT_")])
        backups = [call for call in fixture.calls() if "backup" in call["argv"]]
        self.assertIn(f"{fixture.sandbox}/.cache", backups[0]["argv"])

        files = [path for path in fixture.sandbox.rglob("*") if path.is_file()]
        saved = [path.read_text(errors="replace") for path in files]
        run.assert_no_secret(json.dumps(fixture.calls()), json.dumps(report["environment"]), *saved)
        if LANDLOCK:
            self.assertTrue(report["list_control"].startswith("denied"), report)
            self.assertTrue(report["read_status"].startswith("denied"), report)
            self.assertTrue(report["run_restic"].startswith("denied"), report)
        self.assertEqual(report["write_workspace"], "allowed")

        calls_before = len(fixture.calls())
        self.assertEqual(run.stop(), 0)
        self.assertEqual(run.state(), "stopped")
        self.assertIn("backup", fixture.commands()[calls_before:])

    def test_restores_the_workspace_before_the_agent_starts(self):
        fixture = Fixture(self)
        first = fixture.start()
        first.wait_state("awaiting_credentials")
        self.assertEqual(first.unlock().returncode, 0)
        report = wait_for(first.reports, what="the first agent")[0]
        note = f"notes/hello-{report['pid']}.txt"
        wait_for(lambda: (fixture.sandbox / note).exists(), what="the agent's note")
        (fixture.sandbox / "project").mkdir()
        (fixture.sandbox / "project" / "data.bin").write_bytes(os.urandom(4096))
        expected = {name: digest(fixture.sandbox / name) for name in (note, "project/data.bin")}
        saved = first.cli("snapshot", "--wait")
        self.assertEqual(saved.returncode, 0, saved.stderr)
        self.assertEqual(first.stop(), 0)

        fixture.wipe_sandbox()
        second = fixture.start()
        second.wait_state("awaiting_credentials")
        self.assertEqual(list(fixture.sandbox.iterdir()), [])
        self.assertEqual(second.unlock().returncode, 0)
        restored = wait_for(second.reports, what="the second agent")[0]
        for name, value in expected.items():
            self.assertEqual(restored["workspace"].get(name), value, name)
        self.assertIsNotNone(second.status()["restored_snapshot"])
        restore = [call for call in fixture.calls() if "restore" in call["argv"]]
        self.assertEqual(len(restore), 1)
        self.assertLess(restore[0]["time"], restored["started"])
        self.assertIn("--verify", restore[0]["argv"])
        second.stop()

    def test_a_wrong_key_keeps_the_agent_waiting(self):
        fixture = Fixture(self)
        first = fixture.start()
        first.wait_state("awaiting_credentials")
        self.assertEqual(first.unlock().returncode, 0)
        wait_for(first.reports, what="the first agent")
        self.assertEqual(first.cli("snapshot", "--wait").returncode, 0)
        first.stop()

        fixture.wipe_sandbox()
        second = fixture.start()
        second.wait_state("awaiting_credentials")
        wrong = dict(fixture.credentials, repository_key=secrets.token_hex(32))
        result = second.unlock(wrong)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("wrong repository key", result.stderr)
        self.assertEqual(second.state(), "awaiting_credentials")
        self.assertEqual(second.reports(), [])
        self.assertNotIn(wrong["repository_key"], second.log())
        self.assertNotIn(wrong["repository_key"], json.dumps(second.status()))
        self.assertEqual(second.unlock().returncode, 0)
        self.assertEqual(second.state(), "running")
        wait_for(second.reports, what="the second agent")
        second.stop()

    def test_storage_errors_are_reported_without_the_credentials(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        unknown = dict(fixture.credentials, access_key_id="AKOTHER" + secrets.token_hex(8))
        result = run.unlock(unknown)
        self.assertNotEqual(result.returncode, 0)
        message = run.status()["last_error"]["message"]
        self.assertIn("[redacted]", message)
        for text in (message, result.stderr, run.log(), json.dumps(run.status())):
            self.assertNotIn(unknown["access_key_id"], text)
            self.assertNotIn(unknown["secret_access_key"], text)

        other_region = dict(fixture.credentials, region="us-east-1")
        result = run.unlock(other_region)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("region", run.status()["last_error"]["message"])
        self.assertEqual(run.state(), "awaiting_credentials")
        self.assertEqual(run.reports(), [])
        run.assert_no_secret(result.stderr)
        run.stop()

    def test_a_missing_bucket_is_created_with_the_repository(self):
        fixture = Fixture(self, bucket_exists=False)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        result = run.unlock()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(fixture.commands()[:3], ["version", "cat", "init"])
        run.stop()

    def test_start_empty_then_attach_a_repository(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        result = run.cli("start-empty")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(run.state(), "running_without_backup")
        wait_for(run.reports, what="the agent")
        self.assertEqual(fixture.commands(), ["version"])
        refused = run.cli("snapshot", "--wait")
        self.assertNotEqual(refused.returncode, 0)

        self.assertEqual(run.unlock().returncode, 0)
        self.assertEqual(run.state(), "running")
        self.assertEqual(len(run.reports()), 1)
        wait_for(lambda: "backup" in fixture.commands(), 20, "the first save")
        run.stop()

    def test_unlock_from_a_terminal_before_the_agent_runs(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        result = run.unlock_from_terminal()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Repository key", result.stderr)
        self.assertEqual(run.state(), "running")
        wait_for(run.reports, what="the agent")
        confinement = run.status()["confinement"]
        if LANDLOCK:
            self.assertGreaterEqual(confinement["landlock_abi"], 1)
            self.assertEqual(confinement["signals_scoped"], confinement["landlock_abi"] >= 6)
        run.assert_no_secret(result.stdout, result.stderr)
        run.stop()

    def test_a_terminal_is_refused_once_an_agent_runs(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        self.assertEqual(run.cli("start-empty").returncode, 0)
        wait_for(run.reports, what="the agent")
        result = run.unlock_from_terminal()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could read this terminal", result.stderr)
        self.assertNotIn("Storage endpoint", result.stderr)
        self.assertEqual(run.state(), "running_without_backup")
        self.assertEqual(fixture.commands(), ["version"])
        self.assertEqual(run.unlock().returncode, 0)
        self.assertEqual(run.state(), "running")
        run.stop()

    def test_other_credentials_are_refused_while_running(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        self.assertEqual(run.unlock().returncode, 0)
        other = dict(fixture.credentials, bucket="another-bucket")
        result = run.unlock(other)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("restart the sandbox", result.stderr)
        self.assertEqual(run.state(), "running")
        self.assertEqual(run.cli("snapshot", "--wait").returncode, 0)
        run.stop()

    def test_refuses_a_control_directory_outside_memory(self):
        fixture = Fixture(self)
        disk = Path(tempfile.mkdtemp(prefix="kt-disk-", dir="/var/tmp"))
        self.addCleanup(shutil.rmtree, disk, True)
        run = fixture.start(control=disk / "control")
        self.assertEqual(run.process.wait(timeout=30), 1)
        self.assertIn("not on a memory filesystem", run.log())
        self.assertEqual(run.reports(), [])

    def test_agent_operations(self):
        fixture = Fixture(self)
        run = fixture.start(mode="agent")
        run.wait_state("awaiting_credentials")
        waited = run.cli(
            "agent",
            "start",
            "--agent",
            "main",
            environment={"KUBETEE_WORKSPACE_START_WAIT_SECONDS": "1"},
        )
        self.assertNotEqual(waited.returncode, 0)
        self.assertIn("still locked", waited.stderr)
        self.assertEqual(run.unlock().returncode, 0)
        wait_for(run.reports, what="the served agent")
        started = run.cli("agent", "start", "--agent", "main")
        self.assertEqual(started.returncode, 0, started.stderr)
        self.assertEqual(started.stdout.strip(), "operation start --agent main")
        status = run.cli("status")
        self.assertEqual(status.returncode, 0)
        self.assertIn("state:          running", status.stdout)
        run.assert_no_secret(status.stdout)
        self.assertEqual(run.stop(), 0)

    def test_disabled_runs_the_command_directly(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.kill()
        command = ["run", "--", sys.executable, "-c", "print('direct')"]
        result = run.cli(*command, environment={"KUBETEE_WORKSPACE": "off"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "direct")


if __name__ == "__main__":
    unittest.main(verbosity=2)
