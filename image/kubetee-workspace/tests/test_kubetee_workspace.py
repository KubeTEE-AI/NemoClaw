# SPDX-License-Identifier: Apache-2.0
"""Unit tests for kubetee_workspace, with a stand-in restic and agent.

Linux only. Run as `python3 -I image/kubetee-workspace/tests/test_kubetee_workspace.py`.
With KUBETEE_TEST_REQUIRE_LANDLOCK=1 the tests fail where Landlock is missing
instead of skipping the confinement checks.

The shipped program reads none of its paths from the environment. The tests
run a test build: a copy of it with TEST_BUILD set to True, which takes its
paths from KUBETEE_TEST_* variables. BuildTest checks that the shipped program
ignores those variables.
"""

import ast
import atexit
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
PROGRAM = HERE.parent / "kubetee_workspace.py"
_BUILD = Path(tempfile.mkdtemp(prefix="kt-build-"))
atexit.register(shutil.rmtree, _BUILD, True)
TEST_PROGRAM = _BUILD / "kubetee_workspace.py"
_SHIPPED_LINE = "\nTEST_BUILD = False\n"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_source = PROGRAM.read_text()
if _source.count(_SHIPPED_LINE) != 1:
    raise SystemExit(f"{PROGRAM} must set TEST_BUILD = False exactly once")
TEST_PROGRAM.write_text(_source.replace(_SHIPPED_LINE, "\nTEST_BUILD = True\n"))
kw = _load("kubetee_workspace_test_build", TEST_PROGRAM)
shipped = _load("kubetee_workspace", PROGRAM)
check_shipped = _load("check_shipped", HERE / "check_shipped.py")

LANDLOCK = kw.landlock_abi() >= 1
if os.environ.get("KUBETEE_TEST_REQUIRE_LANDLOCK") == "1" and not LANDLOCK:
    raise SystemExit("Landlock is unavailable here, and KUBETEE_TEST_REQUIRE_LANDLOCK=1")
STAGING = ".kubetee-workspace-restore-"
DENIED = "denied: PermissionError"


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


def value_after(argv, flag):
    return argv[argv.index(flag) + 1] if flag in argv else None


def process_gone(pid):
    """Whether PID has exited; a zombie counts as gone."""
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return True
    return text.rsplit(")", 1)[1].split()[0] in ("Z", "X")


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
        self.location = "s3:https://s3.test.invalid/workspace-test/kubetee-workspace"
        server = {
            "access_key_id": self.credentials["access_key_id"],
            "secret_access_key": self.credentials["secret_access_key"],
            "region": "decentralized",
        }
        (self.home / "server.json").write_text(json.dumps(server))
        (self.home / "store").mkdir()
        if bucket_exists:
            (self.home / "store" / self.credentials["bucket"]).mkdir()
        self.sandbox = self.new_sandbox()
        self.temporary = self.root / "tmp"
        self.temporary.mkdir()
        self.runs = 0

    def new_sandbox(self):
        return Path(tempfile.mkdtemp(prefix="sandbox-", dir=self.root))

    def secret_values(self):
        return [
            self.credentials["access_key_id"],
            self.credentials["secret_access_key"],
            self.credentials["repository_key"],
        ]

    def behave(self, **rules):
        """Make the stand-in restic fail or slow down; no rules restores it."""
        (self.home / "behaviour.json").write_text(json.dumps(rules))

    def calls(self):
        path = self.home / "calls.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines()]

    def commands(self):
        return [call["command"] for call in self.calls()]

    def snapshots(self, prefix="kubetee-workspace"):
        folder = self.home / "store" / self.credentials["bucket"] / prefix / "snapshots"
        found = [json.loads(path.read_text()) for path in folder.glob("*.json")]
        return sorted(found, key=lambda item: item["time"])

    def wipe_sandbox(self):
        shutil.rmtree(self.sandbox)
        self.sandbox.mkdir()

    def start(self, control=None, mode="run", sandbox=None, **settings):
        self.runs += 1
        return Run(self, self.runs, control, mode, sandbox or self.sandbox, settings)


class Run:
    """One start of the sandbox: the wrapper process and its control directory."""

    def __init__(self, fixture, number, control, mode, sandbox, settings):
        self.fixture = fixture
        self.sandbox = sandbox
        self.control = control or Path(f"/dev/shm/kt-workspace-{secrets.token_hex(6)}")
        fixture.test.addCleanup(shutil.rmtree, self.control, True)
        self.reports_dir = fixture.root / f"reports-{number}"
        self.reports_dir.mkdir()
        self.log_path = fixture.root / f"wrapper-{number}.log"
        self.environment = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "TMPDIR": str(fixture.temporary),
            "KUBETEE_TEST_HOME": str(fixture.home),
            "KUBETEE_TEST_CONTROL_DIR": str(self.control),
            "KUBETEE_TEST_SANDBOX": str(sandbox),
            "KUBETEE_TEST_CONFINE": "require" if LANDLOCK else "off",
            "KUBETEE_TEST_AGENT_CTL": str(fixture.agent_ctl),
            "KUBETEE_WORKSPACE_INTERVAL_SECONDS": "5",
            "KUBETEE_WORKSPACE_STOP_SECONDS": "15",
            "KT_TEST_AGENT": str(HERE / "agent.py"),
            "KT_TEST_REPORTS": str(self.reports_dir),
            "KT_TEST_SANDBOX": str(sandbox),
            "KT_TEST_CONTROL_DIR": str(self.control),
            "KT_TEST_HOME": str(fixture.home),
        }
        self.environment.update({key: str(value) for key, value in settings.items()})
        if mode == "run":
            agent = [sys.executable, "-I", str(HERE / "agent.py"), str(self.reports_dir)]
            command = [sys.executable, "-I", str(TEST_PROGRAM), "run", "--", *agent]
        else:
            command = [sys.executable, "-I", str(TEST_PROGRAM), "agent", "serve"]
        with self.log_path.open("wb") as log:
            self.process = subprocess.Popen(command, env=self.environment, stderr=log)
        fixture.test.addCleanup(self.kill)

    def kill(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()

    def cli(self, *arguments, document=None, environment=None, program=None):
        return subprocess.run(
            [sys.executable, "-I", str(program or TEST_PROGRAM), *arguments],
            env=dict(self.environment, **(environment or {})),
            input=json.dumps(document) if document is not None else None,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    def unlock(self, credentials=None, create=False):
        document = credentials or self.fixture.credentials
        options = ["--create"] if create else []
        return self.cli("unlock", "--from-stdin", *options, document=document)

    def unlock_from_terminal(self, confirm=None):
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
        if confirm is not None:
            answers.append(confirm)
        primary, secondary = os.openpty()
        try:
            os.write(primary, "".join(f"{answer}\n" for answer in answers).encode())
            return subprocess.run(
                [sys.executable, "-I", str(TEST_PROGRAM), "unlock"],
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

    def request(self, document):
        """Hand the wrapper a request directly, as a client that skips its own checks would."""
        identifier = f"{time.time_ns()}-test"
        data = json.dumps(dict(document, id=identifier)).encode()
        kw.write_private(self.control / "requests" / f"{identifier}.json", data)
        return identifier

    def answer(self, identifier):
        found = [item for item in self.status().get("requests", []) if item["id"] == identifier]
        return found[0] if found else None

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

    def restic_reports(self):
        seen = {}
        for path in sorted(self.reports_dir.glob("restic-*")):
            seen.update(json.loads(path.read_text()))
        return seen

    def log(self):
        return self.log_path.read_text()

    def events(self, name):
        found = []
        for line in self.log().splitlines():
            if line.startswith("{"):
                record = json.loads(line)
                if record.get("event") == name:
                    found.append(record)
        return found

    def stop(self, timeout=60):
        self.process.send_signal(signal.SIGTERM)
        return self.process.wait(timeout=timeout)

    def assert_no_secret(self, *texts):
        visible = [self.log(), json.dumps(self.status()), *texts]
        for value in self.fixture.secret_values():
            for text in visible:
                self.fixture.test.assertNotIn(value, text)


class BuildTest(unittest.TestCase):
    OVERRIDES = {
        "KUBETEE_TEST_HOME": "/tmp/elsewhere",
        "KUBETEE_TEST_CONTROL_DIR": "/tmp/elsewhere/control",
        "KUBETEE_TEST_SANDBOX": "/tmp/elsewhere/sandbox",
        "KUBETEE_TEST_AGENT_CTL": "/tmp/elsewhere/agent",
        "KUBETEE_TEST_CONFINE": "off",
        "KUBETEE_WORKSPACE": "off",
        "KUBETEE_WORKSPACE_HOME": "/tmp/elsewhere",
        "KUBETEE_WORKSPACE_CONTROL_DIR": "/tmp/elsewhere/control",
        "KUBETEE_WORKSPACE_SANDBOX": "/tmp/elsewhere/sandbox",
        "KUBETEE_WORKSPACE_AGENT_CTL": "/tmp/elsewhere/agent",
        "KUBETEE_WORKSPACE_CONFINE": "off",
    }

    def test_the_shipped_program_ignores_path_overrides(self):
        self.assertFalse(shipped.TEST_BUILD)
        self.assertTrue(kw.TEST_BUILD)
        with mock.patch.dict(os.environ, self.OVERRIDES):
            settings = shipped.Settings()
            tested = kw.Settings()
        self.assertEqual(settings.home, Path("/opt/kubetee-workspace"))
        self.assertEqual(settings.restic, Path("/opt/kubetee-workspace/bin/restic"))
        self.assertEqual(settings.control, Path("/dev/shm/kubetee-workspace"))
        self.assertEqual(settings.sandbox, Path("/sandbox"))
        self.assertEqual(settings.agent_ctl, "/opt/fabric/bin/fabric-agent-ctl")
        self.assertTrue(settings.confine)
        self.assertEqual(tested.home, Path("/tmp/elsewhere"))
        self.assertFalse(tested.confine)

    def test_the_build_check_accepts_only_the_shipped_program(self):
        source = PROGRAM.read_text()
        self.assertIsNone(check_shipped.problem(source))
        self.assertIsNotNone(check_shipped.problem(TEST_PROGRAM.read_text()))
        variants = {
            "no spaces": source + "\nTEST_BUILD=True\n",
            "annotated": source + "\nTEST_BUILD: bool = True\n",
            "indented": source + "\nif True:\n    TEST_BUILD = True\n",
            "augmented": source + "\nTEST_BUILD |= True\n",
            "in a function": source + "\ndef f():\n    global TEST_BUILD\n    TEST_BUILD = 1\n",
            "by name": source + '\nglobals()["TEST_BUILD"] = True\n',
            "walrus": source + "\n(TEST_BUILD := True)\n",
            "loop": source + "\nfor TEST_BUILD in (True,):\n    pass\n",
            "import": source + "\nfrom os import sep as TEST_BUILD\n",
            "attribute": source + "\nsys.modules[__name__].TEST_BUILD = True\n",
            "true": source.replace("\nTEST_BUILD = False\n", "\nTEST_BUILD = True\n"),
            "zero": source.replace("\nTEST_BUILD = False\n", "\nTEST_BUILD = 0\n"),
        }
        for name, variant in variants.items():
            with self.subTest(name):
                self.assertIsNotNone(check_shipped.problem(variant))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(check_shipped.main(["check_shipped.py", str(PROGRAM)]), 0)

    def test_the_shipped_program_uses_its_own_control_directory(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        self.assertEqual(run.cli("status").returncode, 0)
        overrides = {"KUBETEE_WORKSPACE_CONTROL_DIR": str(run.control)}
        result = run.cli("status", program=PROGRAM, environment=overrides)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not running in this sandbox", result.stderr)
        run.stop()

    def test_restic_gets_no_trust_or_proxy_settings_from_the_caller(self):
        credentials = kw.Credentials(
            {
                "bucket": "my-bucket",
                "access_key_id": "access",
                "secret_access_key": "secret-value",
                "repository_key": "ab" * 32,
            }
        )
        inherited = {
            "SSL_CERT_FILE": "/tmp/ca.pem",
            "SSL_CERT_DIR": "/tmp/certs",
            "HTTPS_PROXY": "http://proxy.invalid:3128",
        }
        with mock.patch.dict(os.environ, inherited):
            environment = shipped.Restic(shipped.Settings(), credentials).environment()
        self.assertFalse(set(inherited) & set(environment))


class HardeningTest(unittest.TestCase):
    def test_harden_turns_off_core_dumps(self):
        code = (
            "import importlib.util, resource, sys\n"
            "spec = importlib.util.spec_from_file_location('kw', sys.argv[1])\n"
            "kw = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(kw)\n"
            "kw.harden()\n"
            "print(kw.prctl(kw._PR_GET_DUMPABLE)[0], *resource.getrlimit(resource.RLIMIT_CORE))\n"
        )
        result = subprocess.run(
            [sys.executable, "-I", "-c", code, str(PROGRAM)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ["0", "0", "0"])

    def test_every_command_hardens_before_anything_else(self):
        tree = ast.parse(PROGRAM.read_text())
        main = [node for node in tree.body if getattr(node, "name", None) == "main"][0]
        first = main.body[0]
        self.assertIsInstance(first, ast.Expr)
        self.assertEqual(first.value.func.id, "harden")


class NoLandlockTest(unittest.TestCase):
    def test_without_landlock_the_agent_is_not_started(self):
        fixture = Fixture(self)
        control = Path(f"/dev/shm/kt-workspace-{secrets.token_hex(6)}")
        self.addCleanup(shutil.rmtree, control, True)
        environment = {
            "KUBETEE_TEST_HOME": str(fixture.home),
            "KUBETEE_TEST_CONTROL_DIR": str(control),
            "KUBETEE_TEST_SANDBOX": str(fixture.sandbox),
            "KUBETEE_TEST_AGENT_CTL": str(fixture.agent_ctl),
            "KUBETEE_TEST_CONFINE": "require",
        }
        with (
            mock.patch.dict(os.environ, environment),
            mock.patch.object(kw, "landlock_abi", return_value=0),
        ):
            settings = kw.Settings()
            for required in (True, False):
                with self.subTest(required=required):
                    if required:
                        with self.assertRaises(kw.WorkspaceError) as caught:
                            kw.confine(settings, required=True)
                        self.assertEqual(str(caught.exception), kw.NO_LANDLOCK)
                    else:
                        self.assertIsNone(kw.confine(settings, required=False))
            supervisor = kw.Supervisor(settings, [sys.executable, "-c", "pass"])
            with self.assertRaises(kw.WorkspaceError) as caught:
                supervisor.prepare()
            self.assertEqual(str(caught.exception), kw.NO_LANDLOCK)
        self.assertIsNone(supervisor.agent)
        self.assertEqual(supervisor.status["agent"], "not_started")
        published = control / "status.json"
        if published.exists():
            self.assertNotEqual(json.loads(published.read_text())["state"], "awaiting_credentials")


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


class MoveTest(unittest.TestCase):
    def test_restored_entries_replace_and_merge(self):
        root = Path(tempfile.mkdtemp(prefix="kt-move-"))
        self.addCleanup(shutil.rmtree, root, True)
        source, target = root / "source", root / "target"
        (source / "d").mkdir(parents=True)
        (source / "a.txt").write_text("new a")
        (source / "d" / "b.txt").write_text("new b")
        (source / "d" / "c.txt").write_text("new c")
        (source / "f").write_text("a file where the target has a directory")
        (target / "d").mkdir(parents=True)
        (target / "f").mkdir()
        (target / "f" / "inside.txt").write_text("old")
        (target / "a.txt").write_text("old a")
        (target / "d" / "b.txt").write_text("old b")
        (target / "d" / "kept.txt").write_text("kept")
        (target / "other.txt").write_text("kept too")
        kw.move_into(source, target)
        self.assertEqual((target / "a.txt").read_text(), "new a")
        self.assertEqual((target / "d" / "b.txt").read_text(), "new b")
        self.assertEqual((target / "d" / "c.txt").read_text(), "new c")
        self.assertEqual((target / "d" / "kept.txt").read_text(), "kept")
        self.assertEqual((target / "other.txt").read_text(), "kept too")
        self.assertTrue((target / "f").is_file())


class SupervisorTest(unittest.TestCase):
    def test_holds_the_agent_until_unlocked_and_saves_on_a_timer(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        time.sleep(1.5)
        self.assertEqual(run.reports(), [])
        self.assertEqual(run.status()["agent"], "not_started")
        self.assertEqual(list(fixture.sandbox.iterdir()), [])

        result = run.unlock(create=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"created a new, empty repository at {fixture.location}", result.stdout)
        self.assertEqual(run.state(), "running")
        report = wait_for(run.reports, what="the agent's report")[0]
        self.assertEqual(report["workspace"], {})
        self.assertEqual(fixture.commands()[:4], ["version", "cat", "init", "list"])
        status = run.status()
        self.assertEqual(status["backup"]["bucket"], "workspace-test")
        self.assertRegex(status["sandbox_id"], r"^kubetee-workspace-[0-9a-f]{8}$")

        wait_for(lambda: (run.status().get("last_snapshot") or {}).get("id"), 20, "a snapshot")
        backups = [call for call in fixture.calls() if call["command"] == "backup"]
        self.assertEqual(value_after(backups[0]["argv"], "--host"), status["sandbox_id"])
        self.assertIn(f"{fixture.sandbox}/.cache", backups[0]["argv"])

        for call in fixture.calls():
            self.assertEqual(call["core_limit"], [0, 0], call["command"])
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
            self.assertFalse(
                [name for name in call["environment"] if "KUBETEE" in name or "KT_" in name]
            )
            self.assertNotIn("SSL_CERT_FILE", call["environment"])

        files = [path for path in fixture.sandbox.rglob("*") if path.is_file()]
        saved = [path.read_text(errors="replace") for path in files]
        run.assert_no_secret(json.dumps(fixture.calls()), json.dumps(report["environment"]), *saved)
        self.assertEqual(report["parent"], run.process.pid)
        self.assertEqual(report["parent_core_limit"], ["0", "0"])
        self.assertEqual(report["own_core_limit"], ["0", "0"])
        if os.getuid() != 0:
            # Not dumpable: another process of the same user, outside the agent's
            # Landlock layer, cannot read the wrapper's environment either.
            environ = Path(f"/proc/{run.process.pid}/environ")
            self.assertEqual(environ.stat().st_uid, 0)
            with self.assertRaises(PermissionError):
                environ.read_bytes()
        if LANDLOCK:
            for check in (
                "list_control",
                "read_status",
                "run_restic",
                "read_parent_environ",
                "open_parent_memory",
                "create_in_shm",
            ):
                self.assertEqual(report[check], DENIED, check)
        self.assertEqual(report["write_workspace"], "allowed")

        calls_before = len(fixture.calls())
        self.assertEqual(run.stop(), 0)
        self.assertEqual(run.state(), "stopped")
        self.assertIn("backup", fixture.commands()[calls_before:])

    def test_restores_the_workspace_before_the_agent_starts(self):
        fixture = Fixture(self)
        first = fixture.start()
        first.wait_state("awaiting_credentials")
        self.assertEqual(first.unlock(create=True).returncode, 0)
        report = wait_for(first.reports, what="the first agent")[0]
        note = f"notes/hello-{report['pid']}.txt"
        wait_for(lambda: (fixture.sandbox / note).exists(), what="the agent's note")
        (fixture.sandbox / "project").mkdir()
        (fixture.sandbox / "project" / "data.bin").write_bytes(os.urandom(4096))
        expected = {name: digest(fixture.sandbox / name) for name in (note, "project/data.bin")}
        saved = first.cli("snapshot", "--wait")
        self.assertEqual(saved.returncode, 0, saved.stderr)
        first_host = first.status()["sandbox_id"]
        self.assertEqual(first.stop(), 0)
        newest = fixture.snapshots()[-1]

        fixture.wipe_sandbox()
        (fixture.sandbox / "kept.txt").write_text("in the sandbox before the restore\n")
        second = fixture.start()
        second.wait_state("awaiting_credentials")
        result = second.unlock()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"restored snapshot {newest['id'][:8]} of ", result.stdout)
        self.assertIn(f"saved by {first_host}, from {fixture.location}", result.stdout)
        restored = wait_for(second.reports, what="the second agent")[0]
        for name, value in expected.items():
            self.assertEqual(restored["workspace"].get(name), value, name)
        self.assertIn("kept.txt", restored["workspace"])
        self.assertEqual(second.status()["restored_snapshot"]["id"], newest["id"][:8])
        restore = [call for call in fixture.calls() if call["command"] == "restore"]
        self.assertEqual(len(restore), 1)
        self.assertLess(restore[0]["time"], restored["started"])
        self.assertIn("--verify", restore[0]["argv"])
        target = value_after(restore[0]["argv"], "--target")
        self.assertTrue(target.startswith(str(fixture.sandbox / STAGING)), target)
        self.assertFalse([path for path in fixture.sandbox.iterdir() if STAGING in path.name])

        self.assertEqual(second.cli("snapshot", "--wait").returncode, 0)
        later = [
            call
            for call in fixture.calls()
            if call["command"] == "backup" and call["time"] > restore[0]["time"]
        ]
        self.assertEqual(value_after(later[0]["argv"], "--parent"), newest["id"])
        self.assertNotEqual(value_after(later[0]["argv"], "--host"), first_host)
        second.stop()

    def test_a_wrong_key_keeps_the_agent_waiting(self):
        fixture = Fixture(self)
        first = fixture.start()
        first.wait_state("awaiting_credentials")
        self.assertEqual(first.unlock(create=True).returncode, 0)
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
        started = time.monotonic()
        result = run.unlock(other_region)
        self.assertNotEqual(result.returncode, 0)
        self.assertLess(time.monotonic() - started, 30)
        self.assertIn("restic cat failed 5 times", result.stderr)
        self.assertIn("last error: 400 Bad Request", result.stderr)
        self.assertIn("the region is wrong", result.stderr)
        self.assertNotIn("init", fixture.commands())
        self.assertEqual(run.state(), "awaiting_credentials")
        self.assertEqual(run.reports(), [])
        run.assert_no_secret(result.stderr)
        run.stop()

    def test_a_missing_repository_is_created_only_on_request(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        result = run.unlock()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"there is no repository at {fixture.location}", result.stderr)
        self.assertIn("--create", result.stderr)
        self.assertNotIn("init", fixture.commands())
        self.assertEqual(run.state(), "awaiting_credentials")
        self.assertEqual(run.reports(), [])
        self.assertEqual(run.unlock(create=True).returncode, 0)
        self.assertEqual(fixture.commands().count("init"), 1)
        run.stop()

    def test_a_wrong_prefix_is_refused_and_creates_nothing(self):
        fixture = Fixture(self)
        first = fixture.start()
        first.wait_state("awaiting_credentials")
        self.assertEqual(first.unlock(create=True).returncode, 0)
        wait_for(first.reports, what="the first agent")
        self.assertEqual(first.cli("snapshot", "--wait").returncode, 0)
        first.stop()

        fixture.wipe_sandbox()
        second = fixture.start()
        second.wait_state("awaiting_credentials")
        typo = dict(fixture.credentials, prefix="kubetee-workspaec")
        result = second.unlock(typo)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("there is no repository at", result.stderr)
        self.assertIn("/workspace-test/kubetee-workspaec", result.stderr)
        bucket = fixture.home / "store" / fixture.credentials["bucket"]
        self.assertFalse((bucket / "kubetee-workspaec").exists())
        self.assertEqual(fixture.commands().count("init"), 1)
        self.assertEqual(second.state(), "awaiting_credentials")
        self.assertEqual(second.reports(), [])
        restored = second.unlock()
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertIn("restored snapshot", restored.stdout)
        second.stop()

    def test_a_missing_bucket_is_created_on_request(self):
        fixture = Fixture(self, bucket_exists=False)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        refused = run.unlock()
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("there is no repository at", refused.stderr)
        result = run.unlock(create=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(fixture.commands().count("init"), 1)
        self.assertTrue((fixture.home / "store" / fixture.credentials["bucket"]).is_dir())
        run.stop()

    def test_create_is_confirmed_on_a_terminal(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        refused = run.unlock_from_terminal(confirm="no")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("type create", refused.stderr)
        self.assertNotIn("init", fixture.commands())
        self.assertEqual(run.state(), "awaiting_credentials")
        result = run.unlock_from_terminal(confirm="create")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Repository key", result.stderr)
        self.assertIn("created a new, empty repository", result.stdout)
        self.assertEqual(run.state(), "running")
        wait_for(run.reports, what="the agent")
        confinement = run.status()["confinement"]
        if LANDLOCK:
            self.assertGreaterEqual(confinement["landlock_abi"], 1)
            self.assertEqual(confinement["signals_scoped"], confinement["landlock_abi"] >= 6)
        run.assert_no_secret(result.stdout, result.stderr, refused.stdout, refused.stderr)
        run.stop()

    def test_start_empty_then_attach_a_repository(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        result = run.cli("start-empty")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("nothing is saved", result.stdout)
        self.assertEqual(run.state(), "running_without_backup")
        wait_for(run.reports, what="the agent")
        self.assertEqual(fixture.commands(), ["version"])
        refused = run.cli("snapshot", "--wait")
        self.assertNotEqual(refused.returncode, 0)

        attached = run.unlock(create=True)
        self.assertEqual(attached.returncode, 0, attached.stderr)
        self.assertIn(
            f"saving started into a new repository at {fixture.location}", attached.stdout
        )
        self.assertEqual(run.state(), "running")
        self.assertEqual(len(run.reports()), 1)
        wait_for(lambda: "backup" in fixture.commands(), 20, "the first save")
        run.stop()

    def test_a_terminal_is_refused_once_an_agent_runs(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        self.assertEqual(run.cli("start-empty").returncode, 0)
        wait_for(run.reports, what="the agent")
        result = run.unlock_from_terminal()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could read a terminal", result.stderr)
        self.assertNotIn("Storage endpoint", result.stderr)
        self.assertEqual(run.state(), "running_without_backup")
        self.assertEqual(fixture.commands(), ["version"])
        self.assertEqual(run.unlock(create=True).returncode, 0)
        self.assertEqual(run.state(), "running")
        run.stop()

    def test_the_wrapper_refuses_a_terminal_once_an_agent_ran(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        self.assertEqual(run.cli("start-empty").returncode, 0)
        wait_for(run.reports, what="the agent")
        document = {"kind": "unlock", "payload": fixture.credentials, "create": True}
        identifier = run.request(dict(document, terminal=True))
        answer = wait_for(lambda: run.answer(identifier), what="the answer")
        self.assertEqual(answer["result"], "refused")
        self.assertIn("could read a terminal", answer["message"])
        self.assertEqual(fixture.commands(), ["version"])
        self.assertEqual(run.state(), "running_without_backup")
        identifier = run.request(dict(document, terminal=False))
        answer = wait_for(lambda: run.answer(identifier), what="the answer")
        self.assertEqual(answer["result"], "accepted")
        run.stop()

    def test_other_credentials_are_refused_while_running(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        self.assertEqual(run.unlock(create=True).returncode, 0)
        other = dict(fixture.credentials, bucket="another-bucket")
        result = run.unlock(other)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("restart the sandbox", result.stderr)
        self.assertEqual(run.state(), "running")
        self.assertEqual(run.cli("snapshot", "--wait").returncode, 0)
        run.stop()

    def test_a_failed_restore_leaves_the_workspace_unchanged(self):
        fixture = Fixture(self)
        first = fixture.start()
        first.wait_state("awaiting_credentials")
        self.assertEqual(first.unlock(create=True).returncode, 0)
        wait_for(first.reports, what="the first agent")
        (fixture.sandbox / "project").mkdir()
        (fixture.sandbox / "project" / "data.bin").write_bytes(os.urandom(4096))
        self.assertEqual(first.cli("snapshot", "--wait").returncode, 0)
        first.stop()

        fixture.wipe_sandbox()
        (fixture.sandbox / "kept.txt").write_text("in the sandbox before the restore\n")
        fixture.behave(restore={"partial": True, "code": 1, "message": "connection reset"})
        second = fixture.start()
        second.wait_state("awaiting_credentials")
        result = second.unlock()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the restore failed: connection reset", result.stderr)
        self.assertIn("the workspace is unchanged", result.stderr)
        self.assertEqual([path.name for path in fixture.sandbox.iterdir()], ["kept.txt"])
        self.assertEqual(second.state(), "awaiting_credentials")
        self.assertEqual(second.cli("start-empty").returncode, 0)
        report = wait_for(second.reports, what="the agent")[0]
        self.assertEqual(set(report["workspace"]), {"kept.txt"})
        second.stop()

    def test_a_move_that_fails_part_way_is_refused_until_restart(self):
        if os.getuid() == 0:
            self.skipTest("root ignores the directory permission this test relies on")
        fixture = Fixture(self)
        first = fixture.start()
        first.wait_state("awaiting_credentials")
        self.assertEqual(first.unlock(create=True).returncode, 0)
        wait_for(first.reports, what="the first agent")
        (fixture.sandbox / "a.txt").write_text("moved first\n")
        (fixture.sandbox / "z-locked").mkdir()
        (fixture.sandbox / "z-locked" / "b.txt").write_text("moved last\n")
        self.assertEqual(first.cli("snapshot", "--wait").returncode, 0)
        first.stop()

        # Entries move in name order; a directory the sandbox user cannot
        # write stops the move after a.txt.
        fixture.wipe_sandbox()
        locked = fixture.sandbox / "z-locked"
        locked.mkdir()
        locked.chmod(0o500)
        self.addCleanup(locked.chmod, 0o700)
        second = fixture.start()
        second.wait_state("awaiting_credentials")
        result = second.unlock()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(kw.RESTORE_INCOMPLETE, result.stderr)
        self.assertEqual((fixture.sandbox / "a.txt").read_text(), "moved first\n")
        self.assertFalse((locked / "b.txt").exists())
        self.assertFalse([path for path in fixture.sandbox.iterdir() if STAGING in path.name])
        for refused in (second.unlock(), second.cli("start-empty")):
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(kw.RESTORE_INCOMPLETE, refused.stderr)
        self.assertEqual(second.state(), "awaiting_credentials")
        self.assertEqual(second.reports(), [])
        backups = len([call for call in fixture.calls() if call["command"] == "backup"])
        self.assertEqual(second.stop(), 0)
        after = len([call for call in fixture.calls() if call["command"] == "backup"])
        self.assertEqual(after, backups, "a partly restored workspace was saved")

        locked.chmod(0o700)
        third = fixture.start()
        third.wait_state("awaiting_credentials")
        restored = third.unlock()
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertEqual((locked / "b.txt").read_text(), "moved last\n")
        third.stop()

    def test_two_sandboxes_on_one_repository_are_reported(self):
        fixture = Fixture(self)
        slow = {"KUBETEE_WORKSPACE_INTERVAL_SECONDS": "300"}
        first = fixture.start(**slow)
        first.wait_state("awaiting_credentials")
        self.assertEqual(first.unlock(create=True).returncode, 0)
        wait_for(first.reports, what="the first agent")

        other = fixture.new_sandbox()
        second = fixture.start(sandbox=other, **slow)
        second.wait_state("awaiting_credentials")
        joined = second.unlock()
        self.assertEqual(joined.returncode, 0, joined.stderr)
        self.assertIn("holds no snapshot", joined.stdout)
        wait_for(second.reports, what="the second agent")
        (other / "second.txt").write_text("from the second sandbox\n")
        self.assertEqual(second.cli("snapshot", "--wait").returncode, 0)

        (fixture.sandbox / "first.txt").write_text("from the first sandbox\n")
        self.assertEqual(first.cli("snapshot", "--wait").returncode, 0)
        writer = first.status()["other_writer"]
        self.assertIsNotNone(writer)
        self.assertGreaterEqual(writer["snapshots"], 1)
        self.assertEqual(first.events("other_writer")[0]["level"], "warning")
        check = first.cli("status", "--check")
        self.assertEqual(check.returncode, 2)
        self.assertIn("another writer added", check.stdout)
        hosts = {snapshot["hostname"] for snapshot in fixture.snapshots()}
        self.assertEqual(hosts, {first.status()["sandbox_id"], second.status()["sandbox_id"]})
        self.assertEqual(second.cli("snapshot", "--wait").returncode, 0)
        self.assertGreaterEqual(second.status()["other_writer"]["snapshots"], 1)
        second.stop()
        first.stop()

    def test_failed_saves_are_counted_and_reported(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        self.assertEqual(run.unlock(create=True).returncode, 0)
        wait_for(run.reports, what="the agent")
        self.assertEqual(run.cli("status", "--check").returncode, 0)
        fixture.behave(backup={"code": 1, "message": "connection refused"})
        for count in (1, 2):
            result = run.cli("snapshot", "--wait")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("connection refused", result.stderr)
            self.assertGreaterEqual(run.status()["consecutive_failures"], count)
        check = run.cli("status", "--check")
        self.assertEqual(check.returncode, 2)
        self.assertIn("saves failed; changes since", check.stdout)
        failed = run.events("snapshot_failed")
        self.assertGreaterEqual(failed[-1]["consecutive_failures"], 2)
        self.assertEqual(failed[-1]["level"], "error")
        fixture.behave()
        self.assertEqual(run.cli("snapshot", "--wait").returncode, 0)
        self.assertEqual(run.status()["consecutive_failures"], 0)
        self.assertEqual(run.cli("status", "--check").returncode, 0)
        run.stop()

    def test_the_agent_cannot_open_restic_processes(self):
        if not LANDLOCK:
            self.skipTest("Landlock is unavailable")
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        self.assertEqual(run.unlock(create=True).returncode, 0)
        wait_for(run.reports, what="the agent")
        fixture.behave(backup={"delay": 2})
        self.assertEqual(run.cli("snapshot", "--wait").returncode, 0)
        seen = wait_for(run.restic_reports, what="a restic process the agent noticed")
        tried = [entry for entry in seen.values() if entry["environ"] != "gone"]
        self.assertTrue(tried, seen)
        for entry in tried:
            self.assertEqual(entry["environ"], DENIED)
            self.assertIn(entry["memory"], (DENIED, "gone"))
            self.assertIn(entry["core_limit"], (["0", "0"], None))
        self.assertIn(["0", "0"], [entry["core_limit"] for entry in tried])
        run.stop()

    def test_the_agent_stops_when_the_wrapper_dies(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        self.assertEqual(run.unlock(create=True).returncode, 0)
        report = wait_for(run.reports, what="the agent")[0]
        self.assertFalse(process_gone(report["pid"]))
        self.assertEqual(run.status()["pid"], run.process.pid)
        run.kill()
        wait_for(lambda: process_gone(report["pid"]), 15, "the agent to stop")
        check = run.cli("status", "--check")
        self.assertEqual(check.returncode, 2)
        self.assertIn("ended without recording it, in state running", check.stdout)

    def test_restic_stops_when_the_wrapper_dies(self):
        fixture = Fixture(self)
        run = fixture.start()
        run.wait_state("awaiting_credentials")
        self.assertEqual(run.unlock(create=True).returncode, 0)
        wait_for(run.reports, what="the agent")
        before = len(fixture.calls())
        fixture.behave(backup={"delay": 60})
        backup = wait_for(
            lambda: [call for call in fixture.calls()[before:] if call["command"] == "backup"],
            20,
            "a timer save",
        )[0]
        self.assertFalse(process_gone(backup["pid"]))
        run.kill()
        wait_for(lambda: process_gone(backup["pid"]), 15, "restic to stop")

    def test_an_unexpected_error_stops_the_agent_and_is_reported(self):
        fixture = Fixture(self)
        run = fixture.start(KUBETEE_TEST_FAULT="loop")
        run.wait_state("awaiting_credentials")
        run.unlock(create=True)
        self.assertEqual(run.process.wait(timeout=60), 1)
        status = run.status()
        self.assertEqual(status["state"], "failed")
        self.assertIn("test fault", status["last_error"]["message"])
        self.assertIsNone(status["backup"])
        started = run.events("agent_started")
        self.assertEqual(len(started), 1)
        wait_for(lambda: process_gone(started[0]["pid"]), 15, "the agent to stop")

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
        self.assertIn("--create", waited.stderr)
        self.assertEqual(run.unlock(create=True).returncode, 0)
        wait_for(run.reports, what="the served agent")
        started = run.cli("agent", "start", "--agent", "main")
        self.assertEqual(started.returncode, 0, started.stderr)
        self.assertEqual(started.stdout.strip(), "operation start --agent main")
        status = run.cli("status")
        self.assertEqual(status.returncode, 0)
        self.assertIn("state:          running", status.stdout)
        self.assertTrue(re.search(r"sandbox id: +kubetee-workspace-[0-9a-f]{8}", status.stdout))
        run.assert_no_secret(status.stdout)
        self.assertEqual(run.stop(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
