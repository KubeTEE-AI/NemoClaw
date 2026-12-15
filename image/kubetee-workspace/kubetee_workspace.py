#!/usr/local/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Encrypted save and restore of an agent's workspace with restic.

KubeTEE's Hermes image runs its agent through this program. The sandbox's
/sandbox tree lives in memory only, so this program restores it from an
encrypted restic repository on S3-compatible storage before the agent starts,
then saves it on a timer.

The customer supplies the storage credentials and a 256-bit repository key at
every start, through an exec session into the sandbox (`unlock`). They travel
from that command to this program through a request file in a memory-backed
directory that only the sandbox user can open; the program deletes the file as
soon as it has read it and keeps the values in its own memory. restic gets them
through its own environment. They are never written under /sandbox, never
logged, never placed in the agent's environment, and never passed on a command
line.

The agent runs under an extra Landlock layer that excludes this program's
control directory and its install directory (restic included), so the agent
can neither read the credentials nor run restic itself. Landlock also keeps it
from tracing processes outside the layer; from Landlock ABI 6 (Linux 6.12) it
also keeps it from signalling them.

The sandbox policy lets the agent open terminals, so once an agent runs,
`unlock` refuses a terminal and takes the credentials only through a pipe.

Subcommands:
  agent OPERATION [ARGS...]  Run `fabric-agent-ctl OPERATION`; `serve` is held
                             until the workspace is unlocked and restored.
  run -- COMMAND [ARGS...]   The same supervision around any command.
  unlock [--from-stdin]      Supply the storage credentials and the key.
  start-empty                Start the agent with an empty workspace and no
                             saving, for this start only.
  snapshot [--wait]          Save now.
  status [--json]            Show the state; never shows a secret.
"""

import ctypes
import datetime
import errno
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

PROGRAM = "kubetee-workspace"
SNAPSHOT_HOST = "kubetee-workspace"
SNAPSHOT_TAG = "kubetee-workspace"
DEFAULT_ENDPOINT = "https://s3.hippius.com"
DEFAULT_REGION = "decentralized"
DEFAULT_PREFIX = "kubetee-workspace"
REQUEST_LIMIT = 16 * 1024
WAIT_OPERATIONS = {"start"}

AWAITING = "awaiting_credentials"
OPENING = "opening_repository"
INITIALISING = "initialising_repository"
RESTORING = "restoring"
RUNNING = "running"
RUNNING_WITHOUT_BACKUP = "running_without_backup"
STOPPING = "stopping"
STOPPED = "stopped"
FAILED = "failed"
READY_STATES = {RUNNING, RUNNING_WITHOUT_BACKUP}


NO_LANDLOCK = "Landlock is unavailable, so the agent cannot be kept from the credentials"


class WorkspaceError(Exception):
    """An error whose message is safe to show and log."""


# Configuration ---------------------------------------------------------------


def _int_setting(name, default, low, high):
    raw = os.environ.get(name, "")
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise WorkspaceError(f"{name} must be an integer") from None
    if not low <= value <= high:
        raise WorkspaceError(f"{name} must be between {low} and {high}")
    return value


class Settings:
    """Settings from the environment, read once. None of them is a secret."""

    def __init__(self):
        self.enabled = os.environ.get("KUBETEE_WORKSPACE", "on") != "off"
        self.home = Path(os.environ.get("KUBETEE_WORKSPACE_HOME", "/opt/kubetee-workspace"))
        self.restic = self.home / "bin" / "restic"
        control = os.environ.get("KUBETEE_WORKSPACE_CONTROL_DIR", "/dev/shm/kubetee-workspace")
        self.control = Path(control)
        self.sandbox = Path(os.environ.get("KUBETEE_WORKSPACE_SANDBOX", "/sandbox"))
        self.agent_ctl = os.environ.get(
            "KUBETEE_WORKSPACE_AGENT_CTL", "/opt/fabric/bin/fabric-agent-ctl"
        )
        self.confine = os.environ.get("KUBETEE_WORKSPACE_CONFINE", "require")
        if self.confine not in ("require", "off"):
            raise WorkspaceError("KUBETEE_WORKSPACE_CONFINE must be require or off")
        self.interval = _int_setting("KUBETEE_WORKSPACE_INTERVAL_SECONDS", 300, 5, 86400)
        self.pack_size = _int_setting("KUBETEE_WORKSPACE_PACK_SIZE_MIB", 16, 4, 128)
        self.connections = _int_setting("KUBETEE_WORKSPACE_CONNECTIONS", 2, 1, 8)
        self.start_wait = _int_setting("KUBETEE_WORKSPACE_START_WAIT_SECONDS", 1800, 0, 86400)
        self.stop_budget = _int_setting("KUBETEE_WORKSPACE_STOP_SECONDS", 20, 0, 600)
        self.temporary = os.environ.get("TMPDIR") or "/tmp"
        excludes = os.environ.get("KUBETEE_WORKSPACE_EXCLUDES", ".cache")
        self.excludes = [item.strip().strip("/") for item in excludes.split(",")]
        self.excludes = [item for item in self.excludes if item]
        for item in self.excludes:
            if ".." in item.split("/"):
                raise WorkspaceError("KUBETEE_WORKSPACE_EXCLUDES lists paths inside the workspace")

    @property
    def requests(self):
        return self.control / "requests"

    @property
    def status_file(self):
        return self.control / "status.json"

    @property
    def restic_home(self):
        return self.control / "home"

    @property
    def private_paths(self):
        """Paths the agent's Landlock layer excludes."""
        return [str(self.control), str(self.home)]


# Output ----------------------------------------------------------------------

_redactions = []


def redact(text):
    """Remove every known secret value from TEXT."""
    text = str(text)
    for value in _redactions:
        if value:
            text = text.replace(value, "[redacted]")
    return text


def timestamp(moment):
    when = datetime.datetime.fromtimestamp(moment, datetime.UTC)
    return when.isoformat(timespec="seconds").replace("+00:00", "Z")


def now():
    return timestamp(time.time())


def log(event, **fields):
    """One JSON line on standard error, for the sandbox log. Never a secret."""
    record = {"time": now(), "component": PROGRAM, "event": event}
    for key, value in fields.items():
        record[key] = redact(value) if isinstance(value, str) else value
    sys.stderr.write(json.dumps(record, sort_keys=True) + "\n")
    sys.stderr.flush()


# Credentials -----------------------------------------------------------------

_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_PREFIX = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")
_HOST = re.compile(r"^[A-Za-z0-9.-]+(:[0-9]{1,5})?$")
_REGION = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_KEY = re.compile(r"^[0-9a-f]{64}$")
_ACCESS = re.compile(r"^[\x21-\x7e]{3,256}$")
_SECRET = re.compile(r"^[\x21-\x7e]{8,256}$")


class Credentials:
    """Storage location, S3 token and repository key, held in memory only."""

    FIELDS = (
        "endpoint",
        "region",
        "bucket",
        "prefix",
        "access_key_id",
        "secret_access_key",
        "repository_key",
    )

    def __init__(self, document):
        if not isinstance(document, dict):
            raise WorkspaceError("the credentials must be a JSON object")
        unknown = set(document) - set(self.FIELDS)
        if unknown:
            raise WorkspaceError(f"unknown credential fields: {', '.join(sorted(unknown))}")
        value = {field: document.get(field) for field in self.FIELDS}
        for field, text in value.items():
            if text is not None and not isinstance(text, str):
                raise WorkspaceError(f"{field} must be a string")
        endpoint = (value["endpoint"] or DEFAULT_ENDPOINT).strip().rstrip("/")
        if not endpoint.startswith("https://") or not _HOST.match(endpoint[len("https://") :]):
            raise WorkspaceError("endpoint must be https://HOST or https://HOST:PORT, with no path")
        region = (value["region"] or DEFAULT_REGION).strip()
        if not _REGION.match(region):
            raise WorkspaceError("region may hold only letters, digits and hyphens")
        bucket = (value["bucket"] or "").strip()
        if not _BUCKET.match(bucket) or ".." in bucket:
            raise WorkspaceError("bucket must be a valid S3 bucket name")
        prefix = (value["prefix"] or DEFAULT_PREFIX).strip().strip("/")
        if not _PREFIX.match(prefix) or any(part in (".", "..") for part in prefix.split("/")):
            raise WorkspaceError("prefix may hold letters, digits, '.', '_', '-' and '/' only")
        access = (value["access_key_id"] or "").strip()
        secret = (value["secret_access_key"] or "").strip()
        if not _ACCESS.match(access) or not _SECRET.match(secret):
            raise WorkspaceError(
                "access_key_id (3 characters or more) and secret_access_key (8 or more) are needed"
            )
        key = (value["repository_key"] or "").strip().lower()
        if not _KEY.match(key):
            raise WorkspaceError("repository_key must be 256 bits, as 64 hexadecimal characters")
        self.endpoint, self.region, self.bucket, self.prefix = endpoint, region, bucket, prefix
        self.access_key_id, self.secret_access_key, self.repository_key = access, secret, key

    def __repr__(self):
        return f"Credentials({self.location()!r})"

    def secret_values(self):
        return [self.access_key_id, self.secret_access_key, self.repository_key]

    def repository(self):
        return f"s3:{self.endpoint}/{self.bucket}/{self.prefix}"

    def location(self):
        """What may be shown: where the repository is, not how to open it."""
        return {
            "endpoint": self.endpoint,
            "region": self.region,
            "bucket": self.bucket,
            "prefix": self.prefix,
        }


# Control directory -----------------------------------------------------------

MEMORY_FILESYSTEMS = {"tmpfs", "ramfs"}


def _unescape_mount(text):
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), text)


def parse_mountinfo(text):
    """Mount points and filesystem types from /proc/self/mountinfo."""
    mounts = []
    for line in text.splitlines():
        before, separator, after = line.partition(" - ")
        fields = before.split()
        if not separator or len(fields) < 5 or not after.split():
            continue
        mounts.append((_unescape_mount(fields[4]), after.split()[0]))
    return mounts


def _within(path, directory):
    path, directory = str(path), str(directory)
    return path == directory or directory == "/" or path.startswith(directory.rstrip("/") + "/")


def filesystem_of(path, mounts):
    best, kind = "", None
    for point, fstype in mounts:
        if _within(path, point) and len(point) >= len(best):
            best, kind = point, fstype
    return kind


def read_mounts():
    try:
        return parse_mountinfo(Path("/proc/self/mountinfo").read_text())
    except OSError:
        return []


def _check_private_directory(path):
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode):
        raise WorkspaceError(f"{path} is not a directory")
    if info.st_uid != os.getuid():
        raise WorkspaceError(f"{path} is not owned by this user")
    if info.st_mode & 0o077:
        raise WorkspaceError(f"{path} is open to other users")


def prepare_control(settings, create):
    """Check, and with CREATE make, the memory-backed control directory."""
    kind = filesystem_of(str(settings.control), read_mounts())
    if kind not in MEMORY_FILESYSTEMS:
        raise WorkspaceError(
            f"the control directory {settings.control} is not on a memory filesystem "
            f"(found {kind or 'nothing'}); the sandbox policy must make it writable"
        )
    for directory in (settings.control, settings.requests, settings.restic_home):
        if create:
            try:
                os.mkdir(directory, 0o700)
            except FileExistsError:
                pass
            except OSError as error:
                raise WorkspaceError(f"cannot create {directory}: {error.strerror}") from None
        try:
            _check_private_directory(directory)
        except FileNotFoundError:
            message = f"{directory} does not exist; is the workspace program running?"
            raise WorkspaceError(message) from None


def write_private(path, data):
    """Write DATA to PATH whole, mode 0600, without following links."""
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def read_private(path, limit):
    """Read a 0600 file this user owns, without following links."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise WorkspaceError(f"{path.name} is not a private file of this user")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise WorkspaceError(f"{path.name} is too large")
    return data


def read_status(settings):
    try:
        return json.loads(read_private(settings.status_file, 1 << 20))
    except FileNotFoundError:
        raise WorkspaceError("the workspace program is not running in this sandbox") from None


def submit(settings, kind, payload=None):
    """Hand a request to the running workspace program; return its id."""
    prepare_control(settings, create=False)
    identifier = f"{time.time_ns()}-{secrets.token_hex(4)}"
    document = {"id": identifier, "kind": kind}
    if payload is not None:
        document["payload"] = payload
    write_private(settings.requests / f"{identifier}.json", json.dumps(document).encode())
    return identifier


def wait_for_request(settings, identifier, timeout, done=None):
    """Follow the state until the request is answered and DONE holds."""
    deadline = time.monotonic() + timeout
    shown = None
    while time.monotonic() < deadline:
        status = read_status(settings)
        if status.get("state") != shown:
            shown = status.get("state")
            sys.stderr.write(f"{PROGRAM}: {shown}\n")
        answers = [item for item in status.get("requests", []) if item.get("id") == identifier]
        answer = answers[0] if answers else None
        if answer is not None:
            if answer.get("result") != "accepted":
                raise WorkspaceError(answer.get("message") or "the request was refused")
            if done is None or done(status):
                return status
        if status.get("state") in (STOPPED, FAILED):
            raise WorkspaceError(f"the workspace program is {status.get('state')}")
        time.sleep(0.5)
    raise WorkspaceError("timed out waiting for the workspace program")


# Landlock --------------------------------------------------------------------

_SYS_CREATE_RULESET, _SYS_ADD_RULE, _SYS_RESTRICT_SELF = 444, 445, 446
_CREATE_RULESET_VERSION = 1
_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38
_SCOPE_SIGNAL = 1 << 1
_EXECUTE, _WRITE_FILE, _READ_FILE = 1 << 0, 1 << 1, 1 << 2
_REFER, _TRUNCATE, _IOCTL_DEV = 1 << 13, 1 << 14, 1 << 15
_FILE_RIGHTS = _EXECUTE | _WRITE_FILE | _READ_FILE | _TRUNCATE | _IOCTL_DEV

# Names to try where a directory cannot be listed under the sandbox's own
# Landlock rules, such as / and /dev. The image records its own top level.
_CANDIDATES = {
    "/": (
        "app bin boot dev etc home lib lib32 lib64 libx32 media mnt opt proc root run sandbox "
        "sbin srv sys tmp usr var"
    ),
    "/dev": (
        "console core fd full mqueue null ptmx pts random shm stderr stdin stdout "
        "termination-log tty urandom zero"
    ),
}


class _RulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


_LIBC = None


def _syscall(number, *arguments):
    """syscall(2) with integer arguments widened to machine words; returns (result, errno)."""
    global _LIBC
    if _LIBC is None:
        _LIBC = ctypes.CDLL(None, use_errno=True)
        _LIBC.syscall.restype = ctypes.c_long
    ctypes.set_errno(0)
    words = [ctypes.c_long(argument) for argument in arguments]
    result = _LIBC.syscall(ctypes.c_long(number), *words)
    return result, ctypes.get_errno()


def landlock_abi():
    """The kernel's Landlock ABI version, or 0 without Landlock."""
    try:
        result, _ = _syscall(_SYS_CREATE_RULESET, 0, 0, _CREATE_RULESET_VERSION)
    except (AttributeError, OSError):
        return 0
    return max(result, 0)


def _handled_rights(abi):
    rights = (1 << 13) - 1
    if abi >= 2:
        rights |= _REFER
    if abi >= 3:
        rights |= _TRUNCATE
    if abi >= 5:
        rights |= _IOCTL_DEV
    return rights


def _children(directory, mounts, extra):
    try:
        return sorted(os.listdir(directory))
    except OSError:
        names = set(_CANDIDATES.get(directory, "").split()) | set(extra.get(directory, ()))
        for point, _ in mounts:
            if point != directory and _within(point, directory):
                names.add(point[len(directory.rstrip("/")) + 1 :].split("/")[0])
        return sorted(name for name in names if name)


def grant_paths(excluded, mounts=None, extra=None):
    """Paths whose subtrees together hold everything except EXCLUDED.

    Symbolic links get no rule of their own: Landlock checks the path a link
    resolves to, and the walk reaches that path by itself unless it is excluded.
    """
    mounts = read_mounts() if mounts is None else mounts
    extra = extra or {}
    excluded = [os.path.realpath(path) for path in excluded]
    granted = []

    def walk(directory):
        for name in _children(directory, mounts, extra):
            path = os.path.join(directory, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode) or any(_within(path, item) for item in excluded):
                continue
            if any(_within(item, path) for item in excluded):
                if stat.S_ISDIR(info.st_mode):
                    walk(path)
                continue
            granted.append(path)

    walk("/")
    return granted


def _root_entries(settings):
    try:
        return {"/": (settings.home / "share" / "rootfs-entries").read_text().split()}
    except OSError:
        return {}


def confine(settings, required):
    """Add a Landlock layer that hides the workspace program's private paths.

    The layer grants every right on every subtree except the private paths,
    so the agent keeps the access the sandbox policy gives it and loses only
    those. Processes in the layer also cannot trace processes outside it, so
    they cannot read this program's memory or restic's environment. From ABI 6
    they cannot signal them either; on older kernels they could stop or kill
    them, which halts saving but reveals nothing.
    """
    if settings.confine == "off":
        return None
    abi = landlock_abi()
    if abi < 1:
        if required:
            raise WorkspaceError(NO_LANDLOCK)
        return None
    handled = _handled_rights(abi)
    attr = _RulesetAttr(handled, 0, _SCOPE_SIGNAL if abi >= 6 else 0)
    size = 8 if abi < 4 else 16 if abi < 6 else 24
    ruleset, error = _syscall(_SYS_CREATE_RULESET, ctypes.addressof(attr), size, 0)
    if ruleset < 0:
        raise WorkspaceError(f"cannot create a Landlock ruleset: {os.strerror(error)}")
    granted, skipped = 0, []
    try:
        for path in grant_paths(settings.private_paths, extra=_root_entries(settings)):
            try:
                descriptor = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                directory = stat.S_ISDIR(os.fstat(descriptor).st_mode)
                rights = handled if directory else handled & _FILE_RIGHTS
                rule = _PathBeneathAttr(rights, descriptor)
                address = ctypes.addressof(rule)
                result, error = _syscall(_SYS_ADD_RULE, ruleset, _RULE_PATH_BENEATH, address, 0)
                if result < 0:
                    # A path the kernel will not take a rule for stays closed to
                    # the agent, which is never less safe.
                    skipped.append(f"{path} ({os.strerror(error)})")
                else:
                    granted += 1
            finally:
                os.close(descriptor)
        if skipped:
            sys.stderr.write(f"{PROGRAM}: no Landlock rule for {', '.join(skipped[:5])}\n")
        ctypes.set_errno(0)
        values = [ctypes.c_ulong(value) for value in (1, 0, 0, 0)]
        result = _LIBC.prctl(ctypes.c_int(_PR_SET_NO_NEW_PRIVS), *values)
        error = ctypes.get_errno()
        if result != 0:
            raise WorkspaceError(f"cannot set no_new_privs: {os.strerror(error)}")
        result, error = _syscall(_SYS_RESTRICT_SELF, ruleset, 0)
        if result < 0:
            raise WorkspaceError(f"cannot enforce the Landlock layer: {os.strerror(error)}")
    finally:
        os.close(ruleset)
    return {"abi": abi, "rules": granted, "signals_scoped": abi >= 6}


# restic ----------------------------------------------------------------------


class Restic:
    """restic with the customer's repository, credentials in its environment only."""

    def __init__(self, settings, credentials):
        self.settings = settings
        self.credentials = credentials

    def environment(self):
        settings, credentials = self.settings, self.credentials
        environment = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(settings.restic_home),
            "XDG_CACHE_HOME": str(settings.restic_home / "cache"),
            "TMPDIR": settings.temporary,
            "RESTIC_REPOSITORY": credentials.repository(),
            "RESTIC_PASSWORD": credentials.repository_key,
            "AWS_ACCESS_KEY_ID": credentials.access_key_id,
            "AWS_SECRET_ACCESS_KEY": credentials.secret_access_key,
            "AWS_DEFAULT_REGION": credentials.region,
        }
        for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
            if os.environ.get(name):
                environment[name] = os.environ[name]
        return environment

    def arguments(self, *arguments):
        settings, credentials = self.settings, self.credentials
        return [
            str(settings.restic),
            "--no-cache",
            "--json",
            "--quiet",
            "--retry-lock",
            "2m",
            "--pack-size",
            str(settings.pack_size),
            "-o",
            f"s3.region={credentials.region}",
            "-o",
            "s3.bucket-lookup=path",
            "-o",
            f"s3.connections={settings.connections}",
            *arguments,
        ]

    def run(self, *arguments, timeout):
        try:
            done = subprocess.run(
                self.arguments(*arguments),
                env=self.environment(),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise WorkspaceError(f"restic {arguments[0]} timed out after {timeout} s") from None
        stdout = done.stdout.decode(errors="replace")
        return done.returncode, stdout, done.stderr.decode(errors="replace")


def restic_error(stderr):
    """The error restic reported, without secrets."""
    message = ""
    for line in stderr.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            message = line
            continue
        if isinstance(record, dict) and record.get("message_type") in ("exit_error", "error"):
            inner = record.get("message") or (record.get("error") or {}).get("message")
            if inner:
                message = str(inner)
    return redact(message)[:400] or "restic failed without a message"


def missing_bucket(stderr):
    text = stderr.lower()
    return "nosuchbucket" in text or "bucket does not exist" in text


def json_lines(text):
    for line in text.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            yield record


# Supervisor ------------------------------------------------------------------


class Supervisor:
    """Holds the agent until the workspace is ready, then saves it on a timer."""

    def __init__(self, settings, command):
        self.settings = settings
        self.command = command
        self.state = AWAITING
        self.since = now()
        self.credentials = None
        self.agent = None
        self.agent_result = None
        self.stop_requested = False
        self.next_snapshot = None
        self.status = {
            "state": AWAITING,
            "backup": None,
            "snapshot_interval_seconds": settings.interval,
            "last_snapshot": None,
            "last_snapshot_attempt": None,
            "next_snapshot": None,
            "restored_snapshot": None,
            "last_error": None,
            "requests": [],
            "agent": "not_started",
            "confinement": None,
            "restic": None,
        }

    # State and status

    def publish(self):
        self.status["state"] = self.state
        self.status["state_since"] = self.since
        self.status["updated"] = now()
        upcoming = self.next_snapshot
        self.status["next_snapshot"] = timestamp(upcoming) if upcoming else None
        document = json.dumps(self.status, sort_keys=True, indent=2)
        write_private(self.settings.status_file, document.encode())

    def enter(self, state, **fields):
        self.state, self.since = state, now()
        log("state", state=state, **fields)
        self.publish()

    def error(self, message):
        message = redact(message)
        self.status["last_error"] = {"time": now(), "message": message}
        log("error", state=self.state, message=message)

    def answer(self, identifier, kind, result, message=""):
        answer = {
            "id": identifier,
            "kind": kind,
            "result": result,
            "message": redact(message),
            "time": now(),
        }
        self.status["requests"] = [*self.status["requests"], answer][-10:]
        self.publish()

    def forget_credentials(self):
        self.credentials = None
        self.status["backup"] = None
        self.reset_redactions()

    def reset_redactions(self):
        """Redact the credentials in use, and no others."""
        _redactions[:] = self.credentials.secret_values() if self.credentials else []

    # Requests

    def requests(self):
        try:
            names = sorted(os.listdir(self.settings.requests))
        except OSError:
            return
        for name in names:
            if not name.endswith(".json") or name.startswith("."):
                continue
            path = self.settings.requests / name
            try:
                document = json.loads(read_private(path, REQUEST_LIMIT))
            except (OSError, ValueError, WorkspaceError) as error:
                reason = str(error) if isinstance(error, WorkspaceError) else "unreadable"
                log("request_ignored", reason=reason)
                document = None
            finally:
                try:
                    os.unlink(path)
                except OSError:
                    pass
            if not isinstance(document, dict):
                continue
            identifier, kind = str(document.get("id", "")), document.get("kind")
            try:
                message = self.handle(kind, document.get("payload"))
                self.answer(identifier, kind, "accepted", message)
            except WorkspaceError as error:
                self.answer(identifier, kind, "refused", str(error))
            if self.stop_requested:
                return

    def handle(self, kind, payload):
        if kind == "unlock":
            credentials = Credentials(payload)
            _redactions.extend(credentials.secret_values())
            try:
                log("unlock_requested", **credentials.location())
                if self.state == AWAITING:
                    return self.open_and_start(credentials)
                if self.state == RUNNING_WITHOUT_BACKUP:
                    return self.attach(credentials)
                raise WorkspaceError(
                    f"the workspace is {self.state}; restart the sandbox to use other credentials"
                )
            finally:
                self.reset_redactions()
        if kind == "start-empty":
            if self.state != AWAITING:
                raise WorkspaceError(f"the workspace is {self.state}")
            self.forget_credentials()
            self.enter(RUNNING_WITHOUT_BACKUP)
            self.start_agent()
            return "the agent started with an empty workspace; nothing is saved"
        if kind == "snapshot":
            if self.state != RUNNING:
                raise WorkspaceError(f"the workspace is {self.state}; nothing to save")
            if not self.snapshot():
                raise WorkspaceError(self.status["last_error"]["message"])
            return "snapshot taken"
        raise WorkspaceError("unknown request")

    # Repository

    def open_repository(self, restic):
        """Return the latest snapshot, None for an empty repository; init a missing one."""
        self.enter(OPENING)
        code, _, stderr = restic.run("cat", "config", timeout=300)
        if code == 10 or (code == 1 and missing_bucket(stderr)):
            self.enter(INITIALISING)
            code, _, stderr = restic.run("init", timeout=600)
            if code != 0:
                raise WorkspaceError(f"cannot initialise the repository: {restic_error(stderr)}")
            log("repository_initialised")
            return None
        if code == 12:
            raise WorkspaceError("wrong repository key")
        if code != 0:
            raise WorkspaceError(f"cannot open the repository: {restic_error(stderr)}")
        selection = ("--host", SNAPSHOT_HOST, "--tag", SNAPSHOT_TAG, "--latest", "1")
        code, stdout, stderr = restic.run("snapshots", *selection, timeout=600)
        if code != 0:
            raise WorkspaceError(f"cannot list snapshots: {restic_error(stderr)}")
        try:
            snapshots = json.loads(stdout or "[]")
        except ValueError:
            raise WorkspaceError("restic listed snapshots in an unexpected form") from None
        snapshots = [item for item in snapshots if isinstance(item, dict) and item.get("id")]
        return max(snapshots, key=lambda item: item.get("time", ""), default=None)

    def open_and_start(self, credentials):
        restic = Restic(self.settings, credentials)
        try:
            latest = self.open_repository(restic)
            if latest is not None:
                self.enter(RESTORING, snapshot=latest["id"][:8])
                source = f"{latest['id']}:{self.settings.sandbox}"
                target = ("--target", str(self.settings.sandbox), "--verify")
                code, _, stderr = restic.run("restore", source, *target, timeout=6 * 3600)
                if code != 0:
                    raise WorkspaceError(f"the restore failed: {restic_error(stderr)}")
                restored = {"id": latest["id"][:8], "time": latest.get("time")}
                self.status["restored_snapshot"] = restored
                log("restored", snapshot=latest["id"][:8])
        except WorkspaceError as error:
            self.error(str(error))
            self.forget_credentials()
            self.enter(AWAITING)
            raise
        self.credentials = credentials
        self.status["backup"] = credentials.location()
        self.next_snapshot = time.time() + self.settings.interval
        self.enter(RUNNING)
        self.start_agent()
        if latest is not None:
            return "restored the latest snapshot"
        return "the repository is empty; the agent started with an empty workspace"

    def attach(self, credentials):
        """Start saving an agent that began empty, into a repository with no snapshot."""
        restic = Restic(self.settings, credentials)
        state = self.state
        try:
            latest = self.open_repository(restic)
        except WorkspaceError as error:
            self.error(str(error))
            self.enter(state)
            raise
        if latest is not None:
            self.enter(state)
            raise WorkspaceError(
                "that repository already holds snapshots; restart the sandbox to restore it, "
                "or use an empty prefix"
            )
        self.credentials = credentials
        self.status["backup"] = credentials.location()
        self.next_snapshot = time.time()
        self.enter(RUNNING)
        return "saving started"

    def snapshot(self, timeout=1800):
        restic = Restic(self.settings, self.credentials)
        sandbox = str(self.settings.sandbox)
        excludes = []
        for item in ["lost+found", *self.settings.excludes]:
            excludes += ["--exclude", os.path.join(sandbox, item)]
        self.status["last_snapshot_attempt"] = now()
        try:
            code, stdout, stderr = restic.run(
                "backup",
                sandbox,
                "--host",
                SNAPSHOT_HOST,
                "--tag",
                SNAPSHOT_TAG,
                "--one-file-system",
                "--skip-if-unchanged",
                "--exclude-caches",
                *excludes,
                timeout=timeout,
            )
        except WorkspaceError as error:
            code, stdout, stderr = None, "", str(error)
        self.next_snapshot = time.time() + self.settings.interval
        if code in (0, 3):
            lines = json_lines(stdout)
            summaries = [line for line in lines if line.get("message_type") == "summary"]
            identifier = str((summaries[-1] if summaries else {}).get("snapshot_id") or "")[:8]
            if not identifier:
                result = "unchanged"
            else:
                result = "created_with_warnings" if code == 3 else "created"
            saved = {"time": now(), "id": identifier or None, "result": result}
            self.status["last_snapshot"] = saved
            log("snapshot", result=result, snapshot=identifier or None)
            self.publish()
            return True
        self.error(f"the snapshot failed: {restic_error(stderr) if code is not None else stderr}")
        self.publish()
        return False

    # Agent

    def start_agent(self):
        command = [sys.executable, "-I", os.path.abspath(__file__), "_confine", "--", *self.command]
        # The credentials never enter this process's environment, so the agent
        # gets that environment unchanged.
        self.agent = subprocess.Popen(command, env=dict(os.environ), close_fds=True)
        self.status["agent"] = "running"
        log("agent_started", pid=self.agent.pid)
        self.publish()

    def on_signal(self, number, _frame):
        self.stop_requested = True
        if self.agent is not None and self.agent.poll() is None:
            try:
                self.agent.send_signal(number)
            except OSError:
                pass

    def run(self):
        prepare_control(self.settings, create=True)
        for path in self.settings.requests.iterdir():
            path.unlink()
        if not self.settings.restic.is_file() or not os.access(self.settings.restic, os.X_OK):
            raise WorkspaceError(f"restic is missing at {self.settings.restic}")
        version = subprocess.run(
            [str(self.settings.restic), "version", "--json"],
            capture_output=True,
            timeout=60,
            check=False,
        )
        try:
            self.status["restic"] = json.loads(version.stdout).get("version")
        except ValueError:
            raise WorkspaceError("restic does not run") from None
        abi = landlock_abi()
        if self.settings.confine == "off":
            self.status["confinement"] = {"landlock_abi": None, "signals_scoped": False}
        elif abi < 1:
            raise WorkspaceError(NO_LANDLOCK)
        else:
            self.status["confinement"] = {"landlock_abi": abi, "signals_scoped": abi >= 6}
            if abi < 6:
                log(
                    "confinement",
                    landlock_abi=abi,
                    message="this kernel's Landlock cannot keep the agent from signalling "
                    "this program and restic; it can still not read the credentials",
                )
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(number, self.on_signal)
        self.enter(AWAITING, restic=self.status["restic"])
        while not self.stop_requested:
            self.requests()
            if self.agent is not None and self.agent.poll() is not None:
                self.agent_result = self.agent.returncode
                self.status["agent"] = "exited"
                log("agent_exited", code=self.agent_result)
                break
            due = self.next_snapshot is not None and time.time() >= self.next_snapshot
            if self.state == RUNNING and due:
                self.snapshot()
            time.sleep(0.5)
        return self.shutdown()

    def shutdown(self):
        deadline = time.monotonic() + self.settings.stop_budget
        self.enter(STOPPING)
        if self.agent is not None and self.agent.poll() is None:
            self.agent.terminate()
            try:
                self.agent.wait(timeout=max(1.0, (deadline - time.monotonic()) / 2))
            except subprocess.TimeoutExpired:
                self.agent.kill()
                self.agent.wait()
            self.agent_result = self.agent.returncode
            self.status["agent"] = "exited"
        remaining = int(deadline - time.monotonic())
        if self.state != RUNNING_WITHOUT_BACKUP and self.credentials is not None and remaining >= 2:
            self.snapshot(timeout=remaining)
        self.forget_credentials()
        self.enter(STOPPED)
        if self.agent_result is None:
            return 0
        return self.agent_result if self.agent_result >= 0 else 128 - self.agent_result


# Customer input --------------------------------------------------------------


def _prompt(label, default=None, hidden=False):
    shown = f"{label} [{default}]: " if default else f"{label}: "
    sys.stderr.write(shown)
    sys.stderr.flush()
    if hidden:
        import termios

        descriptor = sys.stdin.fileno()
        previous = termios.tcgetattr(descriptor)
        quiet = list(previous)
        quiet[3] &= ~termios.ECHO
        termios.tcsetattr(descriptor, termios.TCSADRAIN, quiet)
        try:
            line = sys.stdin.readline()
        finally:
            termios.tcsetattr(descriptor, termios.TCSADRAIN, previous)
            sys.stderr.write("\n")
    else:
        line = sys.stdin.readline()
    return line.strip() or default


def refuse_a_shared_terminal(settings):
    """Refuse to take the credentials from a terminal once an agent may run.

    The sandbox policy lets the agent open terminals under /dev/pts, so it
    could read what the customer types into one. Before any agent runs the
    terminal is safe; after that the credentials must come through a pipe,
    which the agent cannot open.
    """
    if not os.isatty(sys.stdin.fileno()):
        return
    state = read_status(settings).get("state")
    if state != AWAITING:
        raise WorkspaceError(
            f"the workspace is {state}, so an agent may be running and could read this "
            "terminal; pipe the credentials as a JSON document instead: "
            "`unlock --from-stdin`, in an exec session without --tty"
        )


def read_credentials(from_stdin):
    if from_stdin:
        data = sys.stdin.buffer.read(REQUEST_LIMIT + 1)
        if len(data) > REQUEST_LIMIT:
            raise WorkspaceError("the credentials document is too large")
        try:
            return json.loads(data)
        except ValueError:
            raise WorkspaceError("standard input is not a JSON object") from None
    if not os.isatty(sys.stdin.fileno()):
        raise WorkspaceError("standard input is no terminal; use --from-stdin and a JSON document")
    return {
        "endpoint": _prompt("Storage endpoint", DEFAULT_ENDPOINT),
        "region": _prompt("Region", DEFAULT_REGION),
        "bucket": _prompt("Bucket"),
        "prefix": _prompt("Repository prefix in the bucket", DEFAULT_PREFIX),
        "access_key_id": _prompt("Access key ID", hidden=True),
        "secret_access_key": _prompt("Secret access key", hidden=True),
        "repository_key": _prompt("Repository key (64 hexadecimal characters)", hidden=True),
    }


# Commands --------------------------------------------------------------------


def command_supervise(settings, command):
    if not settings.enabled:
        os.execv(command[0], command)
    try:
        return Supervisor(settings, command).run()
    except WorkspaceError as error:
        log("failed", message=str(error))
        failure = {"state": FAILED, "last_error": {"time": now(), "message": redact(str(error))}}
        try:
            write_private(settings.status_file, json.dumps(failure).encode())
        except OSError:
            pass
        return 1


def wait_until_ready(settings):
    deadline = time.monotonic() + settings.start_wait
    hinted = False
    while True:
        try:
            state = read_status(settings).get("state")
        except (WorkspaceError, OSError, ValueError):
            state = None
        if state in READY_STATES:
            break
        if state in (STOPPED, FAILED):
            raise WorkspaceError(f"the workspace program is {state}")
        if time.monotonic() >= deadline:
            raise WorkspaceError("the workspace is still locked; run `kubetee-workspace unlock`")
        if not hinted:
            sys.stderr.write(
                f"{PROGRAM}: waiting for the workspace to be unlocked; in another terminal run\n"
                "  openshell sandbox exec -n SANDBOX --no-login-shell --tty -- \\\n"
                "    /opt/kubetee-workspace/bin/kubetee-workspace unlock\n"
            )
            hinted = True
        time.sleep(1)
    socket = os.environ.get("FABRIC_HOST_SOCKET")
    if socket:
        until = time.monotonic() + 120
        while not os.path.exists(socket) and time.monotonic() < until:
            time.sleep(0.5)


def command_agent(settings, arguments):
    command = [settings.agent_ctl, *arguments]
    if not settings.enabled:
        os.execv(command[0], command)
    operation = arguments[0] if arguments else ""
    if operation == "serve":
        return command_supervise(settings, command)
    if operation in WAIT_OPERATIONS:
        wait_until_ready(settings)
    confine(settings, required=operation in WAIT_OPERATIONS)
    os.execv(command[0], command)


def command_confine(settings, command):
    confine(settings, required=True)
    os.execvp(command[0], command)


def command_status(settings, as_json):
    status = read_status(settings)
    if as_json:
        print(json.dumps(status, indent=2, sort_keys=True))
        return 0
    backup = status.get("backup") or {}
    snapshot = status.get("last_snapshot") or {}
    error = status.get("last_error") or {}
    location = "none"
    if backup:
        location = f"{backup.get('endpoint')}/{backup.get('bucket')}/{backup.get('prefix')}"
    saved = "-"
    if snapshot:
        saved = f"{snapshot.get('time')} {snapshot.get('id') or ''} {snapshot.get('result')}"
    confinement = status.get("confinement") or {}
    if confinement.get("landlock_abi"):
        scoped = "scoped" if confinement.get("signals_scoped") else "not scoped"
        layer = f"Landlock ABI {confinement['landlock_abi']}, signals {scoped}"
    else:
        layer = "off"
    lines = [
        f"state:          {status.get('state')} (since {status.get('state_since')})",
        f"agent:          {status.get('agent')}",
        f"confinement:    {layer}",
        f"repository:     {location}",
        f"last snapshot:  {saved}",
        f"next snapshot:  {status.get('next_snapshot') or '-'}",
        f"last error:     {error.get('time', '')} {error.get('message', '-')}".strip(),
    ]
    print("\n".join(lines))
    return 0


def main(argv):
    settings = Settings()
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0
    command, arguments = argv[0], argv[1:]
    if command == "agent":
        return command_agent(settings, arguments)
    if command in ("run", "_confine"):
        if arguments[:1] == ["--"]:
            arguments = arguments[1:]
        if not arguments:
            raise WorkspaceError(f"{command} needs a command after --")
        if command == "run":
            return command_supervise(settings, arguments)
        return command_confine(settings, arguments)
    if command == "unlock":
        from_stdin = "--from-stdin" in arguments
        refuse_a_shared_terminal(settings)
        document = read_credentials(from_stdin)
        Credentials(document)
        identifier = submit(settings, "unlock", document)
        if "--no-wait" in arguments:
            print(identifier)
            return 0
        status = wait_for_request(
            settings, identifier, 6 * 3600, lambda status: status.get("state") in READY_STATES
        )
        print(f"{PROGRAM}: {status.get('state')}")
        return 0
    if command == "start-empty":
        identifier = submit(settings, "start-empty")
        wait_for_request(settings, identifier, 120)
        print(f"{PROGRAM}: {RUNNING_WITHOUT_BACKUP}")
        return 0
    if command == "snapshot":
        identifier = submit(settings, "snapshot")
        status = wait_for_request(settings, identifier, 3600) if "--wait" in arguments else None
        print(json.dumps((status or {}).get("last_snapshot")) if status else identifier)
        return 0
    if command == "status":
        return command_status(settings, "--json" in arguments)
    raise WorkspaceError(f"unknown command {command!r}; see --help")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except WorkspaceError as failure:
        sys.stderr.write(f"{PROGRAM}: {failure}\n")
        sys.exit(1)
    except OSError as failure:
        sys.stderr.write(f"{PROGRAM}: {failure.strerror or failure}\n")
        sys.exit(1 if failure.errno != errno.EINTR else 130)
