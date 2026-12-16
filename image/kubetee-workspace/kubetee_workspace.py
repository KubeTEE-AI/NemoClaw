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
directory; the program deletes the file as soon as it has read it and keeps
the values in its own memory. restic gets them through its own environment.
This program does not write them under /sandbox, log them, put them in the
agent's environment or pass them on a command line.

The agent runs under an extra Landlock layer with no rule for this program's
control directory or its install directory (restic included). The tests check
that the agent cannot list or read the control directory, cannot run restic,
and cannot open /proc/PID/environ or /proc/PID/mem of this program or of
restic. Every subcommand turns off core dumps and makes itself non-dumpable
before it reads a key, and restic inherits the core limit of 0. From Landlock
ABI 6 (Linux 6.12) the layer also keeps the agent from signalling processes
outside it; below ABI 6 the agent can stop or kill this program and restic,
which ends saving.

The sandbox policy lets the agent open terminals, so once an agent has run,
`unlock` refuses a terminal and takes the credentials only through a pipe.

Subcommands:
  agent OPERATION [ARGS...]  Run `fabric-agent-ctl OPERATION`; `serve` is held
                             until the workspace is unlocked and restored.
  run -- COMMAND [ARGS...]   The same supervision around any command.
  unlock [--from-stdin] [--create]
                             Supply the storage credentials and the key.
                             --create makes a new, empty repository when
                             there is none at that location.
  start-empty                Start the agent with an empty workspace and no
                             saving, for this start only.
  snapshot [--wait]          Save now.
  status [--json] [--check]  Show the state; never shows a secret. With
                             --check, exit 2 when saving needs attention.
"""

import ctypes
import datetime
import errno
import json
import os
import re
import resource
import secrets
import selectors
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

# The image runs this file as it is here. The unit tests run a copy with this
# set to True, which reads its paths from KUBETEE_TEST_* variables so that it
# can run outside the image. The image build refuses a file where it is True.
TEST_BUILD = False

PROGRAM = "kubetee-workspace"
INSTALL_DIR = "/opt/kubetee-workspace"
CONTROL_DIR = "/dev/shm/kubetee-workspace"
SANDBOX_DIR = "/sandbox"
AGENT_CTL = "/opt/fabric/bin/fabric-agent-ctl"
SNAPSHOT_HOST = "kubetee-workspace"
SNAPSHOT_TAG = "kubetee-workspace"
STAGING_PREFIX = ".kubetee-workspace-restore-"
DEFAULT_ENDPOINT = "https://s3.hippius.com"
DEFAULT_REGION = "decentralized"
DEFAULT_PREFIX = "kubetee-workspace"
REQUEST_LIMIT = 16 * 1024
WAIT_OPERATIONS = {"start"}
OPEN_ATTEMPTS = 5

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
TERMINAL_REFUSED = (
    "an agent has run in this sandbox and could read a terminal, so the credentials "
    "must come through a pipe: `unlock --from-stdin` in an exec session without --tty"
)
TYPED_WHILE_AGENT_RAN = (
    "an agent started while the credentials were typed and could have read this "
    "terminal; they were not sent. Treat the keys you typed as exposed"
)
RESTORE_INCOMPLETE = "a restore stopped while moving files into the workspace; restart the sandbox"
OTHER_WRITER = (
    "another writer added snapshots to this repository while this sandbox runs; "
    "the next start restores the newest snapshot, whichever sandbox saved it"
)


class WorkspaceError(Exception):
    """An error whose message is safe to show and log."""

    def __init__(self, message, reason=None):
        super().__init__(message)
        self.reason = reason


# Configuration ---------------------------------------------------------------


def _fixed(name, value):
    """VALUE; only a test build takes it from KUBETEE_TEST_<NAME>."""
    if TEST_BUILD:
        return os.environ.get(f"KUBETEE_TEST_{name}", value)
    return value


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
    """Fixed paths, and tuning from the environment. None of them is a secret.

    The paths, and whether the agent is confined, are not read from the
    environment: whoever sets the sandbox's environment cannot move them or
    turn the confinement off.
    """

    def __init__(self):
        self.home = Path(_fixed("HOME", INSTALL_DIR))
        self.restic = self.home / "bin" / "restic"
        self.control = Path(_fixed("CONTROL_DIR", CONTROL_DIR))
        self.sandbox = Path(_fixed("SANDBOX", SANDBOX_DIR))
        self.agent_ctl = _fixed("AGENT_CTL", AGENT_CTL)
        self.confine = _fixed("CONFINE", "require") != "off"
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


def parse_time(text):
    """Seconds since the epoch for an RFC 3339 time, or None."""
    try:
        moment = datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.UTC)
    return moment.timestamp()


def log(event, level="info", **fields):
    """One JSON line on standard error, for the sandbox log. Never a secret."""
    record = {"time": now(), "component": PROGRAM, "event": event, "level": level}
    for key, value in fields.items():
        record[key] = redact(value) if isinstance(value, str) else value
    sys.stderr.write(json.dumps(record, sort_keys=True) + "\n")
    sys.stderr.flush()


# Process ---------------------------------------------------------------------

_PR_SET_PDEATHSIG, _PR_GET_DUMPABLE, _PR_SET_DUMPABLE = 1, 3, 4
_PR_SET_NO_NEW_PRIVS = 38
_LIBC = None


def _libc():
    global _LIBC
    if _LIBC is None:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        libc.prctl.restype = ctypes.c_int
        _LIBC = libc
    return _LIBC


def prctl(option, value=0):
    """prctl(2) with one argument; returns (result, errno)."""
    libc = _libc()
    ctypes.set_errno(0)
    arguments = [ctypes.c_ulong(item) for item in (int(value), 0, 0, 0)]
    result = libc.prctl(ctypes.c_int(option), *arguments)
    return result, ctypes.get_errno()


def dies_with_this_process():
    """A preexec_fn: the child gets SIGTERM when this process ends.

    If this process has already ended by the time the child runs it, the child
    exits at once. This program has a single thread, which the signal follows.
    """
    parent = os.getpid()
    _libc()

    def arm():
        prctl(_PR_SET_PDEATHSIG, signal.SIGTERM)
        if os.getppid() != parent:
            os._exit(1)

    return arm


def harden():
    """Turn off core dumps for this process and what it starts.

    Every subcommand calls this first, before it reads a key. A hard limit of
    0 on core files cannot be raised without privilege and is inherited by
    restic and by the agent. A process that is not dumpable writes no core
    file either, and the kernel refuses other processes of the same user its
    /proc/PID/environ and /proc/PID/mem.
    """
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    result, error = prctl(_PR_SET_DUMPABLE, 0)
    if result != 0:
        raise WorkspaceError(f"cannot make this process non-dumpable: {os.strerror(error)}")


# Credentials -----------------------------------------------------------------

_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_PREFIX = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")
_HOST = re.compile(r"^[A-Za-z0-9.-]+(:[0-9]{1,5})?$")
_REGION = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_KEY = re.compile(r"^[0-9a-f]{64}$")
_ACCESS = re.compile(r"^[\x21-\x7e]{3,256}$")
_SECRET = re.compile(r"^[\x21-\x7e]{8,256}$")
_SNAPSHOT_ID = re.compile(r"^[0-9a-f]{64}$")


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


def submit(settings, kind, payload=None, **fields):
    """Hand a request to the running workspace program; return its id."""
    prepare_control(settings, create=False)
    identifier = f"{time.time_ns()}-{secrets.token_hex(4)}"
    document = {"id": identifier, "kind": kind, **fields}
    if payload is not None:
        document["payload"] = payload
    write_private(settings.requests / f"{identifier}.json", json.dumps(document).encode())
    return identifier


def wait_for_request(settings, identifier, timeout, done=None):
    """Follow the state until the request is answered and DONE holds.

    Returns the status and the answer; raises the refusal as a WorkspaceError.
    """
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
                message = answer.get("message") or "the request was refused"
                raise WorkspaceError(message, reason=answer.get("reason"))
            if done is None or done(status):
                return status, answer
        if status.get("state") in (STOPPED, FAILED):
            raise WorkspaceError(f"the workspace program is {status.get('state')}")
        time.sleep(0.5)
    raise WorkspaceError("timed out waiting for the workspace program")


# Workspace files -------------------------------------------------------------


def move_into(source, target):
    """Move the entries of SOURCE into TARGET, replacing entries in the way.

    Directories present in both are merged; any other entry of TARGET with the
    same name is replaced. Entries of TARGET that SOURCE lacks are kept, as
    restic's own restore keeps them.
    """
    for name in sorted(os.listdir(source)):
        origin, destination = os.path.join(source, name), os.path.join(target, name)
        moving = os.lstat(origin)
        try:
            present = os.lstat(destination)
        except FileNotFoundError:
            os.rename(origin, destination)
            continue
        if stat.S_ISDIR(moving.st_mode) and stat.S_ISDIR(present.st_mode):
            move_into(origin, destination)
            os.chmod(destination, stat.S_IMODE(moving.st_mode))
            continue
        if stat.S_ISDIR(present.st_mode):
            shutil.rmtree(destination)
        else:
            os.unlink(destination)
        os.rename(origin, destination)


def remove_staging(sandbox):
    """Remove restore staging directories left in SANDBOX."""
    try:
        entries = list(os.scandir(sandbox))
    except OSError:
        return
    for entry in entries:
        if not entry.name.startswith(STAGING_PREFIX):
            continue
        if entry.is_dir(follow_symlinks=False):
            shutil.rmtree(entry.path, ignore_errors=True)
        else:
            try:
                os.unlink(entry.path)
            except OSError:
                pass


# Landlock --------------------------------------------------------------------

_SYS_CREATE_RULESET, _SYS_ADD_RULE, _SYS_RESTRICT_SELF = 444, 445, 446
_CREATE_RULESET_VERSION = 1
_RULE_PATH_BENEATH = 1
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


def _syscall(number, *arguments):
    """syscall(2) with integer arguments widened to machine words; returns (result, errno)."""
    libc = _libc()
    ctypes.set_errno(0)
    words = [ctypes.c_long(argument) for argument in arguments]
    result = libc.syscall(ctypes.c_long(number), *words)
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
    those. Landlock also refuses processes in the layer ptrace access to
    processes outside it, which covers /proc/PID/environ and /proc/PID/mem;
    from ABI 6 it refuses them signals to those processes too. On older
    kernels they could stop or kill this program and restic, which halts
    saving.
    """
    if not settings.confine:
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
                # struct landlock_path_beneath_attr is packed: a u64, then an s32.
                rule = ctypes.create_string_buffer(struct.pack("=Qi", rights, descriptor), 12)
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
        result, error = prctl(_PR_SET_NO_NEW_PRIVS, 1)
        if result != 0:
            raise WorkspaceError(f"cannot set no_new_privs: {os.strerror(error)}")
        result, error = _syscall(_SYS_RESTRICT_SELF, ruleset, 0)
        if result < 0:
            raise WorkspaceError(f"cannot enforce the Landlock layer: {os.strerror(error)}")
    finally:
        os.close(ruleset)
    return {"abi": abi, "rules": granted, "signals_scoped": abi >= 6}


# restic ----------------------------------------------------------------------

_RETRY = b"returned error, retrying after"


class Restic:
    """restic with the customer's repository, credentials in its environment only."""

    def __init__(self, settings, credentials):
        self.settings = settings
        self.credentials = credentials

    def environment(self):
        """restic's whole environment.

        SSL_CERT_FILE and SSL_CERT_DIR are not passed on, so restic trusts
        only the image's own CA bundle: a proxy that terminates TLS for the
        storage endpoint makes restic fail instead of seeing its traffic.
        """
        settings, credentials = self.settings, self.credentials
        return {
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

    def run(self, *arguments, timeout, attempts=None):
        """Run restic; return (exit code, stdout, stderr).

        restic retries a failing storage request for up to 15 minutes, even
        when the server refuses it outright, such as for a wrong region. With
        ATTEMPTS, give up once restic has reported ATTEMPTS failed attempts and
        report the last error, instead of waiting for the timeout.
        """
        name = next((item for item in arguments if not item.startswith("-")), "")
        try:
            process = subprocess.Popen(
                self.arguments(*arguments),
                env=self.environment(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                # restic holds the keys; it must not outlive this program.
                preexec_fn=dies_with_this_process(),
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise WorkspaceError(
                f"cannot run restic: {getattr(error, 'strerror', None) or error}"
            ) from None
        out, err = process.stdout.fileno(), process.stderr.fileno()
        output = {out: bytearray(), err: bytearray()}
        errors = output[err]
        deadline = time.monotonic() + timeout
        problem = None
        try:
            with selectors.DefaultSelector() as selector:
                for descriptor in output:
                    selector.register(descriptor, selectors.EVENT_READ)
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        problem = f"restic {name} timed out after {timeout} s"
                        break
                    for key, _ in selector.select(min(remaining, 1.0)):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            selector.unregister(key.fd)
                            continue
                        output[key.fd] += chunk
                    if attempts and errors.count(_RETRY) >= attempts:
                        problem = f"restic {name} failed {attempts} times"
                        break
        finally:
            if problem is not None:
                process.kill()
            process.wait()
            process.stdout.close()
            process.stderr.close()
        stdout = bytes(output[out]).decode(errors="replace")
        stderr = bytes(errors).decode(errors="replace")
        if problem is not None:
            last = restic_error(stderr) if stderr.strip() else ""
            raise WorkspaceError(f"{problem}; last error: {last}" if last else problem)
        return process.returncode, stdout, stderr


def restic_error(stderr):
    """The last error restic reported, without secrets."""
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
    message = re.sub(r"^.*returned error, retrying after [^:]*: ", "", message)
    return redact(message)[:400] or "restic failed without a message"


def opening_hint(problem):
    """A likely cause for an error on opening the repository, or nothing.

    restic's first request is a HEAD, whose error answer has no body, so a
    request signed for the wrong region comes back as a bare 400.
    """
    if "400 Bad Request" in problem:
        return "; a 400 answer on opening usually means the region is wrong: check the region"
    return ""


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
        # Each start saves under its own host name, so that `restic snapshots`
        # tells the sandboxes that wrote to one repository apart.
        self.host = f"{SNAPSHOT_HOST}-{secrets.token_hex(4)}"
        self.state = AWAITING
        self.since = now()
        self.credentials = None
        self.agent = None
        self.agent_result = None
        self.stop_requested = False
        self.failure = None
        self.next_snapshot = None
        self.parent = None
        self.known = None
        self.incomplete = False
        self.status = {
            "state": AWAITING,
            "pid": os.getpid(),
            "sandbox_id": self.host,
            "backup": None,
            "snapshot_interval_seconds": settings.interval,
            "last_snapshot": None,
            "last_snapshot_attempt": None,
            "consecutive_failures": 0,
            "next_snapshot": None,
            "restored_snapshot": None,
            "other_writer": None,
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
        try:
            write_private(self.settings.status_file, document.encode())
        except OSError as error:
            log("status_not_written", level="error", message=error.strerror or str(error))

    def enter(self, state, **fields):
        self.state, self.since = state, now()
        log("state", state=state, **fields)
        self.publish()

    def error(self, message):
        message = redact(message)
        self.status["last_error"] = {"time": now(), "message": message}
        log("error", level="error", state=self.state, message=message)

    def answer(self, identifier, kind, result, message="", reason=None):
        answer = {
            "id": identifier,
            "kind": kind,
            "result": result,
            "message": redact(message),
            "time": now(),
        }
        if reason:
            answer["reason"] = reason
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
                log("request_ignored", level="warning", reason=reason)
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
                message = self.handle(kind, document)
                self.answer(identifier, kind, "accepted", message)
            except WorkspaceError as error:
                self.answer(identifier, kind, "refused", str(error), error.reason)
            except OSError as error:
                message = f"the request failed: {error.strerror or error}"
                self.error(message)
                self.answer(identifier, kind, "refused", message)
            if self.stop_requested:
                return

    def handle(self, kind, document):
        if kind == "unlock":
            # The client says whether it read the credentials from a terminal.
            # An agent that has run may be able to read one, so the rule is
            # enforced here too, not only in the client.
            if document.get("terminal") is True and (
                self.status["agent"] != "not_started" or self.state != AWAITING
            ):
                raise WorkspaceError(TERMINAL_REFUSED)
            credentials = Credentials(document.get("payload"))
            create = document.get("create") is True
            _redactions.extend(credentials.secret_values())
            try:
                log("unlock_requested", create=create, **credentials.location())
                if self.incomplete:
                    raise WorkspaceError(RESTORE_INCOMPLETE)
                if self.state == AWAITING:
                    return self.open_and_start(credentials, create)
                if self.state == RUNNING_WITHOUT_BACKUP:
                    return self.attach(credentials, create)
                raise WorkspaceError(
                    f"the workspace is {self.state}; restart the sandbox to use other credentials"
                )
            except WorkspaceError as error:
                # Redact while these credentials are still known: the answer
                # is written after they are forgotten.
                raise WorkspaceError(redact(error), reason=error.reason) from None
            finally:
                self.reset_redactions()
        if kind == "start-empty":
            if self.state != AWAITING:
                raise WorkspaceError(f"the workspace is {self.state}")
            if self.incomplete:
                raise WorkspaceError(RESTORE_INCOMPLETE)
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

    def open_repository(self, restic, create):
        """Open the repository, or with CREATE make one where none exists.

        Returns the newest snapshot (None if there is none) and whether the
        repository was created. Only restic's definite answers that there is
        no repository (exit 10) or no bucket lead to init, and only on
        request; any other error is reported and changes nothing.
        """
        location = restic.credentials.repository()
        self.enter(OPENING)
        try:
            code, _, stderr = restic.run("cat", "config", timeout=300, attempts=OPEN_ATTEMPTS)
        except WorkspaceError as error:
            raise WorkspaceError(f"{error}{opening_hint(str(error))}") from None
        missing = code == 10 or (code == 1 and missing_bucket(stderr))
        if missing and not create:
            raise WorkspaceError(
                f"there is no repository at {location}; check the bucket and the prefix, "
                "or unlock with --create to make a new, empty repository there",
                reason="no_repository",
            )
        if missing:
            self.enter(INITIALISING)
            code, _, stderr = restic.run("init", timeout=600)
            if code != 0:
                raise WorkspaceError(f"cannot initialise the repository: {restic_error(stderr)}")
            log("repository_initialised", **restic.credentials.location())
            self.known = self.list_snapshots(restic)
            return None, True
        if code == 12:
            raise WorkspaceError("wrong repository key")
        if code != 0:
            problem = restic_error(stderr)
            raise WorkspaceError(f"cannot open the repository: {problem}{opening_hint(problem)}")
        selection = ("--tag", SNAPSHOT_TAG, "--latest", "1")
        code, stdout, stderr = restic.run("snapshots", *selection, timeout=600)
        if code != 0:
            raise WorkspaceError(f"cannot list snapshots: {restic_error(stderr)}")
        try:
            snapshots = json.loads(stdout or "[]")
        except ValueError:
            raise WorkspaceError("restic listed snapshots in an unexpected form") from None
        if not isinstance(snapshots, list):
            raise WorkspaceError("restic listed snapshots in an unexpected form")
        snapshots = [
            item
            for item in snapshots
            if isinstance(item, dict) and _SNAPSHOT_ID.match(str(item.get("id", "")))
        ]
        self.known = self.list_snapshots(restic)
        latest = max(snapshots, key=lambda item: parse_time(item.get("time")) or 0, default=None)
        return latest, False

    def list_snapshots(self, restic):
        """Short ids of every snapshot in the repository."""
        code, stdout, stderr = restic.run("--no-lock", "list", "snapshots", timeout=300)
        if code != 0:
            raise WorkspaceError(f"cannot list snapshots: {restic_error(stderr)}")
        lines = (line.strip() for line in stdout.splitlines())
        return {line[:8] for line in lines if _SNAPSHOT_ID.match(line)}

    def restore(self, restic, snapshot):
        """Restore SNAPSHOT next to the workspace, then move it into place.

        A restore that fails leaves the workspace as it was. If moving the
        restored files into place fails, the workspace is part restored, and
        neither start-empty nor another unlock is accepted until a restart.
        """
        short = snapshot["id"][:8]
        self.enter(RESTORING, snapshot=short)
        sandbox = self.settings.sandbox
        staging = sandbox / f"{STAGING_PREFIX}{secrets.token_hex(4)}"
        try:
            os.mkdir(staging, 0o700)
        except OSError as error:
            raise WorkspaceError(f"cannot prepare the restore: {error.strerror}") from None
        try:
            source = f"{snapshot['id']}:{sandbox}"
            target = ("--target", str(staging), "--verify")
            code, _, stderr = restic.run("restore", source, *target, timeout=6 * 3600)
            if code != 0:
                raise WorkspaceError(
                    f"the restore failed: {restic_error(stderr)}; the workspace is unchanged"
                )
            try:
                move_into(staging, sandbox)
            except OSError as error:
                self.incomplete = True
                raise WorkspaceError(f"{RESTORE_INCOMPLETE} ({error.strerror or error})") from None
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        moment = parse_time(snapshot.get("time"))
        self.status["restored_snapshot"] = {
            "id": short,
            "time": timestamp(moment) if moment else snapshot.get("time"),
            "sandbox_id": snapshot.get("hostname"),
        }
        log("restored", snapshot=short)

    def open_and_start(self, credentials, create):
        restic = Restic(self.settings, credentials)
        try:
            latest, created = self.open_repository(restic, create)
            if latest is not None:
                self.restore(restic, latest)
        except WorkspaceError as error:
            self.error(str(error))
            self.forget_credentials()
            self.known = None
            self.enter(AWAITING)
            raise
        self.credentials = credentials
        self.parent = latest["id"] if latest is not None else None
        self.status["backup"] = credentials.location()
        self.next_snapshot = time.time() + self.settings.interval
        self.enter(RUNNING)
        self.start_agent()
        location = credentials.repository()
        if latest is not None:
            restored = self.status["restored_snapshot"]
            return (
                f"restored snapshot {restored['id']} of {restored['time']}, saved by "
                f"{restored['sandbox_id']}, from {location}"
            )
        if created:
            return f"created a new, empty repository at {location}; the workspace starts empty"
        return f"the repository at {location} holds no snapshot; the workspace starts empty"

    def attach(self, credentials, create):
        """Start saving an agent that began empty, into a repository with no snapshot."""
        restic = Restic(self.settings, credentials)
        state = self.state
        try:
            latest, created = self.open_repository(restic, create)
        except WorkspaceError as error:
            self.error(str(error))
            self.known = None
            self.enter(state)
            raise
        if latest is not None:
            self.known = None
            self.enter(state)
            raise WorkspaceError(
                "that repository already holds snapshots; restart the sandbox to restore it, "
                "or use an empty prefix"
            )
        self.credentials = credentials
        self.parent = None
        self.status["backup"] = credentials.location()
        self.next_snapshot = time.time()
        self.enter(RUNNING)
        made = "a new repository at " if created else ""
        return f"saving started into {made}{credentials.repository()}"

    def snapshot(self, timeout=1800, check_writers=True):
        restic = Restic(self.settings, self.credentials)
        sandbox = str(self.settings.sandbox)
        excludes = []
        for item in ["lost+found", f"{STAGING_PREFIX}*", *self.settings.excludes]:
            excludes += ["--exclude", os.path.join(sandbox, item)]
        parent = ("--parent", self.parent) if self.parent else ()
        self.status["last_snapshot_attempt"] = now()
        try:
            code, stdout, stderr = restic.run(
                "backup",
                sandbox,
                "--host",
                self.host,
                "--tag",
                SNAPSHOT_TAG,
                *parent,
                "--one-file-system",
                "--skip-if-unchanged",
                "--exclude-caches",
                *excludes,
                timeout=timeout,
            )
            problem = restic_error(stderr)
        except WorkspaceError as error:
            code, stdout, problem = None, "", str(error)
        self.next_snapshot = time.time() + self.settings.interval
        if code in (0, 3):
            summaries = [
                line for line in json_lines(stdout) if line.get("message_type") == "summary"
            ]
            full = str((summaries[-1] if summaries else {}).get("snapshot_id") or "")
            if _SNAPSHOT_ID.match(full):
                self.parent = full
                if self.known is not None:
                    self.known.add(full[:8])
                result = "created_with_warnings" if code == 3 else "created"
            else:
                # Nothing changed: the workspace is still the one in the parent snapshot.
                result = "unchanged"
                full = self.parent or ""
            identifier = full[:8] or None
            self.status["last_snapshot"] = {"time": now(), "id": identifier, "result": result}
            self.status["consecutive_failures"] = 0
            log("snapshot", result=result, snapshot=identifier)
            if check_writers:
                self.check_writers(restic)
            self.publish()
            return True
        failures = self.status["consecutive_failures"] + 1
        self.status["consecutive_failures"] = failures
        message = redact(f"the snapshot failed: {problem}")
        self.status["last_error"] = {"time": now(), "message": message}
        saved = (self.status["last_snapshot"] or {}).get("time")
        log(
            "snapshot_failed",
            level="error",
            consecutive_failures=failures,
            unsaved_since=saved,
            message=message,
        )
        self.publish()
        return False

    def check_writers(self, restic):
        """Notice snapshots that another writer added since this sandbox opened the repository."""
        if self.known is None:
            return
        try:
            listed = self.list_snapshots(restic)
        except WorkspaceError as error:
            log("writers_not_checked", level="warning", message=str(error))
            return
        others = listed - self.known
        if not others:
            return
        self.known |= others
        writer = self.status["other_writer"] or {"first_seen": now(), "snapshots": 0}
        writer["snapshots"] += len(others)
        writer["last_seen"] = now()
        self.status["other_writer"] = writer
        log("other_writer", level="warning", snapshots=len(others), message=OTHER_WRITER)

    # Agent

    def start_agent(self):
        command = [sys.executable, "-I", os.path.abspath(__file__), "_confine", "--", *self.command]
        # The credentials never enter this process's environment, so the agent
        # gets that environment unchanged.
        try:
            self.agent = subprocess.Popen(
                command,
                env=dict(os.environ),
                close_fds=True,
                preexec_fn=dies_with_this_process(),
            )
        except (OSError, subprocess.SubprocessError) as error:
            self.failure = f"cannot start the agent: {error}"
            self.stop_requested = True
            raise WorkspaceError(self.failure) from None
        self.status["agent"] = "running"
        log("agent_started", pid=self.agent.pid)
        self.publish()

    def stop_agent(self, seconds):
        if self.agent is None or self.agent.poll() is not None:
            return
        self.agent.terminate()
        try:
            self.agent.wait(timeout=max(1.0, seconds))
        except subprocess.TimeoutExpired:
            self.agent.kill()
            self.agent.wait()
        self.agent_result = self.agent.returncode
        self.status["agent"] = "exited"

    def on_signal(self, number, _frame):
        self.stop_requested = True
        if self.agent is not None and self.agent.poll() is None:
            try:
                self.agent.send_signal(number)
            except OSError:
                pass

    def prepare(self):
        prepare_control(self.settings, create=True)
        for path in self.settings.requests.iterdir():
            path.unlink()
        remove_staging(self.settings.sandbox)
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
        if not self.settings.confine:
            self.status["confinement"] = {"landlock_abi": None, "signals_scoped": False}
        elif abi < 1:
            raise WorkspaceError(NO_LANDLOCK)
        else:
            self.status["confinement"] = {"landlock_abi": abi, "signals_scoped": abi >= 6}
            if abi < 6:
                log(
                    "confinement",
                    level="warning",
                    landlock_abi=abi,
                    message="this kernel's Landlock cannot keep the agent from signalling "
                    "this program and restic; it can stop or kill them, which ends saving",
                )
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(number, self.on_signal)
        self.enter(AWAITING, restic=self.status["restic"], sandbox_id=self.host)

    def test_fault(self):
        """Only in a test build: fail once the agent runs, as an unexpected error would."""
        if TEST_BUILD and self.state == RUNNING and os.environ.get("KUBETEE_TEST_FAULT") == "loop":
            raise OSError(errno.EIO, "test fault")

    def run(self):
        self.prepare()
        try:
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
                self.test_fault()
                time.sleep(0.5)
        except BaseException:
            self.stop_agent(10)
            self.forget_credentials()
            raise
        return self.shutdown()

    def shutdown(self):
        deadline = time.monotonic() + self.settings.stop_budget
        self.enter(STOPPING)
        self.stop_agent((deadline - time.monotonic()) / 2)
        remaining = int(deadline - time.monotonic())
        if self.credentials is not None and remaining >= 2:
            self.snapshot(timeout=remaining, check_writers=False)
        self.forget_credentials()
        if self.failure:
            self.error(self.failure)
            self.enter(FAILED)
            return 1
        self.enter(STOPPED)
        if self.agent_result is None:
            return 0
        return self.agent_result if self.agent_result >= 0 else 128 - self.agent_result

    def fail(self, message):
        """Record a failure the supervisor cannot continue after."""
        self.error(message)
        self.forget_credentials()
        self.enter(FAILED)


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


def refuse_a_shared_terminal(settings, typed=False):
    """Refuse to take the credentials from a terminal once an agent may have run.

    The sandbox policy lets the agent open terminals under /dev/pts, so it
    could read what the customer types into one. Before any agent runs the
    terminal is safe; after that the credentials must come through a pipe,
    which the agent cannot open. TYPED says the credentials were just typed;
    the supervisor checks the same rule again when it gets them.
    """
    if not os.isatty(sys.stdin.fileno()):
        return
    status = read_status(settings)
    if status.get("state") == AWAITING and status.get("agent") == "not_started":
        return
    raise WorkspaceError(TYPED_WHILE_AGENT_RAN if typed else TERMINAL_REFUSED)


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


def confirm_create(credentials):
    sys.stderr.write(
        f"{PROGRAM}: there is no repository at {credentials.repository()}.\n"
        "Check the bucket and the prefix. To create a new, empty repository there, "
        "type create: "
    )
    sys.stderr.flush()
    return sys.stdin.readline().strip() == "create"


# Commands --------------------------------------------------------------------


def command_supervise(settings, command):
    supervisor = Supervisor(settings, command)
    try:
        return supervisor.run()
    except Exception as error:  # any failure must reach the status file
        if isinstance(error, WorkspaceError):
            message = str(error)
        elif isinstance(error, OSError):
            message = f"unexpected error: {error.strerror or error}"
        else:
            message = f"unexpected error: {type(error).__name__}"
        log("failed", level="error", message=message)
        supervisor.fail(message)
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
                "(add --create the first time, to make the repository)\n"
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


def command_unlock(settings, arguments):
    from_stdin = "--from-stdin" in arguments
    create = "--create" in arguments
    terminal = os.isatty(sys.stdin.fileno())
    refuse_a_shared_terminal(settings)
    document = read_credentials(from_stdin)
    credentials = Credentials(document)
    refuse_a_shared_terminal(settings, typed=True)
    fields = {"create": create, "terminal": terminal}
    if "--no-wait" in arguments:
        print(submit(settings, "unlock", document, **fields))
        return 0
    while True:
        identifier = submit(settings, "unlock", document, **fields)
        try:
            _, answer = wait_for_request(
                settings, identifier, 6 * 3600, lambda status: status.get("state") in READY_STATES
            )
        except WorkspaceError as error:
            retry = error.reason == "no_repository" and terminal and not fields["create"]
            if retry and confirm_create(credentials):
                refuse_a_shared_terminal(settings, typed=True)
                fields["create"] = True
                continue
            raise
        print(f"{PROGRAM}: {answer.get('message')}")
        return 0


def process_exists(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def attention(status):
    """What in STATUS needs the customer's attention, as sentences."""
    notes = []
    state = status.get("state")
    pid = status.get("pid")
    if state in (STOPPED, FAILED):
        notes.append(f"the workspace program is {state}")
    elif isinstance(pid, int) and pid > 0 and not process_exists(pid):
        notes.append(
            f"the workspace program ended without recording it, in state {state}; "
            "nothing is saved any more"
        )
    failures = status.get("consecutive_failures") or 0
    if failures:
        saved = (status.get("last_snapshot") or {}).get("time")
        since = f"since {saved}" if saved else "since the unlock"
        notes.append(f"the last {failures} saves failed; changes {since} are not saved")
    writer = status.get("other_writer")
    if writer:
        notes.append(
            f"another writer added {writer.get('snapshots')} snapshots to this repository "
            f"since {writer.get('first_seen')}; the next start restores the newest snapshot, "
            "whichever sandbox saved it"
        )
    return notes


def command_status(settings, as_json, check):
    status = read_status(settings)
    notes = attention(status)
    if as_json:
        print(json.dumps(status, indent=2, sort_keys=True))
        return 2 if check and notes else 0
    backup = status.get("backup") or {}
    snapshot = status.get("last_snapshot") or {}
    restored = status.get("restored_snapshot") or {}
    error = status.get("last_error") or {}
    location = "none"
    if backup:
        location = f"{backup.get('endpoint')}/{backup.get('bucket')}/{backup.get('prefix')}"
    saved = "-"
    if snapshot:
        saved = f"{snapshot.get('time')} {snapshot.get('id') or ''} {snapshot.get('result')}"
    origin = "-"
    if restored:
        origin = (
            f"{restored.get('id')} of {restored.get('time')}, saved by {restored.get('sandbox_id')}"
        )
    confinement = status.get("confinement") or {}
    if confinement.get("landlock_abi"):
        scoped = "scoped" if confinement.get("signals_scoped") else "not scoped"
        layer = f"Landlock ABI {confinement['landlock_abi']}, signals {scoped}"
    else:
        layer = "off"
    lines = [
        f"state:          {status.get('state')} (since {status.get('state_since')})",
        f"sandbox id:     {status.get('sandbox_id')}",
        f"agent:          {status.get('agent')}",
        f"confinement:    {layer}",
        f"repository:     {location}",
        f"restored:       {origin}",
        f"last snapshot:  {saved}",
        f"next snapshot:  {status.get('next_snapshot') or '-'}",
        f"last error:     {error.get('time', '')} {error.get('message', '-')}".strip(),
    ]
    lines += [f"ATTENTION:      {note}" for note in notes]
    print("\n".join(lines))
    return 2 if check and notes else 0


def main(argv):
    harden()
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
        return command_unlock(settings, arguments)
    if command == "start-empty":
        identifier = submit(settings, "start-empty")
        _, answer = wait_for_request(settings, identifier, 120)
        print(f"{PROGRAM}: {answer.get('message')}")
        return 0
    if command == "snapshot":
        identifier = submit(settings, "snapshot")
        if "--wait" not in arguments:
            print(identifier)
            return 0
        status, _ = wait_for_request(settings, identifier, 3600)
        print(json.dumps(status.get("last_snapshot")))
        return 0
    if command == "status":
        return command_status(settings, "--json" in arguments, "--check" in arguments)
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
