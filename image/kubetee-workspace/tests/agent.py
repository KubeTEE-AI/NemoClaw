# SPDX-License-Identifier: Apache-2.0
"""A stand-in agent for the workspace tests.

At start it records, in REPORT_DIR/report-<pid>.json, the workspace as it found
it, its environment, and the result of trying to reach what the workspace
program keeps from it: its control directory, restic, and /proc/PID/environ and
/proc/PID/mem of its parent, the workspace program, and its own and its
parent's core file limits. It then writes
WORKSPACE/notes/hello-<pid>.txt and, until SIGTERM, watches for restic
processes; for each it records in REPORT_DIR/restic-<pid>.json whether it could
open their /proc/PID/environ and /proc/PID/mem, and their core file limit.

Each result is "allowed", "gone" for a process that exited first, or
"denied: <exception>".
"""

import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def attempt(action):
    try:
        action()
    except (OSError, subprocess.SubprocessError) as error:
        return f"denied: {type(error).__name__}"
    return "allowed"


def process_ended(pid):
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return True
    return text.rsplit(")", 1)[1].split()[0] in ("Z", "X")


def attempt_process(pid, action):
    """Try ACTION on process PID; "gone" when it ended first, which proves nothing.

    A refusal is a refusal even if the process ended since. Any other error,
    or an empty answer, from a process that has ended means it had no memory
    left to show.
    """
    try:
        data = action()
    except PermissionError:
        return "denied: PermissionError"
    except OSError as error:
        return "gone" if process_ended(pid) else f"denied: {type(error).__name__}"
    if not data and process_ended(pid):
        return "gone"
    return "allowed"


def core_limit(pid):
    try:
        for line in Path(f"/proc/{pid}/limits").read_text().splitlines():
            if line.startswith("Max core file size"):
                return line.split()[4:6]
    except OSError:
        return None
    return None


def restic_processes(tried):
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit() or name in tried:
            continue
        try:
            arguments = Path(f"/proc/{name}/cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if any(argument.endswith(b"/bin/restic") for argument in arguments):
            found.append(name)
    return found


def write_json(directory, name, document):
    temporary = directory / f".{name}"
    temporary.write_text(json.dumps(document))
    temporary.rename(directory / name)


def main():
    report_dir = Path(sys.argv[1])
    workspace = Path(os.environ.get("KT_TEST_SANDBOX", "/sandbox"))
    control = Path(os.environ.get("KT_TEST_CONTROL_DIR", "/dev/shm/kubetee-workspace"))
    home = Path(os.environ.get("KT_TEST_HOME", "/opt/kubetee-workspace"))
    parent = os.getppid()
    found = {}
    for directory, _, files in os.walk(workspace):
        for name in files:
            path = Path(directory) / name
            found[str(path.relative_to(workspace))] = hashlib.sha256(path.read_bytes()).hexdigest()
    report = {
        "pid": os.getpid(),
        "parent": parent,
        "started": time.time(),
        "workspace": found,
        "environment": dict(os.environ),
        "list_control": attempt(lambda: os.listdir(control)),
        "read_status": attempt(lambda: (control / "status.json").read_bytes()),
        "run_restic": attempt(
            lambda: subprocess.run([str(home / "bin" / "restic"), "version"], check=True)
        ),
        "read_parent_environ": attempt(lambda: Path(f"/proc/{parent}/environ").read_bytes()),
        "open_parent_memory": attempt(lambda: Path(f"/proc/{parent}/mem").open("rb").close()),
        "parent_core_limit": core_limit(parent),
        "own_core_limit": core_limit(os.getpid()),
        "write_workspace": attempt(lambda: (workspace / ".probe").write_text("probe")),
        "create_in_shm": attempt(
            lambda: (control.parent / f"agent-probe-{os.getpid()}").write_text("probe")
        ),
    }
    (workspace / ".probe").unlink(missing_ok=True)
    stopping = []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
    notes = workspace / "notes"
    notes.mkdir(exist_ok=True)
    (notes / f"hello-{os.getpid()}.txt").write_text(f"hello from agent {os.getpid()}\n")
    write_json(report_dir, f"report-{os.getpid()}.json", report)
    tried = {}
    while not stopping:
        for pid in restic_processes(tried):
            tried[pid] = {
                "environ": attempt_process(
                    pid, lambda pid=pid: Path(f"/proc/{pid}/environ").read_bytes()
                ),
                "memory": attempt_process(
                    pid, lambda pid=pid: Path(f"/proc/{pid}/mem").open("rb").close()
                ),
                "core_limit": core_limit(pid),
            }
            write_json(report_dir, f"restic-{os.getpid()}.json", tried)
        time.sleep(0.02)
    return 0


if __name__ == "__main__":
    sys.exit(main())
