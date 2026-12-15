# SPDX-License-Identifier: Apache-2.0
"""A stand-in agent for the workspace tests.

At start it records, in REPORT_DIR/report-<pid>.json, the workspace as it found
it, its environment, and whether it could reach the wrapper's control directory
or run restic. It then writes WORKSPACE/notes/hello-<pid>.txt and waits for
SIGTERM.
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


def main():
    report_dir = Path(sys.argv[1])
    workspace = Path(os.environ.get("KUBETEE_WORKSPACE_SANDBOX", "/sandbox"))
    control = Path(os.environ.get("KUBETEE_WORKSPACE_CONTROL_DIR", "/dev/shm/kubetee-workspace"))
    home = Path(os.environ.get("KUBETEE_WORKSPACE_HOME", "/opt/kubetee-workspace"))
    found = {}
    for directory, _, files in os.walk(workspace):
        for name in files:
            path = Path(directory) / name
            found[str(path.relative_to(workspace))] = hashlib.sha256(path.read_bytes()).hexdigest()
    report = {
        "pid": os.getpid(),
        "started": time.time(),
        "workspace": found,
        "environment": dict(os.environ),
        "list_control": attempt(lambda: os.listdir(control)),
        "read_status": attempt(lambda: (control / "status.json").read_bytes()),
        "run_restic": attempt(
            lambda: subprocess.run([str(home / "bin" / "restic"), "version"], check=True)
        ),
        "write_workspace": attempt(lambda: (workspace / ".probe").write_text("probe")),
    }
    (workspace / ".probe").unlink(missing_ok=True)
    stopping = []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
    notes = workspace / "notes"
    notes.mkdir(exist_ok=True)
    (notes / f"hello-{os.getpid()}.txt").write_text(f"hello from agent {os.getpid()}\n")
    temporary = report_dir / f".report-{os.getpid()}.json"
    temporary.write_text(json.dumps(report))
    temporary.rename(report_dir / f"report-{os.getpid()}.json")
    while not stopping:
        time.sleep(0.1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
