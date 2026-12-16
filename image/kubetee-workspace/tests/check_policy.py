# SPDX-License-Identifier: Apache-2.0
"""Check policy-example.yaml: the image's default policy plus one storage rule.

Only restic may reach the storage host, on port 443, with TLS relayed to it.
Run: python3 -I check_policy.py PATH (needs PyYAML).
"""

import sys
from pathlib import Path

import yaml

RESTIC = "/opt/kubetee-workspace/bin/restic"


def check(policy):
    problems = []

    def expect(condition, problem):
        if not condition:
            problems.append(problem)

    expect(policy.get("version") == 1, "version is not 1")
    filesystem = policy.get("filesystem_policy") or {}
    expect(filesystem.get("include_workdir") is False, "include_workdir is not false")
    writable = set(filesystem.get("read_write") or [])
    missing = {"/sandbox", "/tmp", "/dev/shm"} - writable
    expect(not missing, f"read_write lacks {sorted(missing)}")
    expect("/" not in writable, "read_write grants /")
    expect(
        (policy.get("landlock") or {}).get("compatibility") == "hard_requirement",
        "Landlock is not a hard requirement",
    )
    expect(
        policy.get("process") == {"run_as_user": "10001", "run_as_group": "10001"},
        "the process does not run as 10001:10001",
    )
    rules = policy.get("network_policies") or {}
    expect(list(rules) == ["workspace_storage"], f"unexpected network rules {sorted(rules)}")
    rule = rules.get("workspace_storage") or {}
    expect(
        rule.get("endpoints") == [{"host": "s3.hippius.com", "port": 443, "tls": "skip"}],
        "the storage endpoint is not s3.hippius.com:443 with tls: skip",
    )
    expect(rule.get("binaries") == [{"path": RESTIC}], f"the storage rule is not for {RESTIC} only")
    return problems


def main(path):
    problems = check(yaml.safe_load(Path(path).read_text()))
    for problem in problems:
        print(f"{path}: {problem}", file=sys.stderr)
    if not problems:
        print(f"{path}: ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
