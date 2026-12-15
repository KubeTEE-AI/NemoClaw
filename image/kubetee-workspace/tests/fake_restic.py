# SPDX-License-Identifier: Apache-2.0
"""A stand-in for restic in the wrapper's unit tests.

It keeps repositories as plain directories under STORE (next to its bin/
directory), checks the credentials against server.json there the way an S3
server and restic would, and records each call's arguments and the names of its
environment variables in calls.jsonl. It never records a secret value.
"""

import hashlib
import json
import os
import sys
import time
from pathlib import Path

HOME = Path(__file__).resolve().parent.parent
STORE = HOME / "store"
SERVER = json.loads((HOME / "server.json").read_text())


def fail(code, message):
    sys.stderr.write(json.dumps({"message_type": "exit_error", "code": code, "message": message}))
    sys.stderr.write("\n")
    sys.exit(code)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def tree(root, excludes=()):
    files = {}
    for directory, names, filenames in os.walk(root):
        names[:] = [
            name
            for name in names
            if os.path.join(directory, name) not in excludes
            and not os.path.exists(os.path.join(directory, name, "CACHEDIR.TAG"))
        ]
        for name in filenames:
            path = os.path.join(directory, name)
            if path not in excludes:
                files[os.path.relpath(path, root)] = Path(path).read_bytes().hex()
    return files


def main(argv):
    options, arguments, index = {}, [], 0
    flags = []
    while index < len(argv):
        argument = argv[index]
        if argument in ("--retry-lock", "--pack-size", "-o"):
            options.setdefault(argument, []).append(argv[index + 1])
            index += 2
            continue
        if argument.startswith("--") and not arguments:
            flags.append(argument)
        else:
            arguments.append(argument)
        index += 1
    environment = os.environ
    with (HOME / "calls.jsonl").open("a") as calls:
        record = {
            "time": time.time(),
            "argv": argv,
            "command": arguments[0] if arguments else "",
            "environment": sorted(environment),
            "options": options,
            "flags": flags,
        }
        calls.write(json.dumps(record) + "\n")
    if arguments[:1] == ["version"]:
        print(json.dumps({"message_type": "version", "version": "0.20.0", "go_os": "linux"}))
        return 0
    behaviour_path = HOME / "behaviour.json"
    behaviour = json.loads(behaviour_path.read_text()) if behaviour_path.exists() else {}
    command = arguments[0]
    if command in behaviour:
        fail(behaviour[command]["code"], behaviour[command]["message"])
    repository = environment["RESTIC_REPOSITORY"]
    if not repository.startswith("s3:https://"):
        fail(1, "not an s3 repository")
    _, bucket, prefix = repository[len("s3:https://") :].split("/", 2)
    region = dict(item.split("=", 1) for item in options.get("-o", [])).get("s3.region")
    if environment.get("AWS_ACCESS_KEY_ID") != SERVER["access_key_id"]:
        fail(1, f"The access key ID {environment.get('AWS_ACCESS_KEY_ID')} does not exist")
    if environment.get("AWS_SECRET_ACCESS_KEY") != SERVER["secret_access_key"]:
        fail(1, "SignatureDoesNotMatch")
    if region != SERVER["region"]:
        fail(1, f"AuthorizationHeaderMalformed: the region {region} is wrong")
    bucket_path = STORE / bucket
    repo = bucket_path / prefix
    password = environment.get("RESTIC_PASSWORD", "")
    if command == "init":
        if (repo / "config").exists():
            fail(1, "repository master key and config already initialized")
        (repo / "snapshots").mkdir(parents=True)
        (repo / "config").write_text(json.dumps({"key": digest(password)}))
        print(json.dumps({"message_type": "initialized", "id": "f" * 64}))
        return 0
    if not bucket_path.is_dir():
        fail(1, "unable to open config file: The specified bucket does not exist.")
    if not (repo / "config").exists():
        fail(10, "unable to open config file: Stat: The specified key does not exist.")
    if json.loads((repo / "config").read_text())["key"] != digest(password):
        fail(12, "wrong password or no key found")
    snapshots = sorted(
        (json.loads(path.read_text()) for path in (repo / "snapshots").glob("*.json")),
        key=lambda item: item["time"],
    )
    if command == "cat":
        print(json.dumps({"version": 2, "id": "f" * 64}))
        return 0
    if command == "snapshots":
        print(json.dumps(snapshots[-1:]))
        return 0
    if command == "backup":
        source = arguments[1]
        excludes = []
        for position, argument in enumerate(argv):
            if argument == "--exclude":
                excludes.append(argv[position + 1])
        files = tree(source, excludes)
        if snapshots and "--skip-if-unchanged" in argv and snapshots[-1]["files"] == files:
            print(json.dumps({"message_type": "summary", "files_new": 0}))
            return 0
        identifier = digest(f"{time.time_ns()}")
        snapshot = {
            "id": identifier,
            "time": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{time.time_ns()}Z",
            "paths": [source],
            "files": files,
        }
        (repo / "snapshots" / f"{identifier}.json").write_text(json.dumps(snapshot))
        print(json.dumps({"message_type": "summary", "snapshot_id": identifier}))
        return 0
    if command == "restore":
        identifier, _, subfolder = arguments[1].partition(":")
        target = arguments[arguments.index("--target") + 1]
        found = [item for item in snapshots if item["id"] == identifier]
        if not found or subfolder != found[0]["paths"][0]:
            fail(1, "no matching snapshot")
        for name, content in found[0]["files"].items():
            path = Path(target) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(bytes.fromhex(content))
        print(json.dumps({"message_type": "summary", "files_restored": len(found[0]["files"])}))
        return 0
    fail(1, f"unsupported command {command}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
