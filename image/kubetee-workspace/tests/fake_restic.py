# SPDX-License-Identifier: Apache-2.0
"""A stand-in for restic in the wrapper's unit tests.

It keeps repositories as plain directories under STORE (next to its bin/
directory), checks the credentials against server.json there the way an S3
server and restic would, and records each call's arguments, the names of its
environment variables and its core file limit in calls.jsonl. It never records
a secret value. A wrong region makes it report retries the way restic does.

behaviour.json, next to server.json, changes one command's behaviour:
{"COMMAND": {"code": N, "message": M}} fails it at once; adding "partial": true
to "restore" fails it after one file is written; {"COMMAND": {"delay": S}} makes
it wait S seconds first.
"""

import datetime
import hashlib
import json
import os
import resource
import sys
import time
from pathlib import Path

HOME = Path(__file__).resolve().parent.parent
STORE = HOME / "store"
SERVER = json.loads((HOME / "server.json").read_text())
VALUE_FLAGS = ("--host", "--tag", "--latest", "--parent", "--target", "--exclude")


def fail(code, message):
    sys.stderr.write(json.dumps({"message_type": "exit_error", "code": code, "message": message}))
    sys.stderr.write("\n")
    sys.exit(code)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def value_of(argv, flag):
    if flag in argv and argv.index(flag) + 1 < len(argv):
        return argv[argv.index(flag) + 1]
    return None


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
    options, positional, flags = {}, [], []
    index = 0
    while index < len(argv):
        argument = argv[index]
        if argument in ("--retry-lock", "--pack-size", "-o"):
            options.setdefault(argument, []).append(argv[index + 1])
            index += 2
            continue
        if argument in VALUE_FLAGS:
            index += 2
            continue
        if argument.startswith("--"):
            if not positional:
                flags.append(argument)
        else:
            positional.append(argument)
        index += 1
    environment = os.environ
    with (HOME / "calls.jsonl").open("a") as calls:
        record = {
            "time": time.time(),
            "argv": argv,
            "command": positional[0] if positional else "",
            "environment": sorted(environment),
            "options": options,
            "flags": flags,
            "core_limit": list(resource.getrlimit(resource.RLIMIT_CORE)),
            "pid": os.getpid(),
        }
        calls.write(json.dumps(record) + "\n")
    if positional[:1] == ["version"]:
        print(json.dumps({"message_type": "version", "version": "0.20.0", "go_os": "linux"}))
        return 0
    behaviour_path = HOME / "behaviour.json"
    behaviour = json.loads(behaviour_path.read_text()) if behaviour_path.exists() else {}
    command = positional[0]
    rule = behaviour.get(command) or {}
    if rule.get("delay"):
        time.sleep(rule["delay"])
    elif rule and not rule.get("partial"):
        fail(rule["code"], rule["message"])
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
        # restic's first request is a HEAD; its error answer has no body.
        for attempt in range(8):
            sys.stderr.write(
                f"Stat(<config/0000000000>) returned error, retrying after 0.{attempt}s: "
                "400 Bad Request\n"
            )
            sys.stderr.flush()
            time.sleep(0.05)
        time.sleep(60)
        fail(1, "gave up")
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
    if command == "list":
        for snapshot in snapshots:
            print(snapshot["id"])
        return 0
    if command == "snapshots":
        tag = value_of(argv, "--tag")
        latest = {}
        for snapshot in snapshots:
            if tag is None or tag in snapshot["tags"]:
                latest[snapshot["hostname"]] = snapshot
        print(json.dumps(sorted(latest.values(), key=lambda item: item["time"])))
        return 0
    if command == "backup":
        source = positional[1]
        excludes = [argv[at + 1] for at, item in enumerate(argv) if item == "--exclude"]
        files = tree(source, excludes)
        parent = value_of(argv, "--parent")
        host = value_of(argv, "--host")
        base = [item for item in snapshots if item["id"] == parent]
        if not base:
            base = [item for item in snapshots if item["hostname"] == host][-1:]
        if base and "--skip-if-unchanged" in argv and base[-1]["files"] == files:
            print(json.dumps({"message_type": "summary", "files_new": 0}))
            return 0
        identifier = digest(f"{time.time_ns()}-{os.getpid()}")
        moment = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")
        snapshot = {
            "id": identifier,
            "time": moment + "000Z",
            "hostname": host,
            "tags": [value_of(argv, "--tag")],
            "parent": parent,
            "paths": [source],
            "files": files,
        }
        (repo / "snapshots" / f"{identifier}.json").write_text(json.dumps(snapshot))
        print(json.dumps({"message_type": "summary", "snapshot_id": identifier}))
        return 0
    if command == "restore":
        identifier, _, subfolder = positional[1].partition(":")
        target = value_of(argv, "--target")
        found = [item for item in snapshots if item["id"] == identifier]
        if not found or subfolder != found[0]["paths"][0]:
            fail(1, "no matching snapshot")
        for count, (name, content) in enumerate(found[0]["files"].items()):
            if rule.get("partial") and count == 1:
                fail(rule["code"], rule["message"])
            path = Path(target) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(bytes.fromhex(content))
        print(json.dumps({"message_type": "summary", "files_restored": len(found[0]["files"])}))
        return 0
    fail(1, f"unsupported command {command}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
