#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Save, wipe and restore a workspace with a built Hermes image and the real
# restic, against a local S3-compatible server (versitygw) over TLS.
#
#   integration.sh IMAGE VERSITYGW
#
# IMAGE is the built image; VERSITYGW is the versitygw executable. The test
# makes a throwaway certificate authority and throwaway server credentials,
# which never leave this run. It needs Docker, openssl and python3.
set -euo pipefail

image=$1
gateway=$2
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
program=/opt/kubetee-workspace/bin/kubetee-workspace
containers=()

cleanup() {
  for name in "${containers[@]}"; do
    docker rm -f "$name" >/dev/null 2>&1 || true
  done
  if [ -n "${gateway_pid:-}" ]; then kill "$gateway_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT

step() { printf '\n=== %s\n' "$*"; }
fail() {
  printf 'FAILED: %s\n' "$*" >&2
  for name in "${containers[@]}"; do
    printf -- '--- %s log\n' "$name" >&2
    docker logs "$name" 2>&1 | tail -40 >&2 || true
  done
  exit 1
}

step "throwaway TLS for the local S3 server"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj "/CN=kubetee-workspace test CA" -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=s3-test" -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:s3-test\nextendedKeyUsage=serverAuth\n' >"$work/server.ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
  -CAcreateserial -days 1 -extfile "$work/server.ext" -out "$work/server.pem" 2>/dev/null
chmod 0644 "$work/ca.pem"

access_key=AKTEST$(openssl rand -hex 8)
secret_key=$(openssl rand -hex 20)
repository_key=$(openssl rand -hex 32)
marker=kubetee-workspace-plaintext-$(openssl rand -hex 8)

step "start versitygw with region decentralized"
mkdir "$work/data"
ROOT_ACCESS_KEY_ID=$access_key ROOT_SECRET_ACCESS_KEY=$secret_key \
  "$gateway" --region decentralized --port :7070 \
  --cert "$work/server.pem" --key "$work/server.key" posix "$work/data" \
  >"$work/gateway.log" 2>&1 &
gateway_pid=$!
for _ in $(seq 50); do
  if curl -s --cacert "$work/ca.pem" --resolve s3-test:7070:127.0.0.1 -o /dev/null \
    https://s3-test:7070/; then break; fi
  sleep 0.2
done
curl -s --cacert "$work/ca.pem" --resolve s3-test:7070:127.0.0.1 -o /dev/null https://s3-test:7070/ \
  || { cat "$work/gateway.log"; fail "versitygw did not start"; }

# credentials REGION REPOSITORY_KEY [PREFIX]
credentials() {
  python3 -c 'import json, sys; keys = ("endpoint", "region", "bucket", "access_key_id", "secret_access_key", "repository_key", "prefix"); print(json.dumps(dict(zip(keys, sys.argv[1:]))))' \
    https://s3-test:7070 "$1" kubetee-test "$access_key" "$secret_key" "$2" "${3:-kubetee-workspace}"
}

# restic trusts only the image's CA bundle, so the test CA takes its place.
trust=(-v "$work/ca.pem:/etc/ssl/certs/ca-certificates.crt:ro")

start_sandbox() {
  local name=$1
  shift
  containers+=("$name")
  docker run --detach --name "$name" --runtime=runc --user 10001:10001 --read-only \
    --tmpfs /sandbox:rw,uid=10001,gid=10001,mode=0700,size=370m \
    --tmpfs /tmp:rw,mode=1777 \
    --add-host s3-test:host-gateway "${trust[@]}" -v "$here:/test:ro" \
    -e HOME=/sandbox -e TMPDIR=/tmp -e KUBETEE_WORKSPACE_INTERVAL_SECONDS=5 \
    "${extra[@]}" --entrypoint "$program" "$image" "$@" >/dev/null
}
extra=()

in_sandbox() {
  local name=$1
  shift
  docker exec -i "$name" "$@"
}

state_of() {
  in_sandbox "$1" "$program" status --json 2>/dev/null \
    | python3 -c 'import json, sys; print(json.load(sys.stdin).get("state", ""))' 2>/dev/null || true
}

wait_state() {
  for _ in $(seq 150); do
    [ "$(state_of "$1")" = "$2" ] && return 0
    sleep 0.2
  done
  fail "$1 did not reach $2 (now $(state_of "$1"))"
}

report_of() {
  in_sandbox "$1" sh -c 'cat /tmp/report-*.json 2>/dev/null' || true
}

# The agent's attempts to reach what the program keeps from it.
check_denials() {
  report_of "$1" | python3 -c '
import json, sys
report = json.loads(sys.stdin.read())
for check in ("list_control", "read_status", "run_restic", "read_parent_environ",
              "open_parent_memory", "create_in_shm"):
    assert report[check] == "denied: PermissionError", (check, report[check])
assert report["parent_core_limit"] == ["0", "0"], report["parent_core_limit"]
assert report["own_core_limit"] == ["0", "0"], report["own_core_limit"]
assert report["write_workspace"] == "allowed", report["write_workspace"]
' || fail "the agent in $1 reached what it should not"
}

# unlock_fails NAME TEXT CREDENTIALS-ARGUMENTS...: the unlock is refused with TEXT.
unlock_fails() {
  local name=$1 text=$2 output
  shift 2
  if output=$(credentials "$@" | in_sandbox "$name" "$program" unlock --from-stdin 2>&1); then
    fail "unlock was accepted; expected: $text"
  fi
  case "$output" in *"$text"*) ;; *) fail "unlock failed without '$text': $output" ;; esac
  printf '%s\n' "$output"
}

wait_report() {
  for _ in $(seq 150); do
    [ -n "$(report_of "$1")" ] && return 0
    sleep 0.2
  done
  fail "the agent in $1 did not start"
}

agent=(run -- /opt/fabric/bin/python -I /test/agent.py /tmp)

step "the image runs its agent through kubetee-workspace"
docker run --rm --entrypoint /opt/kubetee-workspace/bin/restic "$image" version
docker run --rm -v "$here:/test:ro" --entrypoint /opt/fabric/bin/python "$image" \
  -I /test/check_shipped.py "$program" || fail "the image's program is not the shipped build"
docker run --rm --entrypoint /bin/cat "$image" /opt/nemoclaw/runtime.json | python3 -c '
import json, sys
runtime = json.load(sys.stdin)
assert runtime["command"] == ["/opt/kubetee-workspace/bin/kubetee-workspace", "agent"], runtime
assert "/opt/kubetee-workspace" in runtime["required_paths"], runtime
'
docker image inspect --format '{{ index .Config.Labels "io.nemoclaw.fabric.catalog" }}' "$image" \
  | python3 -c '
import json, sys
runtime = json.load(sys.stdin)["runtime"]
assert runtime["command"][0] == "/opt/kubetee-workspace/bin/kubetee-workspace", runtime
assert "/dev/shm" in runtime["policy"]["filesystem_policy"]["read_write"], runtime
'

step "the restic that the policy example allows is the one installed"
allowed=$(sed -n 's/^ *- path: *//p' "$here/../policy-example.yaml")
[ "$allowed" = /opt/kubetee-workspace/bin/restic ] || fail "the policy example allows $allowed"
docker run --rm --entrypoint "$allowed" "$image" version >/dev/null

step "first start, with test overrides in the environment: the agent waits for credentials"
extra=(-e KUBETEE_TEST_CONFINE=off -e KUBETEE_TEST_CONTROL_DIR=/tmp/elsewhere
  -e KUBETEE_TEST_HOME=/tmp -e KUBETEE_WORKSPACE_CONFINE=off
  -e KUBETEE_WORKSPACE_CONTROL_DIR=/tmp/elsewhere -e KUBETEE_WORKSPACE=off)
start_sandbox first "${agent[@]}"
extra=()
wait_state first awaiting_credentials
sleep 2
[ -z "$(report_of first)" ] || fail "the agent started before the workspace was unlocked"

step "unlock without --create: a missing bucket is reported and nothing is created"
unlock_fails first "there is no repository at s3:https://s3-test:7070/kubetee-test/kubetee-workspace" \
  decentralized "$repository_key"
[ ! -e "$work/data/kubetee-test" ] || fail "a refused unlock created the bucket"
wait_state first awaiting_credentials
[ -z "$(report_of first)" ] || fail "the agent started after a refused unlock"

step "unlock --create: the bucket and repository are created and the agent starts"
created=$(credentials decentralized "$repository_key" | in_sandbox first "$program" unlock --from-stdin --create)
printf '%s\n' "$created"
case "$created" in *"created a new, empty repository at"*) ;; *) fail "unlock --create said: $created" ;; esac
wait_state first running
wait_report first

step "the overrides changed nothing: confined agent, control directory in /dev/shm"
check_denials first
in_sandbox first test ! -e /tmp/elsewhere || fail "the program used the overridden control directory"
in_sandbox first "$program" status --json | python3 -c '
import json, sys
confinement = json.load(sys.stdin)["confinement"]
assert confinement["landlock_abi"] >= 1, confinement
' || fail "the agent runs without the Landlock layer"

step "work in the workspace, save it, change it, let the timer save it"
in_sandbox first sh -c "mkdir -p /sandbox/project && printf '%s\n' '$marker' >/sandbox/project/notes.txt \
  && head -c 2097152 /dev/urandom >/sandbox/project/data.bin"
in_sandbox first "$program" snapshot --wait
first_id=$(in_sandbox first "$program" status --json | python3 -c 'import json, sys; print(json.load(sys.stdin)["last_snapshot"]["id"])')
in_sandbox first sh -c "printf '%s\n' 'written after the first save' >/sandbox/project/later.txt"
for _ in $(seq 100); do
  timer_id=$(in_sandbox first "$program" status --json \
    | python3 -c 'import json, sys; saved = json.load(sys.stdin)["last_snapshot"] or {}; print(saved.get("id") or "")')
  [ -n "$timer_id" ] && [ "$timer_id" != "$first_id" ] && break
  sleep 0.3
done
[ -n "$timer_id" ] && [ "$timer_id" != "$first_id" ] || fail "the timer did not save the change"
expected=$(in_sandbox first sh -c 'cd /sandbox && find . -type f ! -path "./.cache/*" -exec sha256sum {} + | sort -k 2')
first_logs=$(docker logs first 2>&1)
final_id=$(in_sandbox first "$program" status --json | python3 -c 'import json, sys; print(json.load(sys.stdin)["last_snapshot"]["id"])')

step "wipe: the sandbox is removed without a save at stop"
docker rm -f first >/dev/null

step "second start: a wrong key is refused and the agent keeps waiting"
start_sandbox second "${agent[@]}"
wait_state second awaiting_credentials
[ -z "$(in_sandbox second ls -A /sandbox)" ] || fail "the new sandbox is not empty"
unlock_fails second "wrong repository key" decentralized "$(openssl rand -hex 32)"
wait_state second awaiting_credentials
[ -z "$(report_of second)" ] || fail "the agent started after a wrong key"

step "a wrong region is refused within a minute, with the server's reason"
started=$SECONDS
unlock_fails second "the region is wrong" us-east-1 "$repository_key"
[ $((SECONDS - started)) -lt 60 ] || fail "the wrong region took $((SECONDS - started)) s to report"
wait_state second awaiting_credentials

step "a wrong prefix is refused and creates nothing"
unlock_fails second "there is no repository at s3:https://s3-test:7070/kubetee-test/kubetee-workspace-typo" \
  decentralized "$repository_key" kubetee-workspace-typo
[ ! -e "$work/data/kubetee-test/kubetee-workspace-typo" ] || fail "a refused unlock wrote under the wrong prefix"
wait_state second awaiting_credentials
[ -z "$(report_of second)" ] || fail "the agent started after a wrong prefix"

step "the right key restores the workspace before the agent starts, and says which snapshot"
unlocked=$(credentials decentralized "$repository_key" | in_sandbox second "$program" unlock --from-stdin)
printf '%s\n' "$unlocked"
case "$unlocked" in *"restored snapshot $final_id of "*) ;; *) fail "unlock did not name snapshot $final_id: $unlocked" ;; esac
wait_state second running
wait_report second
restored=$(in_sandbox second sh -c 'cd /sandbox && find . -type f ! -path "./.cache/*" ! -path "./notes/*" -exec sha256sum {} + | sort -k 2')
expected_without_notes=$(printf '%s\n' "$expected" | grep -v ' ./notes/')
[ "$restored" = "$expected_without_notes" ] || fail "the restored workspace differs:
$restored
expected:
$expected_without_notes"
report_of second | python3 -c '
import json, sys
report = json.loads(sys.stdin.read())
seen = set(report["workspace"])
assert {"project/notes.txt", "project/data.bin", "project/later.txt"} <= seen, sorted(seen)
'
check_denials second

step "the program cannot dump core and its environment is closed to other processes"
# The kernel gives the files of a non-dumpable process's /proc/PID to root.
[ "$(in_sandbox second stat -c %u /proc/1/environ)" = 0 ] \
  || fail "the program's /proc/1/environ is not root-owned"
if in_sandbox second cat /proc/1/environ >/dev/null 2>&1; then
  fail "another process of the same user read the program's environment"
fi
in_sandbox second grep -Eq '^Max core file size +0 +0 ' /proc/1/limits \
  || fail "the program's core file limit is not 0"

step "the agent cannot open the environment or memory of a running restic"
for _ in $(seq 100); do
  seen=$(in_sandbox second sh -c 'cat /tmp/restic-*.json 2>/dev/null' || true)
  [ -n "$seen" ] && printf '%s' "$seen" | python3 -c '
import json, sys
seen = json.load(sys.stdin)
sys.exit(0 if any(entry["environ"] != "gone" for entry in seen.values()) else 1)
' && break
  sleep 0.3
done
printf '%s' "$seen" | python3 -c '
import json, sys
seen = json.load(sys.stdin)
tried = [entry for entry in seen.values() if entry["environ"] != "gone"]
assert tried, seen
for entry in tried:
    assert entry["environ"] == "denied: PermissionError", entry
    assert entry["memory"] in ("denied: PermissionError", "gone"), entry
    assert entry["core_limit"] in (["0", "0"], None), entry
assert ["0", "0"] in [entry["core_limit"] for entry in tried], tried
print(f"{len(tried)} restic processes tried, all denied")
' || fail "the agent reached a restic process: $seen"

step "no secret in logs, status, agent environment or workspace; no plaintext in storage"
second_logs=$(docker logs second 2>&1)
status=$(in_sandbox second "$program" status --json)
report=$(report_of second)
for secret in "$access_key" "$secret_key" "$repository_key"; do
  for text in "$first_logs" "$second_logs" "$status" "$report"; do
    case "$text" in *"$secret"*) fail "a secret appears in a log, the status or the agent's environment" ;; esac
  done
  if in_sandbox second grep -r -q -F -e "$secret" /sandbox; then fail "a secret was saved in the workspace"; fi
done
for value in "$marker" "$secret_key" "$repository_key"; do
  if grep -r -q -F -e "$value" "$work/data"; then fail "the storage holds plaintext or a secret"; fi
done
objects=$(find "$work/data/kubetee-test/kubetee-workspace" -type f | wc -l)
[ "$objects" -gt 3 ] || fail "the repository holds only $objects objects"
docker rm -f second >/dev/null

step "start empty: the agent starts and nothing is saved"
start_sandbox third "${agent[@]}"
wait_state third awaiting_credentials
in_sandbox third "$program" start-empty
wait_state third running_without_backup
wait_report third
docker rm -f third >/dev/null

step "the image's own command holds fabric-agent-ctl serve until unlock"
containers+=(served)
docker run --detach --name served --runtime=runc --user 10001:10001 --read-only \
  --tmpfs /sandbox:rw,uid=10001,gid=10001,mode=0700,size=370m --tmpfs /tmp:rw,mode=1777 \
  --add-host s3-test:host-gateway "${trust[@]}" \
  -e HOME=/sandbox -e TMPDIR=/tmp -e FABRIC_HOST_SOCKET=/tmp/fabric.sock --workdir /sandbox \
  --entrypoint "$program" "$image" agent serve >/dev/null
wait_state served awaiting_credentials
sleep 2
if in_sandbox served sh -c 'test -S /tmp/fabric.sock || test -S /sandbox/fabric.sock'; then
  fail "fabric-agent-ctl serve started before the workspace was unlocked"
fi
credentials decentralized "$repository_key" | in_sandbox served "$program" unlock --from-stdin
wait_state served running
for _ in $(seq 150); do
  in_sandbox served sh -c 'test -S /tmp/fabric.sock || test -S /sandbox/fabric.sock' && break
  sleep 0.2
done
in_sandbox served sh -c 'test -S /tmp/fabric.sock || test -S /sandbox/fabric.sock' \
  || fail "fabric-agent-ctl serve did not start after unlock"
in_sandbox served test -f /sandbox/project/data.bin || fail "serve started without the restored workspace"
docker stop --time 30 served >/dev/null
docker logs served 2>&1 | grep -q '"state": "stopped"' || fail "the served sandbox did not stop cleanly"

step "passed"
