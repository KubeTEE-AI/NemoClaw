<!-- SPDX-License-Identifier: Apache-2.0 -->

# Workspace saving for the Hermes image

The Hermes agent's workspace, `/sandbox`, lives in the sandbox's memory and is
gone when the sandbox stops. `kubetee-workspace` saves it to an encrypted
[restic](https://restic.net) repository on S3-compatible storage and restores
it when the sandbox starts again. It defaults to Hippius S3.

You hold every key. After each start you give the sandbox your storage access
key and secret and a 256-bit repository key. `kubetee-workspace` keeps them in
its own memory and hands them to restic through restic's environment. It does
not write them to the workspace or to a log, and does not put them in the
agent's environment or on a command line.
[How the keys are kept from the agent](#how-the-keys-are-kept-from-the-agent)
says what keeps the agent from reaching them, and what the tests check.

## How it works

1. The sandbox starts the agent through `kubetee-workspace`, which first waits
   for your keys. Until then the agent does not run, so nothing writes to the
   workspace. The state is `awaiting_credentials`.
2. You unlock the workspace (below). `kubetee-workspace` opens the repository.
   It creates a repository, and the bucket if needed, only when you ask for it
   with `--create`. If the repository holds a snapshot, it restores the newest
   one into a hidden directory in `/sandbox`, checks it, and moves the files
   into place. `unlock` prints which snapshot it restored, when it was saved,
   and by which sandbox. Then it starts the agent.
3. Every 5 minutes it takes a snapshot of `/sandbox`, skipped when nothing
   changed. Saving does not wait for the sandbox to stop. When the sandbox does
   stop, it tries one last snapshot if time allows.

restic encrypts and authenticates the data, file names and snapshot metadata
inside the sandbox before upload. The storage provider sees only encrypted
objects, their sizes and when they were written, and the bucket and prefix you
chose. Your repository key is restic's repository password. Anyone who holds it
and can read the bucket can read your workspace. If you lose it, no one can
restore the snapshots.

## Use it

Make a repository key once, and keep it somewhere safe outside the sandbox:

```shell
openssl rand -hex 32
```

You also need an S3 access key and secret that can read and write the bucket,
and create it if you want `kubetee-workspace` to make it.

After each start of the sandbox, unlock the workspace:

```shell
openshell sandbox exec -n SANDBOX --no-login-shell --tty -- \
  /opt/kubetee-workspace/bin/kubetee-workspace unlock
```

It asks for the endpoint (default `https://s3.hippius.com`), the region
(default `decentralized`), the bucket, the prefix inside the bucket (default
`kubetee-workspace`), then the access key, secret and repository key without
showing them. It returns when the workspace is restored and the agent has
started, and prints what it restored:

```text
restored snapshot 1a2b3c4d of 2026-12-16T09:30:12Z, saved by kubetee-workspace-5e6f7a8b, from s3:https://s3.hippius.com/my-agent-workspace/kubetee-workspace
```

The first time, there is no repository yet. `unlock` says so, names the
location, and asks you to type `create` to make a new, empty one there. Check
the bucket and the prefix before you do: a typing mistake there would start you
on an empty workspace and save it to the wrong place.

- `--no-login-shell` keeps OpenShell from running the command through a login
  shell. A login shell reads startup files such as `/sandbox/.bash_profile`,
  which live in the workspace, where the agent can change them. For the same
  reason, don't type your keys into an interactive shell in the sandbox.
- `--tty` lets the prompts hide what you type. `unlock` takes your keys from a
  terminal only while no agent runs: the agent may open terminals, so once it
  runs, a terminal is no place for them. After `start-empty`, pass the keys
  through a pipe with `--from-stdin`, as below.

From a script, or once an agent runs, pass the same values as a JSON document
on standard input, in an exec session without `--tty`. Add `--create` the first
time, to make the repository:

```shell
openshell sandbox exec -n SANDBOX --no-login-shell -- \
  /opt/kubetee-workspace/bin/kubetee-workspace unlock --from-stdin < workspace-keys.json
```

```json
{
  "endpoint": "https://s3.hippius.com",
  "region": "decentralized",
  "bucket": "my-agent-workspace",
  "prefix": "kubetee-workspace",
  "access_key_id": "...",
  "secret_access_key": "...",
  "repository_key": "64 hexadecimal characters"
}
```

A wrong repository key, a location with no repository, or a storage error
leaves the workspace waiting, with the error in `status`; unlock again with the
right values. restic retries storage errors, so `unlock` gives up after restic
has failed five times, within about half a minute, and shows the last error. A
request signed for the wrong region comes back as a bare `400 Bad Request`;
`unlock` then suggests checking the region.

Other commands, all run the same way:

| Command | What it does |
|---|---|
| `kubetee-workspace status` | Shows the state, this start's sandbox id, the repository location, the restored snapshot, the last and next snapshot, the last error, the confinement, and anything that needs attention. `--json` gives the same as JSON. It never shows a key. With `--check` it exits with status 2 when something needs attention (below). |
| `kubetee-workspace snapshot --wait` | Takes a snapshot now. |
| `kubetee-workspace start-empty` | Starts the agent with an empty workspace, saving nothing, for this start only. You can unlock later, with `--from-stdin`, to start saving. |

Old snapshots stay in the repository. To remove them, run restic against the
repository from your own machine. Each start saves under its own host name, so
group by path: `restic forget --group-by paths --keep-last 20 --prune`.

## What can be lost

Only what was saved can be restored:

- Changes made since the last successful snapshot are lost if the sandbox ends
  before the next one: up to the snapshot interval, 5 minutes by default.
- When the sandbox is killed rather than stopped, or its host fails, there is no
  last snapshot.
- At a normal stop, the agent's exit and the last snapshot share
  `KUBETEE_WORKSPACE_STOP_SECONDS`, 20 by default. A snapshot that does not
  finish in that time is not saved.
- While snapshots fail, for example while the storage is unreachable, nothing is
  saved. `kubetee-workspace` keeps trying on the timer and logs each failure at
  level `error`, with the number of failures in a row and the time of the last
  good snapshot; `status` shows both.

`status --check` exits with status 2 when snapshots have failed since the last
good one, when another sandbox has saved to the same repository (below), or
when `kubetee-workspace` has stopped, failed, or ended without recording it.
Run it from your own monitoring through `openshell sandbox exec` to hear of a
problem before the sandbox stops.

## One repository, one sandbox

Use a repository, that is a bucket and prefix, for one sandbox at a time. Two
sandboxes that unlock the same repository both save to it, and the next start
restores the newest snapshot, whichever sandbox saved it. Nothing locks a
second sandbox out: restic's own locks cover single operations only.

Each start saves under its own host name: `kubetee-workspace-` and 8 random
hexadecimal digits, the sandbox id that `status` shows and that `unlock` prints
for the restored snapshot. After each snapshot, `kubetee-workspace` lists the
repository's snapshots. If one appeared that this sandbox did not save, it logs
a warning, and `status` reports the other writer until the sandbox stops.

## When a restore fails

restic restores into a hidden directory in `/sandbox`, which
`kubetee-workspace` removes whatever the outcome, and which snapshots never
include. If restic fails, the workspace is unchanged: no restored file is left
in `/sandbox`, and you can unlock again or run `start-empty`. If moving the
restored files into place fails part way, which is rare, the workspace is left
partly restored. `kubetee-workspace` then refuses both `unlock` and
`start-empty` until the sandbox is restarted.

## States

| State | Meaning |
|---|---|
| `awaiting_credentials` | Waiting for `unlock` or `start-empty`. The agent is not running. |
| `opening_repository`, `initialising_repository` | Checking the key, or creating the repository after `--create`. |
| `restoring` | Restoring the newest snapshot. |
| `running` | The agent runs and the workspace is saved on the timer. |
| `running_without_backup` | The agent runs after `start-empty`; nothing is saved. |
| `stopping`, `stopped` | The sandbox is stopping, with a last snapshot if time allows. |
| `failed` | `kubetee-workspace` could not start, for example without Landlock, or met an unexpected error, after which it stopped the agent. The reason is in `status` and the sandbox log. |

If `kubetee-workspace` itself ends, the kernel sends the agent and any running
restic `SIGTERM`. The agent does not go on running with nothing saving its work,
and restic does not go on holding the keys.

## Sandbox policy

[`policy-example.yaml`](policy-example.yaml) is the image's default policy plus
one network rule: only `/opt/kubetee-workspace/bin/restic` may reach
`s3.hippius.com` on port 443. Use it as the body of `network.policy.explicit` in
a NemoClaw config, or with OpenShell directly. For another S3 provider, change
the host. restic always uses path-style bucket addressing and signs each request
for the region you give.

The rule sets `tls: skip`, so OpenShell relays the TLS connection without
terminating it. restic signs its own requests with your key, so OpenShell has
nothing to add to them. What this gives up:

- OpenShell's proxy does not inspect or audit these requests. It sees the host
  and port, not the method, path or bucket.
- The rule is per host: restic, the only program it lets through, can reach any
  bucket on that host.

restic trusts only the certificate authorities in the image's own certificate
store, `/etc/ssl/certs`: `kubetee-workspace` does not pass `SSL_CERT_FILE` or
`SSL_CERT_DIR` from the sandbox's environment on to restic. A proxy that
terminated the connection with a certificate from another authority would be
refused, and saving would fail.

The image's default policy also makes `/dev/shm` writable, where
`kubetee-workspace` keeps its request and status files in memory. That applies
to every sandbox started from this image with its default policy, whether or not
it uses workspace saving. The agent's Landlock layer has no rule for `/dev/shm`
itself, so the agent cannot create files there; the tests check this. Processes
outside the agent's layer, such as a shell you open with `openshell sandbox
exec`, can.

## How the keys are kept from the agent

This protects the keys from the agent. Processes you start in the sandbox
yourself, such as a shell through `openshell sandbox exec`, run as the same user
outside the agent's Landlock layer, so they are outside this protection: they
cannot read `kubetee-workspace`'s `/proc/PID/environ`, but while a snapshot or
restore runs they can read restic's, which holds the keys.

- `unlock` hands the keys to `kubetee-workspace` in a request file in
  `/dev/shm/kubetee-workspace`, a memory filesystem directory only the sandbox
  user can open. `kubetee-workspace` refuses to run if that directory is not in
  memory, and deletes the file as soon as it has read it.
- restic gets the keys in its own environment, never on its command line.
- The agent runs under an extra Landlock layer that has no rule for
  `/dev/shm/kubetee-workspace` or `/opt/kubetee-workspace`, restic included.
  Landlock also keeps a process in the layer from tracing processes outside it.
  In the tests, the agent gets a permission error, on paths that exist, when it
  lists or reads that directory, runs restic, or opens `/proc/PID/environ` or
  `/proc/PID/mem` of `kubetee-workspace` or of a running restic.
- Every `kubetee-workspace` command sets its core file limit to 0 and makes
  itself non-dumpable before it reads a key. A process that is not dumpable gets
  no core dump, and the kernel also refuses other processes of the sandbox user,
  not only the agent, its `/proc/PID/environ`. restic and the agent inherit the
  core file limit of 0, which they cannot raise. Where the kernel's
  `core_pattern` names a file, that limit means no core file. A `core_pattern`
  that pipes to a helper program ignores the limit: the kernel hands the core of
  a crashing restic or agent to that helper, which runs outside the sandbox. The
  tests check the dumpable flag, the limits and the refused `/proc/PID/environ`,
  not a core pattern.
- Where the kernel has no Landlock, `kubetee-workspace` refuses to start the
  agent and enters `failed`. The tests check this by simulating such a kernel.
- From Landlock ABI 6 (Linux 6.12) the layer also keeps the agent from
  signalling `kubetee-workspace` and restic. On an older kernel the agent could
  stop or kill them, which halts saving. `status` shows which applies, and
  `status --check` reports a `kubetee-workspace` that ended.
- `unlock` refuses to read keys from a terminal once an agent has run, as the
  agent could open that terminal, and takes them only through a pipe.
  `kubetee-workspace` enforces the same rule on each request it receives.
- Logs and status replace any key that appears in an error with `[redacted]`.

The tests run on Linux with Docker, not inside an OpenShell sandbox or a TEE.

## Settings

Set these in the sandbox's environment. Paths and the Landlock layer are fixed
in the image and have no setting.

| Variable | Default | Meaning |
|---|---|---|
| `KUBETEE_WORKSPACE_INTERVAL_SECONDS` | `300` | Time between snapshots, 5 to 86400. |
| `KUBETEE_WORKSPACE_PACK_SIZE_MIB` | `16` | restic's pack size, 4 to 128. |
| `KUBETEE_WORKSPACE_CONNECTIONS` | `2` | Parallel connections to the storage, 1 to 8. |
| `KUBETEE_WORKSPACE_EXCLUDES` | `.cache` | Comma-separated paths in the workspace not to save. |
| `KUBETEE_WORKSPACE_START_WAIT_SECONDS` | `1800` | How long an agent `start` waits for the workspace to be unlocked. |
| `KUBETEE_WORKSPACE_STOP_SECONDS` | `20` | Time allowed at stop for the agent to exit and a last snapshot. |

restic runs without a local cache (`--no-cache`), so it needs no space beyond
its temporary pack files.

## Build and test

The image installs restic 0.20.0 from its GitHub release (commit
`9c88ff768f10c192dc6a87619a65a16374080e33`). `versions.json` pins both
downloads by SHA-256, and the image build checks them again against
[`restic.sha256`](restic.sha256) before it installs the binary.

The program sets `TEST_BUILD = False`. The tests run a copy that sets
`TEST_BUILD = True`, and only such a copy takes its paths and confinement from
`KUBETEE_TEST_*` variables. The image build runs `tests/check_shipped.py`, which
refuses a program that binds `TEST_BUILD` anywhere but one `TEST_BUILD = False`
at module level, and the tests check that the program ignores those variables.

- `tests/test_kubetee_workspace.py` tests the program with Landlock, a
  stand-in restic and a stand-in agent:
  - the agent waits for the keys, and the workspace is restored before it
    starts;
  - a missing repository, a wrong prefix or bucket, a wrong key and storage
    errors leave the workspace waiting, and only `--create` makes a repository;
  - a failed restore leaves the workspace unchanged, and a move into place that
    fails part way refuses `unlock` and `start-empty` until a restart;
  - failed snapshots and a second writer are reported;
  - the agent is stopped when the program fails or dies, and so is restic;
  - the agent gets the refusals listed above;
  - no key reaches a log, the status, restic's command line, the agent or the
    workspace.

  Run it on Linux with `python3 -I image/kubetee-workspace/tests/test_kubetee_workspace.py`.
- `tests/check_policy.py policy-example.yaml` checks that the policy example is
  the image's default policy plus the one storage rule for restic.
- `tests/integration.sh IMAGE VERSITYGW` runs the built image and the real
  restic against a local S3 server over TLS. It:
  - sets test variables in the sandbox's environment and checks that they
    change nothing;
  - refuses a missing bucket and a wrong prefix without `--create`, and creates
    the repository with it;
  - saves, then removes the sandbox without a save at stop;
  - refuses a wrong key and a wrong region in a new sandbox;
  - restores, and checks the snapshot that `unlock` names;
  - checks the agent's refusals and the core file limits against the real
    restic;
  - checks that the storage holds no plaintext.

The KubeTEE build workflow runs them on every pull request.
