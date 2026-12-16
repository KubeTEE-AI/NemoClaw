<!-- SPDX-License-Identifier: Apache-2.0 -->

# Workspace saving for the Hermes image

The Hermes agent's workspace, `/sandbox`, lives in the sandbox's memory and is
gone when the sandbox stops. `kubetee-workspace` saves it to an encrypted
[restic](https://restic.net) repository on S3-compatible storage and restores
it when the sandbox starts again. It defaults to Hippius S3.

You hold every key. After each start you give the sandbox your storage access
key and secret and a 256-bit repository key. They stay in the sandbox's memory:
they are never written to the workspace, never logged, and never given to the
agent.

## How it works

1. The sandbox starts the agent through `kubetee-workspace`, which first waits
   for your keys. Until then the agent does not run, so nothing writes to the
   workspace. The state is `awaiting_credentials`.
2. You unlock the workspace (below). `kubetee-workspace` opens the repository,
   creating it, and the bucket if needed, on first use. If the repository holds
   a snapshot, it restores the latest one into `/sandbox` and checks it. Then it
   starts the agent.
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
and create it if it does not exist yet.

After each start of the sandbox, unlock the workspace:

```shell
openshell sandbox exec -n SANDBOX --no-login-shell --tty -- \
  /opt/kubetee-workspace/bin/kubetee-workspace unlock
```

It asks for the endpoint (default `https://s3.hippius.com`), the region
(default `decentralized`), the bucket, the prefix inside the bucket (default
`kubetee-workspace`), then the access key, secret and repository key without
showing them. It returns when the workspace is restored and the agent has
started.

- `--no-login-shell` keeps OpenShell from running the command through a login
  shell. A login shell reads startup files such as `/sandbox/.bash_profile`,
  which live in the workspace, where the agent can change them. For the same
  reason, don't type your keys into an interactive shell in the sandbox.
- `--tty` lets the prompts hide what you type. `unlock` takes your keys from a
  terminal only while no agent runs: the agent may open terminals, so once it
  runs, a terminal is no place for them. After `start-empty`, pass the keys
  through a pipe with `--from-stdin`, as below.

From a script, or once an agent runs, pass the same values as a JSON document
on standard input, in an exec session without `--tty`:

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

A wrong repository key or a storage error leaves the workspace waiting, with
the error in `status`; unlock again with the right values. Other commands, all
run the same way:

| Command | What it does |
|---|---|
| `kubetee-workspace status` | Shows the state, the repository location, the last and next snapshot, the last error and the confinement. `--json` gives the same as JSON. It never shows a key. |
| `kubetee-workspace snapshot --wait` | Takes a snapshot now. |
| `kubetee-workspace start-empty` | Starts the agent with an empty workspace, saving nothing, for this start only. You can unlock later, with `--from-stdin`, into an empty repository to start saving. |

Old snapshots stay in the repository. To remove them, run
`restic forget --prune` against the repository from your own machine.

## States

| State | Meaning |
|---|---|
| `awaiting_credentials` | Waiting for `unlock` or `start-empty`. The agent is not running. |
| `opening_repository`, `initialising_repository` | Checking the key, or creating the repository on first use. |
| `restoring` | Restoring the latest snapshot into `/sandbox`. |
| `running` | The agent runs and the workspace is saved on the timer. |
| `running_without_backup` | The agent runs after `start-empty`; nothing is saved. |
| `stopping`, `stopped` | The sandbox is stopping, with a last snapshot if time allows. |
| `failed` | `kubetee-workspace` could not start, for example without Landlock. The reason is in `status` and the sandbox log. |

## Sandbox policy

[`policy-example.yaml`](policy-example.yaml) is the image's default policy plus
one network rule: only `/opt/kubetee-workspace/bin/restic` may reach
`s3.hippius.com` on port 443. Use it as the body of `network.policy.explicit` in
a NemoClaw config, or with OpenShell directly. For another S3 provider, change
the host. restic always uses path-style bucket addressing and signs each request
for the region you give.

The rule sets `tls: skip`, so OpenShell relays the TLS connection without
terminating it. restic signs its own requests with your key, so OpenShell has
nothing to add to them, and its proxy never needs to see them in clear. restic
checks the storage provider's own certificate.

The image's default policy also makes `/dev/shm` writable, where
`kubetee-workspace` keeps its request and status files in memory.

## How the keys stay out of reach

- `unlock` hands the keys to `kubetee-workspace` in a request file in
  `/dev/shm/kubetee-workspace`, a memory filesystem directory only the sandbox
  user can open. `kubetee-workspace` refuses to run if that directory is not in
  memory, and deletes the file as soon as it has read it.
- restic gets the keys in its own environment, never on its command line.
- The agent runs under an extra Landlock layer that denies it
  `/dev/shm/kubetee-workspace` and `/opt/kubetee-workspace`, restic included,
  and keeps it from tracing processes outside the layer. The agent can neither
  read the keys nor run restic. Without Landlock the agent is not started.
- From Landlock ABI 6 (Linux 6.12) the layer also keeps the agent from
  signalling `kubetee-workspace` and restic. On an older kernel the agent could
  stop them, which halts saving but reveals no key; `status` shows which
  applies.
- Once an agent runs, `unlock` refuses to read keys from a terminal, which the
  agent could open, and takes them only through a pipe.
- Logs and status replace any key that appears in an error with `[redacted]`.

## Settings

Set these in the sandbox's environment.

| Variable | Default | Meaning |
|---|---|---|
| `KUBETEE_WORKSPACE` | `on` | `off` runs the agent directly, without saving. |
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

- `tests/test_kubetee_workspace.py` tests the state machine with a stand-in
  restic and agent: the agent waits for the keys, the workspace is restored
  before it starts, wrong keys and storage errors leave it waiting, and no key
  reaches a log, the status, restic's command line, the agent or the workspace.
  Run it on Linux with `python3 -I image/kubetee-workspace/tests/test_kubetee_workspace.py`.
- `tests/check_policy.py policy-example.yaml` checks that the policy example is
  the image's default policy plus the one storage rule for restic.
- `tests/integration.sh IMAGE VERSITYGW` runs the built image against a local
  S3 server over TLS: save, remove the sandbox without a save at stop, start a
  new one, restore, and check that the storage holds no plaintext.

The KubeTEE build workflow runs both on every pull request.
