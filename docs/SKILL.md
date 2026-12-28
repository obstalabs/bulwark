---
name: bulwark
description: "Kernel-boundary file-read gate for AI agent process trees — pause a protected file open at the kernel on Linux or macOS and decide before any bytes reach the agent"
user-invocable: false
metadata: {"requires":{"bins":["bulwark"]},"platform":["linux","macos"]}
---

# bulwark

A read gate for AI agent process trees. Launch an agent under Bulwark; when any
process in its tree opens a protected file, the kernel pauses the open and
Bulwark decides — deny, or ask a human off-band (on Linux at each open, on macOS
at startup, once for each file and directory the protected paths resolve to) — before a single byte
reaches the agent. Decisions are by inode, so a rename or symlink to a protected
file is still gated. Linux (fanotify / Landlock) and macOS (Endpoint Security);
the gate requires root (Linux `--hardened` does not). The macOS edge needs the Endpoint Security entitlement, signing,
notarization, stapling, and Full Disk Access for the launching terminal. macOS
denies protected opens by default and has no live, mid-run operator allow grants;
`--consent socket` there collects verdicts before the agent runs.

**This tool is agent-operable on purpose.** An orchestrator agent dispatching a
sub-agent onto a sensitive host uses Bulwark to clamp what that sub-agent can
read — see "What this does NOT do" for the one rule that makes that safe.

## Install

On Linux (the static musl build runs on any distribution):

```bash
V=<version>   # the release number without the "v", for example 0.13.2
B=bulwark-$V-$(uname -m)-unknown-linux-musl   # x86_64 or aarch64
curl -fsSLO https://github.com/obstalabs/bulwark/releases/download/v$V/$B.tar.gz
curl -fsSLO https://github.com/obstalabs/bulwark/releases/download/v$V/$B.tar.gz.sha256
sha256sum -c $B.tar.gz.sha256 && tar -xzf $B.tar.gz && sudo install -m 0755 $B/bulwark /usr/local/bin/bulwark
```

The `-unknown-linux-gnu` archive is the alternative for hosts with glibc 2.31 or newer.

Browse releases at https://github.com/obstalabs/bulwark/releases/latest.
For macOS, see [macOS Quickstart](macos.md) for ES setup and preflight.

## Commands

### bulwark doctor

<!-- WO-334@v1: explain the live Linux probes and default run's attribution requirement. -->
Run this preflight before enforcing. On Linux, `root-or-cap` initializes fanotify
with the gate's flags and adds an open-permission mark to an anonymous temporary
file. It releases the mark and file immediately. A non-root permission failure
points to `sudo`. A root permission failure can indicate a container without
`CAP_SYS_ADMIN` or with fanotify blocked. If the temporary filesystem cannot
create the probe file, set `TMPDIR` to a writable local filesystem with
`O_TMPFILE` support.

The required `cgroup-v2` check creates and removes an empty scope and checks for
`cgroup.kill` or `cgroup.freeze`. Default `run` attributes processes by cgroup
membership and refuses to start without a reapable scope. On a host with
Landlock, `run --hardened` uses per-process Landlock enforcement. The kernel
version and Landlock checks are advisory.

<!-- WO-334@v1: describe the watcher and OOM startup checks. -->
The scope check also opens `cgroup.procs` and `cgroup.events` for reading because
the watcher needs both to verify cleanup. The required `oom-protection` check
writes the gate's value to doctor's own `/proc/self/oom_score_adj` and restores
the previous value. If the previous value is already below the gate's value,
doctor checks write access and effective `CAP_SYS_RESOURCE` without changing
the adjustment. The check details report which method was used. Default `run`
refuses to start if it cannot open both watcher files or set its OOM adjustment.

On macOS, doctor checks root privilege, the ES edge executable, and its
Endpoint Security entitlement.

**Flags:**
- `--format json` — output as JSON

<!-- WO-334@v1: show the additional check with the established JSON fields. -->
**JSON output:**
```json
{
  "status": "healthy",
  "ok": true,
  "version": "0.7.0",
  "source": {"repo": "obstalabs/bulwark"},
  "checks": [
    {"name": "os-linux", "status": "pass", "ok": true, "required": true, "detail": "Linux"},
    {"name": "root-or-cap", "status": "pass", "ok": true, "required": true, "detail": "fanotify probe passed (permission mark installed and released)"},
    {"name": "cgroup-v2", "status": "pass", "ok": true, "required": true, "detail": "cgroup v2 scope can be created and reaped, and cgroup.procs and cgroup.events can be opened; run attributes processes by cgroup membership"},
    {"name": "oom-protection", "status": "pass", "ok": true, "required": true, "detail": "/proc/self/oom_score_adj: wrote the gate adjustment and restored the previous value"},
    {"name": "kernel", "status": "pass", "ok": true, "required": false, "detail": "6.12.0"},
    {"name": "landlock", "status": "pass", "ok": true, "required": false, "detail": "Landlock available (--hardened supported)"}
  ]
}
```

**Exit codes:**
- 0: every required capability present (this host can enforce)
- 1: a required capability is missing

### bulwark init

Write a default `Bulwark.toml` policy in the current directory so you can edit
what is protected. Idempotent: refuses to overwrite unless `--force`.

**Flags:**
- `--policy <FILE>` — path to write (default: `Bulwark.toml`)
- `--profile <NAME>` — start from a built-in profile (`default`, `dev`)
- `--force` — overwrite an existing policy file

**Exit codes:**
- 0: policy written
- 1: file already exists (use `--force`) or write failed

### bulwark run

Run a command under the read gate. Opens of protected inodes by the supervised
process tree are denied at the kernel (EPERM) before any bytes reach the reader.

**Flags:**
- `--protect <PATH>` — protect a path by inode (repeatable)
- `--profile <NAME>` / `--policy <FILE>` — use a built-in profile or a `Bulwark.toml`
- `--consent <static|socket|remote>` — deny by default; operator grants mid-run on Linux (`socket`, `remote`), at startup on macOS (`socket` only; `remote` is Linux only)
- `--deny-all` `--allow <GLOB>` — default-deny allowlist mode (CI/dispatch)
- `--hardened` — enforce the allowlist as a Linux Landlock floor (crash-safe)
- `--receipts <FILE>` — append one JSON-line receipt per decision; its directory and every ancestor must be root-owned and not group/other-writable (sticky ancestors excepted, never the file's own directory), or nothing is run. The file is root-only: read it with `sudo`

**Exit codes:**
- 0: the supervised command exited 0
- non-zero: the supervised command's exit code, or a setup error

### bulwark ssh

Run an agent on a remote Linux host under enforcement, with consent routed to the
local operator. Enforcement is on the remote kernel; SSH is only transport.

<!-- WO-332@v1: document when the client contacts its release host and how to opt out. -->
With the default `--deploy auto`, `bulwark ssh` may download the matching static
Linux gate from its own release when it prepares a streamed deploy and a
compatible local gate is unavailable. The same applies to `--deploy memfd` and
`--deploy shm`. The client announces the fetch on stderr before contacting the
release host, verifies the archive checksum, and downloads the local gate at
most once per run, with no cache. Set `BULWARK_GATE_BINARY` to a compatible local
gate or pass `--deploy never` to use an installed remote gate and avoid the
download.

Consent dispatch, with or without `--auto`, refuses to launch unless the remote
agent runs under `--auto-worker-uid` or a `--worker-uid` other than root and the
SSH login user. The consent lanes are owned by the SSH login user, so an agent
running as that user (the default under `sudo`) or as root could answer its own
prompts, including under `--auto deny`. The login uid is checked on the remote
host; a failed or malformed check also refuses. Only `--hardened` is exempt.

**Flags:**
- `--protect <PATH>` — protect a path on the remote host (repeatable)
- `--auto-worker-uid` — run the remote agent as a fresh anonymous uid (no account created)
- `--worker-uid <UID>` — run the remote agent as this existing uid; it must be
  neither root nor the SSH login user
- `--deploy <auto|never|memfd|shm|scp|dist>` — how to obtain the remote binary if absent
- `--auto <VERDICT>` — answer every prompt non-interactively (CI)

**Exit codes:**
- 0: the remote agent exited 0
- non-zero: the remote exit code, a transport/deploy error, or a refused unsafe
  worker identity (before anything is deployed or launched)

### bulwark check

Report what the active policy decides for a path, without running anything.

**Flags:**
- `--profile <NAME>` / `--policy <FILE>` — policy to evaluate against
- `--format json` — output as JSON

**JSON output:**
```json
{"path": "/etc/shadow", "decision": "outside_prompt", "effect": "read DENIED"}
```

**Exit codes:**
- 0: classification printed
- 1: policy load error

### bulwark audit

Render a receipts file (the JSON-line decision log written by `run`) as a table
or one JSON object with counts and per-decision records.

**Flags:**
- `--format json` — output as JSON

**JSON output:**
```json
{
  "allow": 12,
  "deny": 3,
  "unparsed": 0,
  "decisions": [
    {"ts_ms": 1717000000000, "pid": 4011, "decision": "deny", "source": "static", "path": "/home/u/.ssh/id_ed25519", "ancestry": "cat(4011) <- bash(4000)"}
  ]
}
```

**Exit codes:**
- 0: receipts rendered
- 1: receipts file could not be read

### bulwark reset

<!-- WO-328@v2: describe what reset acknowledges and which records it removes. -->
After reviewing the integrity audit event, acknowledge the taint and remove any
abandoned run records. Live runs keep their records.
<!-- WO-341@v1: reset also forgets the protected files remembered between runs. -->
It also clears the list of protected files remembered between runs, whether or
not a taint is set.

**Exit codes:**
- 0: remembered files cleared, and the taint if one was set
- 1: state file could not be written

### bulwark base-set

Print the runtime base set: the read paths allowlist mode permits so a program
can execute (linker, libc, locale). These are allowed reads.

**Exit codes:**
- 0: base set printed

### bulwark consent

Answer one pending off-band consent request (operator side), connecting to the
consent socket of a running `bulwark run --consent socket`.

**Exit codes:**
- 0: a verdict was delivered
- 1: no socket / no pending request

## What this does NOT do

- **Does not modify a clamp to be wider on an agent's say-so.** A restraint tool
  is only safe to hand an agent if the lever is a ratchet. Tightening scope
  (adding `--protect`, narrowing an allowlist) is agent-initiated and free.
  Widening or removing a clamp must route through the off-band consent path
  (`--consent socket`), where a human answers over a channel the supervised tree
  cannot see or forge. An agent can clamp; it cannot un-clamp.
- **Does not control consequences, only gate reads.** It decides whether a process
  may open an inode — not use of data already read, environment-variable
  credentials, or network exfiltration. Pair it with an egress control.
- **Does not store or redact content.** It stops the open; it does not persist or
  scrub bytes already read.
- **Does not monitor a process it did not launch** (except that a macOS deny-list
  run also denies a protected file to a process whose ancestry cannot be read or is
  more than 16 parents deep), or a
  file descriptor opened before the gate was installed.
- **Does not execute on Windows.** Linux and macOS are supported, with the macOS
  constraints above.
- **Does not own the host's trust.** It reduces what an *agent* can access; the
  same root that runs it can stop it. A deliberate boundary, not a defense against
  a malicious administrator.

## Handoffs

- Output: structured per-decision receipts (JSON). Next: an audit/SIEM pipeline,
  or an orchestrator parsing `decision`/`path`/`ancestry` to confirm a clamp held.
- `doctor --format json` output is the preflight an orchestrator reads before
  dispatching an agent to a host — `ok:false` means do not rely on the gate here.
- Refused questions: whether the data an agent read should have been read (that is
  the operator's call), and anything about network egress (out of scope).

## Failure Modes

- **The tree is reaped on hard supervisor death (Linux only).** If `bulwark run` is `SIGKILL`ed
  or crashes, a watcher process kills the run's cgroup (`cgroup.kill`, or a
  `cgroup.freeze` + per-process `SIGKILL` sweep where `cgroup.kill` is absent) so
  the agent cannot outlive the gate; the native mode refuses to start on a host
  that cannot do this. Still distrust "nothing leaked" after an unclean kill, and
  use `--hardened` (Landlock) where this matters — it removes the supervisor from
  the critical path entirely.
<!-- WO-328@v2: distinguish abandoned run records from healthy overlapping runs. -->
- **Integrity taint.** Healthy concurrent runs can share state. An abandoned or
  unverifiable run record, a change in protected object identity, or a change in
  the same project's policy can taint the state. Tainted runs deny protected reads
  by default (in socket mode an operator can still grant them afresh). After review,
  `bulwark reset` acknowledges the taint and removes abandoned records while live
  runs keep their records.
- **Not root → the gate cannot enforce.** On Linux, missing `CAP_SYS_ADMIN` makes `run`
  error at setup rather than run ungated; only `--hardened` (Landlock, no consent or
  receipts) launches without it. macOS requires root and the ES setup
  above. Check with `bulwark doctor` first.

## Parsing examples

```bash
# Will this host enforce? (CI / pre-dispatch gate)
bulwark doctor --format json | jq -e '.ok'

# What does the policy decide for a path?
bulwark check /etc/shadow --format json | jq -r '.effect'

# How many denies in the receipts log?
bulwark audit receipts.jsonl --format json | jq '.deny'

# List every protected open that was denied, with the process chain:
bulwark audit receipts.jsonl --format json \
  | jq -r '.decisions[] | select(.decision=="deny") | "\(.path)\t\(.ancestry)"'
```
