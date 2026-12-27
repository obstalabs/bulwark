# Remote enforcement — Bulwark over SSH

<!-- WO-110: interactive examples must select a separate worker identity. -->
```
bulwark ssh user@host --auto-worker-uid --protect <path> [--protect <path>...] -- <agent>
```

When an agent runs on a remote host, the `open()` happens on the *remote*
kernel. A local guard sees only encrypted SSH traffic — it cannot tell whether
the agent is reading `/etc/shadow` or a harmless log. So enforcement must run on
the remote machine. `bulwark ssh` bootstraps the gate there; SSH is only
transport.

## The kernel-deadline problem, and the split that solves it

The consent round-trip now crosses the network *and* human thinking-time. But
fanotify has a kernel response deadline — you cannot hold a remote `open()`
paused while a local human deliberates (a blocked read on production is its own
incident). Bulwark splits the decision from the prompt:

1. **The remote gate answers the kernel immediately** from a session cache. If
   the inode is not already allowed, it **denies at once** — the agent gets
   "permission denied" and never hangs.
2. **In parallel it emits an async prompt** to the local operator (host, path,
   process ancestry). The operator answers `allow-session`, which updates the
   cache for next time.

So the first touch of a protected file is an immediate deny plus a prompt; once
you grant `allow-session`, the next read of that inode passes from cache with no
network round-trip. This is the same default-deny-on-timeout discipline used
locally, applied across the wire.

## Control lanes, not terminal chatter

Prompts and verdicts travel on control lanes that are separate from the agent's
own stdio:

- **prompt lane** — remote gate → local operator (structured consent events)
- **verdict lane** — local operator → remote gate (`allow-session` replies)
- **data lane** — the agent's stdin/stdout/stderr, untouched

The operator never types into a shared terminal stream with the agent.

<!-- WO-209@v1: the verdict lane also carries a liveness heartbeat. -->
<!-- WO-209: the gate issues the probe; the dispatcher only echoes it. -->
The lanes carry one more thing: a comment-shaped liveness probe
(`# bulwark-keepalive <stamp>`). The gate writes one on the prompt lane every 5 s
and the dispatcher echoes it back on the verdict lane. Both parsers skip comment
lines, so no consent message changes — but the gate drains the tree when the
echoes stop. See [Stop propagation](#stop-propagation-the-remote-tree-dies-with-the-dispatch).

<!-- WO-110: enforce the identity boundary rather than merely recommending it. -->
<!-- WO-114: the boundary applies to --auto as well; the lane accepts any allow line. -->
The prompt and verdict lanes are FIFOs created with mode `600`, owned by the
SSH login user. Remote consent dispatch, with or without `--auto`, refuses to
launch unless an explicitly selected worker uid is neither root nor the SSH login
user. Both root and the lane owner can open these FIFOs and answer their own
consent by writing to the verdict lane, so neither is accepted as the worker. The
gate applies any well-formed `allow-session` line it reads from the verdict lane,
so under `--auto deny` a lane-owning agent could grant itself the next read.

Use `--auto-worker-uid` for a fresh anonymous uid, or `--worker-uid <uid>` with a
non-root uid different from the SSH login user. Separating stdio from the control
lanes does not keep a root or lane-owning agent out of them. The login uid is
queried on the remote host, and the auto-selected worker is checked against it
too. A failed, empty, or malformed identity query refuses the dispatch before
deployment, key handoff, lane creation, or agent launch; it never falls back to
the login user or root. Only `--hardened`, which has no consent lanes, is exempt.

<!-- WO-83@v1: state why the selected worker cannot open either control lane. -->
With that worker drop, both FIFOs remain mode `600` and owned by the SSH login
user while the agent runs under the distinct selected uid. That uid has no read
or write permission on either the prompt lane or the verdict lane.

## Grants are scoped, not bare inodes

<!-- WO-179@v1: state that every process of the requester uid shares the session grant. -->
An `allow-session` does not authorize "this inode for anyone." Each grant is
scoped to the requester identity (uid), the session, and the policy epoch — so any
process running as that uid in the same remote session inherits the grant, while a
different uid does not, and a policy change invalidates old grants.

<!-- WO-179@v1: distinguish single-use and reusable remote verdicts. -->
A remote `allow-once` lets exactly the next matching open pass; the following open
is denied and prompts again, while `allow-session` remains reusable for the run.

## Carrying hivebus key material at dispatch (optional)

A freshly dispatched remote worker often needs a trustworthy *first* key
introduction — the architect's public key to verify signed messages, and its own
signing identity to answer with. `bulwark ssh` can carry this at dispatch, as
pure transport (it makes no trust decisions about the keys):

<!-- WO-110: key handoff does not exempt interactive dispatch from worker isolation. -->
```
bulwark ssh user@host --auto-worker-uid --protect <path> \
  --hivebus-architect-pub architect.pub \
  --hivebus-worker-seed-generate \
  -- <agent>
```

- `--hivebus-architect-pub <FILE>` relays a base64 ed25519 **public** key (the
  form hivebus `answer --print-public-key` emits) to the remote.
- `--hivebus-worker-seed-generate` generates a **fresh per-dispatch** worker
  ed25519 seed, places it on the remote, and prints the worker's pinnable public
  fingerprint locally so you can pin it on the hivebus side **before** first
  contact.

Both files land under `{remote_run_dir}/hivebus/`:

| file            | mode | owner            | what it is                          |
|-----------------|------|------------------|-------------------------------------|
| `architect.pub` | 0644 | gate uid (root)  | architect public key (relayed)      |
| `worker.seed`   | 0600 | gate uid (root)  | fresh worker signing seed (secret)  |

Two properties make this safe:

- **The seed never appears in argv.** Each value is streamed over a separate SSH
  session's stdin to `tee` — it is never an argument on the local `ssh` command
  line or in a remote `bash -c`, so it never shows up in any process listing.
- **Freshness is the security property.** A new seed is generated every dispatch;
  no key is reused across hosts or runs. The seed is the worker's *own* identity,
  not an operator secret withheld from the agent — so root-owned `0600` is key
  hygiene (keep other remote users out), not secret isolation.

<!-- WO-315: document local dispatch receipt triggers, location, and scope. -->
Either hivebus flag or an explicit `--worker-uid` on a consent run appends a
`hivebus_dispatch` JSON line to the local `--receipts FILE` path. Without
`--receipts`, a root dispatcher writes `ssh-<timestamp>-<pid>.jsonl` in the
root-owned state directory `/var/lib/bulwark/watch` on Linux or
`/private/var/lib/bulwark/watch` on macOS. Other users default to
`${XDG_STATE_HOME:-$HOME/.local/state}/bulwark/ssh-receipts.jsonl`, creating the
directory with mode `0700`. The line records the dispatch target, resolved
worker UID and public-key fingerprints. It contains no seed material or remote
file decisions. Invocations without any of those dispatch flags create no
dispatch receipt file.

> The owner is the gate uid — root by default, or the `--worker-uid` account when
> the worker is dropped (below): the seed is `chown`ed to it so the unprivileged
> agent can read its own key, same path and mode.

## Drop the remote worker to an unprivileged uid

<!-- WO-110: distinguish the underlying sudo default from admitted consent runs. -->
<!-- WO-114: --auto no longer admits the sudo default. -->
The remote gate runs `sudo bulwark run ... -- <agent>`. Without a worker override,
`SUDO_UID` identifies a non-root SSH login user and the gate drops the agent to
that uid. That user owns the mode-600 consent FIFOs, so such an agent could read
prompts and write its own verdicts: it is not off-band isolation. `bulwark ssh`
refuses this default for every consent run, `--auto` included. Select
`--auto-worker-uid`, or `--worker-uid` with a non-root uid different from the
SSH login user, to launch with consent.

Without an explicit worker uid, a root SSH login leaves the underlying agent at
uid 0; that identity is refused for SSH consent dispatch. The underlying
`bulwark run --allow-root` option also keeps it at uid 0.
A root agent can `SIGKILL` its own supervisor — and fanotify has a
kernel-documented residual: when the supervisor dies, the kernel releases any held
read as *allowed*. A root agent can reach that leak.

`--worker-uid` closes the agent's path to it:

```sh
bulwark ssh user@prod-host --worker-uid 1000 \
  --protect /etc -- claude
```

The gate **stays root** (it must, to hold the fanotify fd), but the agent is
dropped to uid 1000 before it runs; this must not be the SSH login user's uid.
An unprivileged agent **cannot signal the root
supervisor**, so it cannot trigger the fail-open — the gate stays up for the
agent's whole life. The drop is permanent (a post-drop attempt to regain root
fails, and a botched drop refuses to exec rather than run the agent half-dropped).

- The account **must already exist** on the remote host (`--worker-uid` is the
  "bring your own account" form). For zero setup, use `--auto-worker-uid` below.
- Honest scope: this closes the **agent-reachable** SIGKILL escape. It does **not**
  fix the inherent fanotify-on-crash residual itself (an external `kill -9 root` or
  a power loss still releases a held read) — that is what `--hardened` (the
  kernel-enforced Landlock floor) closes. They are separate modes.

### Zero setup: `--auto-worker-uid`

If you do not want to pre-create an account, `--auto-worker-uid` lets bulwark pick a
free unprivileged uid on the remote and drop the agent to it:

```sh
bulwark ssh user@prod-host --auto-worker-uid \
  --protect /etc -- claude
```

<!-- WO-315: auto-worker selection alone does not activate local receipt logging. -->
The agent runs as an **anonymous** uid — bulwark scans for a free number (checked
with `getent`) and `setuid`s to it. **No account is created**, so there is nothing
to tear down and nothing to orphan: when the dispatch exits, the uid is simply
unused again. When a hivebus flag is enabled, the dispatch receipt includes the
chosen uid. It gives the same protection as `--worker-uid` (the kill check is numeric —
a non-root agent cannot signal the root gate whether or not the uid has a name).

- The dropped agent gets `HOME`/`USER`/`LOGNAME` in its environment, so tools that
  would otherwise look up a passwd entry behave normally. A workload that *hard*
  requires a real `/etc/passwd` account should use `--worker-uid <existing-uid>`.
- `--auto-worker-uid` and `--worker-uid` are mutually exclusive.

## Crash-safe remote: `--hardened`

The default remote path uses the fanotify supervisor, which has a kernel residual:
if the gate dies while a read is held, the kernel releases that read as *allowed*.
`--worker-uid` stops the **agent** from triggering it; `--hardened` removes the
residual itself.

```sh
bulwark ssh user@prod-host --hardened \
  --allow '/var/log/**' -- claude
```

Hardened mode is **allow-list** (the agent may read only the granted globs plus the
runtime base set) and **crash-safe**: the remote `bulwark run --hardened` installs a
**Landlock** read floor in the kernel and then *becomes* the agent — there is no
supervisor to kill, and `SIGKILL`/crash/power-loss cannot widen access. It is the
same floor as local `bulwark run --hardened`, applied by the remote kernel.

- **Allow-list, not deny-list.** `--hardened` uses `--allow <glob>`, and `--protect`
  is rejected under it — they are opposite modes. Same flag grammar as local.
- **Preflight.** Before launching, `bulwark ssh --hardened` runs
  `bulwark landlock-check` on the remote; a host without Landlock (Linux < 5.13)
  fails up front with a clear message rather than silently running un-hardened.
- **Non-interactive.** There is no consent prompt in hardened mode — the floor is
  static at launch. (Use the default `--protect` path when you want a human in the
  loop.)
- <!-- WO-210@v2: document the parse-time conflicts and the remote sudo identity drop. --> **Agent identity.**
  `bulwark ssh --hardened` refuses `--worker-uid` and
  `--auto-worker-uid` before connecting (a local `bulwark run --hardened` does
  take `--worker-uid`, to drop from root). When you log in as a user other than
  root, the hardened remote agent runs as that user. The remote
  `bulwark run --hardened` starts under `sudo` and drops to the login user's UID
  (`SUDO_UID`) before executing the agent.

These are two separate answers, not a combination: `--worker-uid` (gate mode) stops
the agent from killing the gate, and `--hardened` runs no gate that could die.

<!-- WO-348@v1: say on which connection each rung stages, checks and starts the gate. -->
A hardened launch opens one SSH connection for the preflight and another for the
agent. What each of them does with the gate depends on the `--deploy` rung:

- **`memfd`, `shm`:** each connection receives the gate on standard input, places
  it in a new private directory of its own and removes that directory when it
  ends. The launch starts only the gate that it has just received. Because
  standard input carries the gate, the agent has no terminal on these rungs and
  reads end-of-file from standard input.
- **`scp`, `dist`:** an earlier connection places the gate once. The preflight and
  the launch each [check it](#gate-delivery-vs-agent-delivery): its directory before
  they do anything else, the program directly before they start it. The launch
  removes it at the end, and so does a preflight that fails.
  <!-- WO-348@v1: one check of the directory is the first act of each connection. -->
- **`never`:** both connections use the installed `bulwark`, and nothing is staged.

## Gate delivery vs agent delivery

These are two different things, and Bulwark OSS handles only the first.

- **The gate** — Bulwark can bootstrap *itself* onto a remote host over SSH (the
  `--deploy` path), so the kernel-level enforcement exists where the `open()`
  happens.
- **The agent** — the command after `--` (`claude`, `codex`, your own script) is the
  workload Bulwark supervises. **Bulwark OSS does not deliver it.** It is executed as
  a normal remote command inside the gated process tree, so the remote host must
  already be able to run it (installed on `PATH`, or provided by your own
  provisioning).

In short:

- Bulwark may deliver the gate.
- Bulwark does **not** deliver the agent.
- The agent runs as a normal remote command, inside the gated tree.

The `--deploy` modes place the gate binary differently, and that difference is a
trust boundary. `memfd` (the default) runs the gate from memory; `shm`, `scp` and
`dist` place it at a user-writable path; `never` uses an existing remote binary —
which is user-writable until you install it.

<!-- WO-222@v2: document private remote staging and refusal conditions. -->
Each deploy directory and hardened run directory is created exclusively with
mode `0700`. A directory, file or symbolic link already at the requested path
causes the launch to fail and is left in place. A group- or world-writable
staging parent must have its sticky bit set. Capability probes use their own
random directories, separate from the deployment used to launch the agent.

<!-- WO-348@v1: the check covers both modes, and a refusal tells the user what was found. -->
`scp` and `dist` place the gate in one connection and start it in a later one, so
with and without `--hardened` the later one checks it first. The gate starts only
if its directory is still a real directory (not a link) of the login user with
mode `0700`, and the program in it is a regular file of the login user. Otherwise
the launch prints `[bulwark] staged gate refused:` with the path and what is wrong
with it, starts nothing and fails. A directory that is not its own stays in place.

<!-- WO-348@v1: the run directory passes the same check, and cleanup asks it once more. -->
Without `--hardened`, the run directory is made in one connection and used in later
ones. Each of those, the two that open the lanes included, first checks that this is
still a real directory (not a link) of the login user with mode `0700`. Otherwise it
names the path in a line such as `[bulwark] run directory refused:`, opens, writes
and removes nothing in it, and the launch fails.

<!-- WO-348@v1: say what goes with a refused launch and what cleanup leaves in place. -->
The launch also fails if something already exists at the path of a lane or a hivebus
key. When that is a lane, or when the staged program is refused, the run directory and
the staged gate's directory are removed at once. After a run, in both modes, cleanup
checks each directory again before it opens or removes anything in it. One that does
not pass stays as it is, and a line `[bulwark] cleanup skipped:` names it.

<!-- WO-272@v1: SSH originally omitted `--receipts`. WO-317 adds persistent remote decision receipts. -->
When running with consent, `bulwark ssh` writes file decisions to a root-owned
JSONL file on the remote host at `/var/lib/bulwark/ssh/<run_id>.jsonl`. The
client prints that path before the session and again at exit. The file stays on
the remote host after session cleanup or client disconnect. Each decision
includes the remote host's nodename and the run ID. Prompts and operator
replies do not create file-decision records.

<!-- WO-317: describe bounded delivery and who reports incomplete evidence. -->
Receipt delivery uses bounded queues so slow storage cannot delay a permission
decision or hold shutdown. The closing summary carries the host, run ID, and
delivery counts. If a record was dropped, or the file did not finish within the
drain bound, the remote engine prints one line as it exits, over the SSH session
that ran the agent:

```text
[bulwark] remote record is incomplete: submitted=N written=N dropped=N summary=missing path=/var/lib/bulwark/ssh/<run_id>.jsonl
```

`summary` is `written` when the closing summary reached the file and `missing`
when it did not. A complete record adds no line.

<!-- WO-317: the client observes how the session ended, never the file's contents. -->
The client does not read the file back and never states that it is complete. If
the remote side did not end normally (a signal, a lost link, `ssh` exit 255, or
a stop by the operator), the engine's line may not arrive, so the client adds
`[bulwark] remote record may be incomplete: <path>`. The absence of either line
is not proof of completeness: the engine's line is best-effort terminal output.
Check the file's closing summary on the remote host when it matters.

<!-- WO-272: tell development-lane users where the waiver warning appears. -->
<!-- WO-315: keep the waiver description independent of local receipt logging. -->
Root must not execute a user-writable engine, so those development lanes run only
with `--allow-user-writable-engine`. The engine warns once on stderr when the
waiver is used, and SSH relays the warning.
The production lane is `sudo bulwark install-root` on the remote host followed by
`--deploy never`: the installed engine is root-owned and needs no waiver.

This is a deliberate boundary: Bulwark is a read-gate for a process tree, not a
payload-delivery mechanism. An agent binary or installer you place on the host is a
persistent footprint that Bulwark does not manage — bounding what the agent can read
is a separate concern from how the agent itself got there.

**Trace-free agent streaming** — delivering the agent into the already-gated remote
session without leaving an executable on disk, gated from its first instruction — is
planned for **Bulwark Pro** (the "Ephemeral Agent Runtime"). No public timeline is
committed yet.

## Stop propagation: the remote tree dies with the dispatch

<!-- WO-209@v1: name the bound and the three separate stop cases. -->
<!-- WO-209: measure from the stop event with remote-issued, echoed probes. -->
Consent dispatches stop the same way in PTY mode (`--deploy never`, `scp` or
`dist`) and in streamed mode (`--deploy shm` or `memfd`):

- **Local SIGTERM, SIGINT or SIGHUP.** The launcher reaps its three SSH sessions
  and exits with `128 + signal`. It traps these only once the supervised session
  starts; a stop during the one-shot setup sessions before that ends the launcher
  at once, before any remote tree exists.
- **Local SIGKILL.** On Linux the kernel ends the launcher's SSH children through
  `PR_SET_PDEATHSIG`. The gate's liveness watchdog also covers a launcher without
  a parent-death signal.
- **Connection loss.** Every long-lived SSH session uses `ServerAliveInterval=5`
  and `ServerAliveCountMax=3`, so the launcher gives up on a silent link after
  about 20 seconds. The gate never waits for a message: a link that drops all
  traffic, the stop included, ends in the same drain.

**`REMOTE_STOP_BOUND` is 25 seconds from the local stop or the lost link to the
last supervised remote process gone.** The gate writes a probe on the prompt lane
every 5 seconds and the launcher echoes it on the verdict lane, independently of
any consent prompt the operator is answering. The gate expires liveness 15
seconds after it **issued** the newest echoed probe, on its own monotonic clock:
a delayed echo confirms only its original issue time, and ordinary verdict
traffic never moves the deadline. A consent flood that fills the bounded prompt
queue cannot starve the probe; a refused probe is parked and written ahead of the
next queued prompt.

<!-- WO-209: tie the timing budget to the original fail-closed enforcement path. -->
Expiry requests the same drain as a gate signal: the gate denies pending
consents, waits its 2-second grace before SIGTERM, then 2 seconds more before
the cgroup kill, and keeps enforcing until the tree is confirmed empty. The bound
is that 15-second window plus the 4-second drain, under 1 second of watchdog and
event-loop polling, and 5 seconds of headroom for a loaded host. The watchdog
starts at lane initialization; the launcher arms it with
`BULWARK_VERDICT_KEEPALIVE` in the existing `sudo env` prefix. An older gate
ignores that setting and gives no bound.

<!-- WO-209: state what the bound does not reach. -->
What the bound does not reach: on a silent link the remote sshd's own session
processes and the two lane readers stay until that sshd notices the dead
connection (its `ClientAliveInterval` or TCP keepalive, which Bulwark does not
set). They hold neither the agent nor the gate. A prompt lane that stalls for
longer than the window — a stopped local reader, say — is indistinguishable from
a lost operator and is drained the same way.

<!-- WO-209: the root proof is self-contained; the runner provisions nothing. -->
The proofs are the ignored WO-209 tests in `tests/remote_lane_safety.rs`, one
fresh dispatch of the test-built binary per case. Each test brings up its own
loopback OpenSSH server: as root it generates a host key and a client key, writes
a temporary `sshd_config` for a free loopback port, and logs in as a throwaway
account that exists only inside that sshd's private mount namespace (bind-mounted
copies of `passwd`, `group` and a `sudoers` granting it passwordless sudo), so no
host account or sudo policy changes. TCP relays between client and server cut the
link or silence it. The remote agent forks children, a grandchild that ignores
SIGHUP and a double-forked session leader, and one deadline from the fault covers
all of them, the gate's login session and the run directory. Every exit path
removes sshd, its processes and its files. The host needs root through `sudo`
(the caller's `SUDO_UID` is the worker), `openssh-server`, the OpenSSH client,
`sudo`, Python 3, a writable cgroup v2 mount, fanotify and an executable
`/dev/shm`. Run as root, with the toolchain on `PATH`:

```sh
cargo test --test remote_lane_safety -- --ignored --test-threads=1
```

For the RED, run the same test file against `f2d6d6b`. The tests drive the CLI
only with flags that revision already has, and check the new evidence (the
echoed probe, the armed window, the launcher's exit status, the keepalive
options) only after the drain deadline. The first failure there is
`remote tree outlived 25s from the fault`, with the surviving processes listed.

`--hardened` has no supervisor and is out of scope here; its Landlock floor does not
depend on a running gate (above).

## Honest limits (prototype-grade)

This is the first slice of the remote tier, proven end-to-end. It is not yet the
finished production trust channel:

<!-- WO-328@v2: describe host-side taint and acknowledgements during overlapping runs. -->
- Concurrent supervised runs can share the host's integrity state. A run enters
  tainted mode when it finds an abandoned or unverifiable run record, a change
  in protected object identity, or a change in the same project's policy. The
  launch is refused and the state is tainted if the records directory cannot
  be checked. After review, `bulwark reset` clears the taint, removes abandoned
  records, and preserves the records of live runs.
  <!-- WO-341@v1: say what the host remembers between runs, the limit and what clears it. -->
  Between runs the host remembers the identity of protected objects by path, up
  to 65536 paths. At the limit, remembered paths are still compared and renewed,
  but new ones are not remembered: each start says on stderr how many, and a swap
  of those files between runs is not noticed. `bulwark reset` clears the list,
  with or without a taint; a reset while a run is live may leave that run's paths
  out of it.

<!-- WO-110: state the shipped refusal without claiming a privileged FIFO proof. -->
<!-- WO-114: the refusal covers --auto. -->
<!-- WO-83@v1: the lane fixture now proves both FIFO permission directions. -->
- **Consent dispatch refuses unsafe worker identities, `--auto` included.** Choose
  `--auto-worker-uid` or a `--worker-uid` other than root and the SSH login user
  that owns the mode-600 FIFOs; missing or unverified identities refuse launch. See
  [Control lanes, not terminal chatter](#control-lanes-not-terminal-chatter)
  for the required worker drop. CLI tests cover refusal and dispatch, and the lane
  fixture verifies both FIFO permissions against the selected worker identity.
<!-- WO-182@v1: document the verdict writer dependency and fail-closed behavior. -->
- **Consent runs need GNU coreutils `dd` on the remote host.** The verdict lane is
  opened without creating it (`conv=nocreat`), so a BusyBox-only host such as Alpine
  without coreutils refuses to start consent lanes rather than running unprotected.
- **Transport and auth are SSH.** The control lanes are not yet wrapped in an
  mTLS-signed, time-bounded grant channel — that (signed verdicts, `expires_at`,
  mutual host authentication) is the production hardening, and a follow-up.
- **The gate is set up on the remote automatically.** If the host doesn't already
  have Bulwark, `bulwark ssh` prepares it for you over the same SSH connection, so
  you can run checks without installing anything there first. The *agent* is a
  separate matter — see "Gate delivery vs agent delivery" above.
- **The interactive local operator UI is minimal.** The prototype can auto-answer
  (`--auto allow-session`) for CI; a richer operator client is a follow-up.
- **Remote gate death** on the *default* (`--protect`) path has the fanotify
  fail-open residual (a hard kill while a read is held releases it as allowed);
  `--worker-uid` bounds it by stopping the agent from causing the kill. The
  crash-safe answer is `--hardened` (above) — the Landlock floor has no gate that
  can die. Use `--hardened` for unattended dispatch where the worst case
  includes the gate dying at the wrong moment.

Enforcement on the remote kernel, consent at the local operator, default-deny
that respects the kernel deadline — the core of "TCC for AI agents over SSH" —
is real and verified. The trust channel around it is the work that turns this
preview into the enterprise tier.
