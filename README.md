<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
    <img alt="Bulwark" src="assets/logo-dark.png" width="200">
  </picture>
</p>

# Bulwark

> Gate an agent's file reads at the OS, by inode, before the bytes reach it.

Bulwark is an OS-level read gate for running AI coding agents on a developer
machine. Launch an agent under it; when any process in its tree tries to `open()`
a protected file, Bulwark applies a policy before the bytes reach the agent: deny,
allow, or ask for consent. On Linux it uses fanotify permission events; on macOS,
Endpoint Security. `--hardened` (Linux) is a separate mode: a Landlock allow-list
floor on the agent itself, with no userspace gate whose death could widen access.

[![CI](https://github.com/obstalabs/bulwark/actions/workflows/ci.yml/badge.svg)](https://github.com/obstalabs/bulwark/actions/workflows/ci.yml)
![platform](https://img.shields.io/badge/platform-Linux%20%26%20macOS-blue)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)

```sh
# Run an agent, but deny it any read of your SSH keys.
brew install obstalabs/tap/bulwark
sudo bulwark install-root    # root-owned engine; prints the exact path to run (`<installed>`)
sudo <installed> run --protect ~/.ssh -- claude
#   the agent works normally; a read of a protected file -> Operation not permitted

# macOS note: sudo resets PATH, so on Homebrew/Apple Silicon use the full form,
# which also keeps the agent's own runtime (e.g. node) on PATH:
sudo env "PATH=$PATH" <installed> run --protect ~/.ssh -- claude
```

## Why an independent layer

<!-- WO-190@v1: name the tested strengths up front, each backed by a public doc. -->
Coding agents ship their own sandboxes. Each is configured, relaxed and enforced
by the same product whose agent it contains, and a team running several agents
gets one policy per vendor. Bulwark wraps any process tree from the outside and
lets the kernel enforce the answer:

- **Vendor-agnostic.** One policy for every agent, whatever language it is
  written in or whoever ships it.
- **Decided by inode.** Renames, symlinks and hard links reach the same verdict
  ([docs/containment-boundaries.md](docs/containment-boundaries.md)).
- **Crash-safe on Linux.** With `--hardened` there is no supervisor to kill, so
  nothing can widen what the agent can read ([docs/hardened-mode.md](docs/hardened-mode.md)).
- **Approval from your machine.** Consent travels off-band; the agent cannot
  answer its own prompt ([docs/offband-consent.md](docs/offband-consent.md)).
- **A receipt for every decision.** The file, the verdict and the process chain
  that asked ([docs/policy-receipts.md](docs/policy-receipts.md)).
- **Tested on real hosts.** The gate and the known escape routes are exercised
  on a Linux kernel ([docs/vm-evidence.md](docs/vm-evidence.md)) and on macOS
  hardware ([docs/macos-behavior-matrix.md](docs/macos-behavior-matrix.md)).

## What Bulwark is

It supervises a process tree, installs a fanotify `FAN_OPEN_PERM` mark, and
decides each open by the file's **inode**, not its path string. A protected inode
opened by the supervised tree is denied; the reader gets `EPERM`. Every decision
is logged with the process ancestry that caused it.

The point is that the boundary is an OS-mediated checkpoint, not a rule in a
prompt the agent can be talked past.

## What Bulwark is NOT

- **Not redaction.** It does not scrub or obfuscate secrets out of content. (That
  is [NeuroRouter](https://neurorouter.dev)'s job.) It stops the open from
  happening at all.
- **Not an authority/approval system.** It does not decide *who* may act. (That is
  Verdict's job.)
- **Not a network or routing gate.** It does not see or stop exfiltration over
  the wire. (That is [NeuroRouter](https://neurorouter.dev)'s job.)
- **Not protection for secrets already inside the allowed workspace.** Bulwark
  bounds what the tree can *reach*, not what it already holds.
- **Not protection against an unwrapped process.** Only the tree launched under
  Bulwark is gated; work the agent *delegates* to a separate daemon is not.
  An agent that calls `docker run` hands the read to `dockerd` (a different tree), so it
  is not gated; the standard rule applies — don't give a confined agent a root-equivalent
  socket. The full tested boundary is in
  [docs/containment-boundaries.md](docs/containment-boundaries.md).

One mechanism — gate the `open()` — with a few policies layered over it
(deny-list, allow-list, consent), and a separate crash-safe hardened floor.

## Philosophy

*Principiis obsta* — resist the beginning. A security boundary must not depend
on a prompt or a guess. Bulwark prevents the dangerous condition structurally
rather than detecting it after the fact: the kernel is the evidence source, not
the agent's self-report; the decision is deterministic, not probabilistic; the
identity is the inode, not a string a symlink can forge.

## Quick start

> Linux (fanotify) and macOS (Endpoint Security). The gate needs root —
> `CAP_SYS_ADMIN` for fanotify on Linux, root + Full Disk Access on macOS
> ([why, and how to set it up](docs/macos-permissions.md)). Prebuilt binaries:
> `brew install obstalabs/tap/bulwark` or the **[Releases page](https://github.com/obstalabs/bulwark/releases)**.

<!-- WO-240@v1: start with the mode that cannot break the agent. -->
Start by watching. `watch` enforces nothing: every open by the supervised tree is
allowed and recorded, the ones the policy would deny are flagged, and a report at
exit names what was read and what you would protect (Linux only for now).

```sh
cargo build --release

# Bulwark refuses to run as root from a build tree a non-root uid can rewrite,
# so install a root-owned copy first (`<installed>` = the path it prints):
sudo ./target/release/bulwark install-root

# See what the command reads. Nothing is denied.
sudo <installed> watch --protect ~/.ssh -- bash -c 'cat ~/.ssh/known_hosts'

# Re-print the report from the receipts file later.
sudo <installed> report /var/lib/bulwark/watch/<file>.jsonl
```

Then enforce:

```sh
# Receipts need a root-owned directory; /tmp and your home are refused.
sudo install -d -m 0755 /var/lib/bulwark/receipts

# Deny the supervised command any read of files under ~/.ssh, by inode.
sudo <installed> run \
  --protect ~/.ssh \
  --receipts /var/lib/bulwark/receipts/run.jsonl \
  -- bash -c 'cat ~/.ssh/id_ed25519'   # -> cat: Operation not permitted

# The receipts file belongs to root.
sudo <installed> audit /var/lib/bulwark/receipts/run.jsonl
```

A benign-named symlink to a protected file is still denied — the decision is by
inode, so the name cannot lie.

## Usage

```
bulwark run --protect <PATH> [--protect <PATH>...] [--receipts <FILE>] -- <CMD>...
```

- `--protect <PATH>` — protect a file or directory by inode. A directory is walked
  at launch (up to 64 levels and 200,000 entries); on Linux what lies beyond that,
  or is created there later, is covered too, on macOS it is not. Repeatable.
  With no `--protect`, policy file or `--profile`, the built-in default profile
  applies; `--deny-all` and `--hardened` take `--allow` instead.
- `--receipts <FILE>` — append one JSON-line receipt per decision. The file's
  directory and every directory above it must be root-owned and not writable by
  group or others (a sticky ancestor such as `/tmp` may sit higher up, never as
  the file's own directory). Otherwise nothing is run.
- everything after `--` is the supervised command.

Receipts are JSON lines. The `source` field identifies how the gate reached
the decision. Rust-written receipts use `"ts_ms":null` and `"clock_error":true`
when the clock read fails. A successful read omits `clock_error`.

```json
{"ts_ms":1717377600000,"pid":959596,"dev":43,"ino":192214,"decision":"deny","source":"static","path":"/tmp/guard/secret.env","ancestry":"cat(959596) <- bash(959591)","reason":"protected inode opened by supervised tree"}
```

## Architecture

```
bulwark run --protect <path> -- <cmd>
      │
      ├── resolve protected paths -> (dev, ino) set          [protect.rs]
      ├── fanotify_init + FAN_OPEN_PERM mark (before fork)    [gate.rs]
      ├── fork/exec <cmd>                                     [gate.rs]
      └── event loop:
            open() by tree  ──►  kernel pauses the open
                                  in supervised tree?             [cgroup.rs, proctree.rs]
                                  fstat(event fd) -> (dev, ino)   [gate.rs]
                                  inode protected?                [protect.rs]
                                    yes -> FAN_DENY (EPERM)
                                    no  -> FAN_ALLOW
                                  log decision + ancestry         [receipt.rs]
```

## Modes

- **Deny-list (default):** protect specific paths; everything else is allowed.
  With `--consent socket`, a protected open is held and an operator answers
  off-band (allow-once / allow-session / deny / deny-forever). On macOS the
  verdicts are asked once at startup instead. Without it, protected opens are
  denied.
  <!-- WO-145@v2: no single home is ever guessed for a policy entry. -->
  A policy entry (the default profile, a `Bulwark.toml` `[protected]` section,
  a launch profile's `protect`) is either an absolute path, protected exactly
  as written, or starts with `~/`, which means that path under **every** home
  directory on the host (`~/.ssh` protects every user's `.ssh` and root's).
  Any other relative entry is refused. `--protect` on the command line is
  expanded by your shell before Bulwark sees it.
- **Allow-list (`--deny-all`):** default-deny for CI/CD — the agent may read
  only `--allow` paths plus the runtime base set, every other read denied, no
  prompt. See `docs/ci-allowlist.md`.
- **Hardened (`--hardened`):** the allow-list enforced as a kernel-level
  Landlock floor instead of via the fanotify supervisor. Crash-safe — the
  restriction is in the kernel on the agent itself, so `SIGKILL`/crash cannot
  widen access. See `docs/hardened-mode.md`.

Not sure which mode fits, or wrapping an agent launcher so every run is confined?
See [docs/modes-and-wrapping.md](docs/modes-and-wrapping.md).

Tree membership is decided by control-group membership (Linux) or a process set
tracked from kernel fork/exec/exit events (macOS), recorded when each process is
created — the parent chain walked at read time is only a fallback. So a descendant that
deliberately orphans itself with a double-`fork()` is still attributed to the
tree and gated, rather than escaping by shedding its parent link. The tested
matrix is in [docs/containment-boundaries.md](docs/containment-boundaries.md).

## Remote usage with `bulwark ssh`

<!-- WO-332@v1: document when the client contacts its release host and how to opt out. -->
With the default `--deploy auto`, `bulwark ssh` may download the matching static
Linux gate from its own release when it prepares a streamed deploy and a
compatible local gate is unavailable. The same applies to `--deploy memfd` and
`--deploy shm`. The client announces the fetch on stderr before contacting the
release host, verifies the archive checksum, and downloads the local gate at
most once per run, with no cache. Set `BULWARK_GATE_BINARY` to a compatible local
gate or pass `--deploy never` to use an installed remote gate and avoid the
download.

## Agent-operated, but the clamp is a ratchet

Bulwark is built to be operated by an agent, not only a human: in a fleet, an
orchestrator dispatching a sub-agent onto a sensitive host clamps that sub-agent's
reach at dispatch. The restrainer is itself an agent — which is why Bulwark ships
an ANCC contract ([`docs/SKILL.md`](docs/SKILL.md)), so an orchestrator can read
its interface and apply the clamp programmatically.

Handing an agent the lever is only safe because the lever turns one way.
**Tightening** a clamp (adding `--protect`, narrowing an allowlist) is
agent-initiated and free. **Widening or removing** one routes through the off-band
consent path (`--consent socket`), where a human answers over a channel the
supervised tree cannot see or forge. *An agent can clamp; it cannot un-clamp.*
ANCC-compliance here is about who pulls the lever, not who gets restricted — and
a lever an agent may pull must be a ratchet.

## Integrity circuit-breaker

<!-- WO-328@v2: explain how concurrent supervisors and abandoned records affect taint. -->
Each supervised run records its generation, policy digest, and protected object
identities in the integrity state file. It holds a lock on its own record beside
that file while it runs, so healthy concurrent runs can share the state. An
abandoned record after a SIGKILL, crash, OOM, or power loss taints the next run.
Unverifiable run records also taint the state. If the records directory cannot
be checked, the launch is refused. A protected path that changes inode identity
or a policy file that changes for the same project can also trigger taint.
<!-- WO-341@v1: say what the baseline keeps and what about a chosen state path is not checked. -->
The identities are kept by path, so a run on other files does not drop them.
<!-- WO-341@v1: name the limit, what happens at it, and what clears the list. -->
Up to 65536 paths are remembered between runs. At the limit, remembered paths are
still compared and renewed, but new ones are not remembered: each start says on
stderr how many, and a swap of those files between runs is not noticed.
`bulwark reset` clears the list; a reset while a run is live may leave that run's
paths out of it.
Bulwark does not check the folder of a `--state` path you choose yourself: keep it
where other users cannot write.

A tainted run denies protected reads by default and, in socket mode, bypasses the
allow-session cache so every protected open is decided fresh — no pre-taint grant
survives (on macOS the verdicts are asked fresh at startup, and a session grant
given then applies for that run). The taint is sticky and persists across restarts until an operator
reviews the audit receipt (`source: "integrity"`) and acknowledges it:

<!-- WO-341@v1: reset also forgets the remembered files. -->
```sh
bulwark reset   # acknowledges taint, clears remembered files, removes abandoned run records
```

This bounds the blast radius *after* an unclean recovery. It does not change the
held-read fail-open behaviour at the instant of a hard kill — that is what
`--hardened` is for.

## Security review

Before the enforcement was opened publicly it went through repeated adversarial
review — attacking the gate, fixing what was found, then attacking the fixes —
until two consecutive rounds found nothing a supervised agent could reach. That
pass surfaced around a dozen-and-a-half issues, including a few that the first
round of fixes introduced; each is closed with a regression test that fails on
the pre-fix code and passes on the fixed code, verified on real hardware (Linux
kernel 6.12, macOS 26). The boundaries Bulwark does **not** cross are documented
as plainly as the ones it does — see **Known limitations** below and
[docs/containment-boundaries.md](docs/containment-boundaries.md).

## Known limitations

- **Reads, not consequences.** Bulwark gates file opens; it does not stop use of
  data already read, environment-variable credentials, or network exfiltration.
  Pair it with an egress control.
- **The supervised tree is reaped on supervisor death (Linux).** macOS has no such
  watcher ([docs/macos.md](docs/macos.md)). If `bulwark run` is
  `SIGKILL`ed or crashes, a watcher process kills the run's cgroup (`cgroup.kill`,
  or a `cgroup.freeze` + per-process `SIGKILL` sweep where `cgroup.kill` is
  absent) so the agent cannot outlive the gate; in the native mode Bulwark
  refuses to start on a host that cannot do this. The `--hardened` (Landlock) mode
  is crash-safe with no supervisor at all.
- Allow-list/hardened modes allow a runtime base set (`bulwark base-set`) so the
  agent can execute — a deliberate, inspectable trade-off.
- **Daemon-delegated reads are outside the tree.** Bulwark governs the process tree it
  launched. Work the agent hands to a separate daemon — e.g. `docker run`, which
  delegates to `dockerd` — happens in a different tree and is not gated; this is the
  standard root-equivalent-socket boundary, not a Bulwark-specific gap. The agent's own
  attempt to escape into a new mount namespace *is* blocked under `--hardened`. Full
  tested matrix: [docs/containment-boundaries.md](docs/containment-boundaries.md).
- macOS support requires a signed Endpoint Security edge and **Full Disk Access** for
  the launching terminal (without it the gate cannot start). Why that's needed, how
  the gate is wired, and the common setup errors are in
  [docs/macos-permissions.md](docs/macos-permissions.md); see also
  [docs/macos.md](docs/macos.md).
- **Deny-list mode refuses any in-tree directory clone.** A `clonefile`/`copyfile`
  of a directory copies every child without opening it, so per-inode checks would
  never run; the macOS gate refuses the clone outright, so `cp -cR` of an
  unprotected tree under a supervised agent fails with a receipt.
- The gate requires root (`CAP_SYS_ADMIN` for fanotify; Endpoint Security privilege
  on macOS). `--hardened` (Linux, Landlock) can be launched without it.
- **No native Windows.** Bulwark runs inside a Linux guest on a Windows host (a Hyper-V VM first, a dedicated WSL2 distribution as a convenience profile); an agent started natively on Windows is not gated. See [docs/windows.md](docs/windows.md).

## Roadmap

<!-- WO-190@v1: no paid tier or fleet control plane is planned; only research items remain. -->
- Windows: no native gate. One would be a signed kernel driver with Microsoft's signing program behind it, which is research, not a port; what to do on a Windows machine today is in [docs/windows.md](docs/windows.md).
- Linux BPF LSM enforcement core (deny decisions held in the kernel, so they survive
  the gate process dying) — under research.

## License & positioning

<!-- WO-190@v1: Bulwark is open source end to end. -->
<!-- WO-193@v1: no paid service is offered, matching obstalabs.dev/bulwark. -->
**Open source, end to end.**

**Bulwark** is licensed **AGPL-3.0-or-later** (see [LICENSE](LICENSE)):

- the read gate (`bulwark run --protect`)
- local off-band consent (`--consent socket`)
- the CI allowlist (`--deny-all`)
- the crash-safe Landlock floor (`--hardened`)
- the peer `bulwark ssh` mechanism, when you own both ends

You can read exactly what the gate does and how it decides; the security
boundary is inspectable by design. No functionality is gated by a license check.

Copyright © 2026 Obsta Labs.
