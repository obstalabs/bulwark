# macOS Quickstart

Bulwark's macOS gate uses a root-launched, signed Endpoint Security edge. No
system extension is installed; recovery is `sudo pkill bulwark_es_gate`.

**macOS docs map** — start here, then go deeper as needed:

- This page — quickstart, build/run, crash posture, consent divergence.
- **[Permissions & troubleshooting](macos-permissions.md)** — why Full Disk Access is
  required, how the gate is wired, and the common setup errors (`es_new_client failed:
  4`, etc.). Read this first if anything doesn't work.
- **[Running under sudo](macos-sudo.md)** — why root is needed and **why not to make it
  passwordless**: the agent drops to the invoking user by default, but
  `--allow-root` and setuid-root re-escalation still leave a root path.
- **[Behavior matrix](macos-behavior-matrix.md)** — what is/isn't supported on macOS
  vs Linux at a glance.

## macOS 27 status

<!-- WO-127: state the 0.9.0 fail-open and the 0.9.1 fix plainly. -->
**0.9.0 is affected on macOS 27; fixed in 0.9.1.** On macOS 27.0.1 the 0.9.0
Endpoint Security edge crashed on the very first open every supervised process
makes at startup (`/dev/dtracehelper`, a devfs node whose device number is
negative on this release). The edge converted that number in a way that trapped,
the client died, and the kernel treated the absent client as *allow* for every
later read, including the protected files. No receipt was written, and when the
agent had already finished, the supervisor reported a normal run. The headline
promise did not hold on that OS.

0.9.1 fixes the conversion so no kernel value can crash the handler, flushes the
receipt log before the edge exits, and makes the supervisor exit non-zero with an
audit record whenever the edge dies abnormally, even after the agent finished.
The seal harness (`verify-gate.sh`) now covers a directly exec'd `cat`, `bash -c`
and a sleep-then-exec shape against a user-owned file under `/private/tmp`,
repeated. Until you are on 0.9.1, do not rely on the macOS gate on macOS 27.

Two behaviours of the fixed edge are worth knowing. If the edge cannot deliver a
deny to the kernel, it records an `edge-error` receipt marked "intended deny" and
exits with code 70; the kernel may still allow that one pending open after the
edge is gone, so a few bytes can be read before the supervisor kills the agent,
and the run fails loudly rather than reporting success. In deny-list mode, while
a run is active, a process outside the run whose ancestry cannot be read (for
example a backup tool that is exiting) is also denied the protected file; this is
deliberate fail-closed behaviour, not a bug.

Known gap, not yet fixed: the default-deny allow-list mode (`--deny-all --allow`)
still treats a process whose ancestry cannot be read as outside the supervised
tree, so such a process is not held to the allow-list. Deny-list mode (the
default, `--protect`) does not have this gap.

## Startup ordering

The command never runs before the kernel gate is live. The order is fixed:
the command is forked **stopped**; the edge creates its Endpoint Security
client; the edge mutes its own process; the edge **subscribes**; only then does
it write its ready marker; the supervisor sees the marker and resumes the
command. Readiness means *subscribed*: a marker on disk is the edge's statement
that `AUTH_OPEN` events for the supervised tree are already being decided. If
any step fails (no client, the self-mute fails, the subscription fails, the
marker cannot be written) the edge exits without a marker, the supervisor
refuses the run, and the stopped command is killed without ever executing.
In 0.10.0 and earlier the marker was written before the subscription, so a
command's first opens could run ungated.

## Crash posture (honest limitation)

The macOS gate is **not crash-safe** the way Linux `--hardened` mode is. On Linux,
`--hardened` installs a Landlock LSM floor that the kernel enforces on the agent
process itself — if the supervisor dies, the restriction remains. **macOS has no
Landlock analog.** If the Endpoint Security edge dies (crash, kill, panic), the
kernel releases its `AUTH_OPEN` subscription and, for a brief window before the
supervisor acts, opens by the agent are **allowed** (the kernel
default-allows when no ES client is subscribed). The supervisor watches the edge
and, when it sees the edge exit, SIGKILLs **only the main agent process**. Its
descendants are not killed and can keep running ungated.

**What is closed: the agent cannot trigger this itself.** By default a would-be-root
agent is dropped to the invoking user (see below), and an unprivileged agent
**cannot** `SIGKILL` the root edge — so it cannot open the fail-open window on its
own. Verified on macOS 26: an unprivileged supervised agent's `kill -9` of the edge
returns `Operation not permitted`, and the protected read stays denied. The residual
is an **external** root process killing the edge, which is outside the agent's reach
(a host with a hostile root process is already compromised by any measure). Keep the
agent unprivileged (the default; `--allow-root` opts out) so this stays closed, and
prefer an unattended/CI agent that does not need root at all.

This gap is inherent to the ES interface — there is no kernel-enforced macOS floor
today — and is documented rather than hidden.

<!-- WO-302@v1: the read floor refuses loader variables in the launch environment. -->
The read floor in development (not yet reachable from the CLI) refuses to start when
the environment the agent would start with contains a `DYLD_` variable, because dyld would
load that code into the launch before the floor applies; unset the variable and run again.

**Two further macOS residuals, stated plainly:**

- **The privilege drop is not irreversible on macOS.** On Linux the drop sets
  `no_new_privs`, so a dropped agent cannot regain root by `exec`ing a setuid-root
  binary. macOS has no equivalent primitive, so a dropped agent that execs a
  setuid-root binary *can* regain root — and a re-rooted agent could then `SIGKILL`
  the edge (re-opening the window above). The mitigations that still hold: the agent
  runs unprivileged for its own opens, and the ES membership set lives in the gate's
  memory (not an agent-writable filesystem), so a re-rooted agent cannot rewrite tree
  membership the way a Linux root agent can rewrite its cgroup. For an untrusted macOS
  agent, do not place setuid-root binaries on its path.
- **Consent is collected before the agent exists on macOS.** All socket verdicts are
  gathered at startup, before the supervised process is created, so no member of the
  tree is running while the socket is being answered.

## Build the CLI and ES edge

```sh
cargo build
cd macos-es-proof
./build-gate-bundle.sh
export BULWARK_MACOS_ES_GATE="$PWD/bulwark_es_gate.app/Contents/MacOS/bulwark_es_gate"
```

The edge bundle must carry `com.apple.developer.endpoint-security.client`, be
signed, notarized, stapled, and launched from a terminal with Full Disk Access.

A self-built pair is for development. `bulwark install-root` refuses a gate that the
release team did not sign, and by default a root `run` or `launch` refuses a CLI or
gate that a non-root user can replace. For the privileged runs below, use the
released package.

<!-- WO-276: explain which destination permissions the checks cover and where trust begins. -->
`bulwark install-root` and the root-path refusal check for root ownership, group
or other write mode bits on files and directories, and macOS ACL write grants to
non-root principals. Symlink checks include the containing directory. The
Homebrew source is the trust root for the installed engine.

<!-- WO-275@v1: document the signature required for a root install. -->
<!-- WO-275: explain which identity is checked and what happens on rejection. -->
When installing a gate bundle, `bulwark install-root` checks the installed copy's
ownership and modes, then strictly verifies its signature against Apple signing
team `NX2ATXN74T` and bundle identifier `dev.obstalabs.bulwark.es-gate`. If signature
verification fails, it removes the installed bundle and reports the error.

<!-- WO-284: document the startup signature check and the ownership waiver's scope. -->
Not in 0.12.0 (there only `bulwark install-root` verifies the gate): from the next
release, before starting the gate, `bulwark run` and `bulwark launch` apply the same strict
signature check to the app bundle containing the resolved gate executable.
`--allow-user-writable-engine` waives only the ownership and writability checks.
There is no switch that relaxes the signature requirement: a gate you build and
sign with your own Developer ID, or sign ad hoc, is refused with codesign's
reason. This also applies to the hardware-seal scripts, which start the gate through
`bulwark run`; a modified gate has to be signed by the release team before it can
run under Bulwark. The check
adds about 150 ms to each start (measured on an Apple Silicon Mac: 197 ms per run
without it, 347 ms with it), small next to an agent session.

<!-- WO-289@v2: the signature check is point-in-time under the ownership waiver. -->
With `--allow-user-writable-engine`, the signature check is point-in-time.
Anyone with write access to the gate bundle's directories can replace the executable
between the check and the gate's start, so the gate that runs need not be the one
that was verified.
Use this waiver only for development harnesses and keep it disabled for protected runs.

<!-- WO-140@v1: make hardware-seal evidence a release requirement, not an optional ritual. -->
A macOS release is publishable only when both hardware-seal receipts identify the
exact Bulwark binary, source commit, and signed gate used, and the shared upload
step refuses missing or mismatched evidence. A change matching
[`scripts/boundary-paths.txt`](../scripts/boundary-paths.txt) also needs the exact
commit-body line `Seal-required: acknowledged`. Any defect observed in use must
produce a reproduction and a permanent automated or seal check; when it crossed
the enforcement boundary, add its path to that list if it was missing.

<!-- WO-296: give release operators the command for producing both receipts. -->
The `seal` phase of `macos-es-proof/package-release.sh` writes `seal/run-seals.sh`
in the staging directory and prints the command to run it. Run that command and
confirm that both receipts report `SEALED` before repacking. If upload refuses
missing or mismatched seal evidence, it prints the same command.

<!-- WO-174@v1: state the release binding provided for every Darwin artifact. -->
The arm64 tarball and arm64 `.pkg` carry the exact Developer-ID-signed Bulwark
binary hash named by both hardware-seal receipts; upload rechecks the binary in
each artifact. The x86_64 tarball and `.pkg` are built from the same tag commit
and signed with the same identity, but are not hardware-sealed; their binding is
to that tag commit only.

## Install the released package for privileged runs

```sh
brew install obstalabs/tap/bulwark
sudo "$(command -v bulwark)" install-root
```

`install-root` prints the path used below as `<installed>` (by default
`/usr/local/libexec/bulwark/<version>/bulwark`); if it says that version already
exists, that path is the one to use. The release tarball works the same way: run
`sudo ./bulwark install-root` in the unpacked directory. The `.pkg` carries only the
CLI, not the gate bundle, so it is not enough on its own.

## Preflight

```sh
sudo <installed> doctor
sudo <installed> doctor --format json
```

`<installed>` is a root-owned copy of the CLI, so these are `bulwark doctor` and
`bulwark doctor --format json`; the runs and `bulwark audit` below use the same copy.

`doctor` fails when the OS, root privilege, ES edge path, executable bit, or ES
entitlement is missing. Full Disk Access is reported as an advisory because macOS
only proves it when `es_new_client` starts.

## Static deny-list run

Receipts need a root-owned directory.
<!-- WO-325: document the trusted default for audited root launches. -->
When run as root with `audit = true` and no `--receipts`, `bulwark launch` writes to `/private/var/lib/bulwark/watch/launch-<timestamp-ms>-<pid>.jsonl`.

```sh
sudo install -d -m 0755 /private/var/bulwark/receipts

sudo <installed> run \
  --protect "$HOME/.ssh" \
  --receipts /private/var/bulwark/receipts/run.jsonl \
  -- /bin/bash -c 'cat "$HOME/.ssh/id_ed25519"'
```

The supervised read is denied and a receipt is appended. An unsupervised process
reading the same file is unaffected because Bulwark only governs the tree it
launches (except a process whose ancestry cannot be read, or is more than 16
parents deep, which is denied while the run is active).

```sh
sudo <installed> audit /private/var/bulwark/receipts/run.jsonl
sudo <installed> audit /private/var/bulwark/receipts/run.jsonl --format json
```

## Consent (platform divergence)

<!-- WO-307: record the macOS runtime socket path and resolve the Homebrew binary before sudo. -->
The macOS root default consent socket path is `/private/var/bulwark/consent.sock`.
For a Homebrew install, invoke the client with
`sudo "$(command -v bulwark)" consent --verdict <verdict>`.

bulwark's consent model differs by platform, by design. **This divergence is
intentional and is documented here rather than hidden.**

| | Linux (fanotify) | macOS (Endpoint Security) |
|---|---|---|
| Default (`--consent static`) | Protected inodes deny by default, no prompt. | **Same** — protected inodes deny by default, no prompt. (Proven on real hardware.) |
| Live socket consent (`--consent socket`) | **Supported** — a running supervisor binds a Unix socket; you answer from another terminal with `bulwark consent --verdict <v>` while the agent runs. | **Supported, at startup** — the same socket and `bulwark consent --verdict <v>`, asked once for each file and directory the protected paths resolve to, before the agent runs; never mid-run. |
| Operator allow grants (`allow-once` / `allow-session`) | A live operator (or the session cache) can grant an allow for a protected inode mid-run. | **At startup only.** `allow-once` is used up by the first open, clone or copy of that file (a grant on a directory covers the directory itself, not the files in it); `allow-session` lets every open, clone or copy of that file by the supervised tree pass. Exchanging its data with another file, or copying onto it, is denied whatever was granted. Anything not granted then stays denied for the whole run. An approval covers opening and copying a file, never cloning or copying a whole directory, and an attempt that is refused can still use up `allow-once`. |

**Why macOS asks at startup and not mid-run:** an Endpoint Security `AUTH_OPEN`
handler must answer the kernel within a hard deadline or the kernel kills the
client (and stalls every watched open until it dies). A live "wait for a human"
prompt cannot satisfy that deadline. The macOS gate therefore collects your
verdicts first, hands them to the edge, and answers each open from memory.

```sh
sudo <installed> run --consent socket --protect <file> -- <agent>
# in a second terminal, once for each protected file and directory:
sudo <installed> consent --verdict allow-session
```

It needs root, the signed gate and Full Disk Access, as above. The default-deny
`--deny-all --allow` allow-list mode (below) takes no consent. The verdict
vocabulary (`allow-once`, `allow-session`, `deny`, `deny-forever`) is shared across
platforms.

## Default-deny allow-list run

```sh
mkdir -p /tmp/bulwark-allowed /tmp/bulwark-denied
echo ok >/tmp/bulwark-allowed/readme.txt
echo no >/tmp/bulwark-denied/secret.txt

sudo <installed> run \
  --deny-all \
  --allow '/tmp/bulwark-allowed/**' \
  -- /bin/bash -c 'cat /tmp/bulwark-allowed/readme.txt; cat /tmp/bulwark-denied/secret.txt'
```

Only the grant plus the printed macOS runtime base set are readable:

```sh
bulwark base-set
```

<!-- WO-137@v1: symlinks are not followed by the grant snapshot; hardlinks are inode grants. -->
Symlinks inside a grant are not followed: a link to a file outside the granted
folder does not make that file readable (grant the target's real path instead),
and a grant whose own path ends in a symlink grants nothing.
A grant is a set of inodes taken at launch, so a hardlink of a granted file is
readable under any name, a foreign file hardlinked into the grant *after* launch
is denied, and a foreign hardlink already placed inside the grant *before* launch
is snapshotted and allowed: inode identity cannot tell it from a legitimately
multi-linked file (tracked as WO-138).
