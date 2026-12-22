# WO-5 — Policy + receipts: evidence

<!-- WO-316: describe the wire fields and attribute each source value to its platform writer. -->
## Receipt format

Receipts are newline-delimited JSON. Decision records describe the activity
seen by the gate or an integrity incident reported by its supervisor. Rust
writers also emit metadata records for delivery accounting and dispatch.

### Linux fields

| Field | Meaning |
|---|---|
| `ts_ms` | Wall-clock milliseconds since the Unix epoch. Null on a clock error. |
| `clock_error` | Present with value `true` when the timestamp cannot be read as a duration since the epoch. Omitted on success. |
| `pid` | PID of the opener or, for a taint record, the supervisor. |
| `dev`, `ino` | Device and inode of the opened object. Both are zero when the inode is unavailable or the record describes a taint. |
| `decision` | `allow` or `deny` as accepted by the kernel for an open, or null when both response writes failed. A taint record uses `deny`. |
| `source` | Decision attribution from the Linux source table. |
| `path` | Observed path, `?` if the open cannot be identified, or empty for a taint. |
| `ancestry` | Rendered process chain, empty for a taint. |
| `reason` | Human-readable decision or incident detail. |
| `would_deny` | Present with value `true` when the watch policy would deny the open under `run`. |
| `ancestry_truncated` | Present with value `true` when the ancestry walk reached its depth cap with another parent left to visit. |
| `path_lossy` | Present with value `true` when invalid UTF-8 in the observed path was replaced. |
| `path_unlinked` | Present with value `true` when the kernel's observed path ends with ` (deleted)`, which remains in `path`. |
| `kind` | Metadata discriminator. `summary` records delivery accounting and `hivebus_dispatch` records a key handoff. Decision records omit it. |
| `file`, `stderr` | Summary counters for each sink: `state`, `submitted`, `written`, and `dropped`. |
| `host` | Remote engine's `uname` nodename on SSH file-decision receipts and the closing summary. |
| `run_id` | 32 lowercase hexadecimal digits identifying the SSH run and its remote JSONL file. Included on decisions and the closing summary. |
| `engine_unverified` | Summary marker present with value `true` when engine verification was waived. |
| `target`, `worker_pub_fingerprint`, `architect_pub_fingerprint`, `worker_uid` | Dispatch target, public-key fingerprints and dropped worker UID. Unavailable fingerprints and UID are null. |

### Linux sources

| Source | Meaning | Writer |
|---|---|---|
| `""` | In-tree open of an unprotected object in deny-list mode. | `src/gate.rs` (`decide_denylist`) |
| `allowlist` | The allow-list policy permitted the open or denied it by default. | `src/gate.rs` (`decide`) |
| `cache` | Consent came from a stored verdict or grant. | `src/gate.rs` (`answer_deferred`), using `src/consent.rs` and `src/remote.rs` |
| `channel-error` | A consent channel failure denied the open. A consent wait interrupted by shutdown is recorded as `channel-error` and still denies. | `src/gate.rs` (`answer_deferred`), using `src/socket.rs` |
| `fstat-fail` | The in-tree open was denied because its event descriptor could not be statted. | `src/gate.rs` (`decide`) |
| `integrity` | The Linux run is tainted, for example after an unclean restart or a change to policy or protected object identity. Protected reads require fresh consent. | `src/main.rs` (`cmd_run`) |
| `malformed-verdict` | The socket supplied an invalid verdict and the open was denied. | `src/gate.rs` (`answer_deferred`), using `src/socket.rs` |
| `operator` | A fresh operator verdict decided the open. | `src/gate.rs` (`answer_deferred`), using `src/socket.rs` |
| `response-fail` | Both fanotify response writes failed. The decision is null and the reason carries the intended verdict and its source. | `src/gate.rs` (`respond_and_record`, `answer_deferred`) |
| `shutdown` | The gate denied the open while draining during shutdown. | `src/gate.rs` (`drain_and_deny`, `decide_denylist`) |
| `static` | The gate denied without prompting, including when the consent worker was unavailable or its queue was full. | `src/gate.rs` (`decide_denylist`, `answer_deferred`), using `src/consent.rs` for static consent |
| `timeout` | The consent wait or queue budget expired, so the gate denied. The worker also uses this label when it drains queued requests on shutdown or channel close, and the remote provider uses it when it has no grant. | `src/gate.rs` (`consent_thread`, `answer_deferred`), using `src/socket.rs` or `src/remote.rs` |
| `watch` | Shadow policy evaluation requested an allow and marked opens that `run` would deny. | `src/gate.rs` (`decide`) |

If a fanotify allow write fails and the deny retry succeeds, the receipt keeps
the original source and records the delivered denial. Consent labels are
mapped to these values by `Source::receipt_source` in `src/consent.rs`.

<!-- WO-316: account for the shared supervisor taint receipt as well as an ES edge crash. -->
### macOS fields

| Field | Meaning |
|---|---|
| `ts_ms` | Wall-clock milliseconds since the Unix epoch. A Rust-written record can use null on a clock error. |
| `clock_error` | Rust-written records include this with value `true` on a clock error and omit it on success. |
| `host` | Host label emitted by the Swift Endpoint Security gate. |
| `pid` | PID of the requesting process or, for an ES crash record, the supervised child. A taint record uses the supervisor PID. |
| `dev`, `ino` | Device and inode of the event object. Both are zero for an ES crash or taint record. |
| `decision` | `allow` or `deny`. On a kernel response error, the Swift gate records the intended answer. The supervisor records an ES crash or taint as `deny`. |
| `source` | Decision attribution from the macOS source table. |
| `path`, `ancestry` | Observed path and rendered process chain. Both are empty for an ES crash or taint record. |
| `reason` | Human-readable decision or incident detail. |
| `kind` | Rust metadata discriminator. `summary` records delivery accounting and `hivebus_dispatch` records a key handoff. Decision records omit it. |
| `file`, `stderr` | Rust summary counters for each sink: `state`, `submitted`, `written`, and `dropped`. |
| `engine_unverified` | Rust summary marker present with value `true` when engine verification was waived. |
| `target`, `worker_pub_fingerprint`, `architect_pub_fingerprint`, `worker_uid` | Rust dispatch target, public-key fingerprints and dropped worker UID. Unavailable fingerprints and UID are null. |

<!-- WO-316: attribute the two macOS integrity events to their individual writers. -->
### macOS sources

The Rust writers can only emit sources declared in `src/receipt/source.rs`, and
a test holds both source tables to that list. The Swift gate writes its own
receipts, so its labels are listed there by hand. A test holds a copy of every
line in `es_gate.swift` that contains the word `source` and fails when one
changes, so that a person reviews the list and this table. It does not understand
Swift, and it does not see a label set on a line without that word.
`bulwark audit` shows any label it does not know exactly as recorded.

| Source | Meaning | Writer |
|---|---|---|
| `""` | In-tree access to an unprotected object in deny-list mode. | `macos-es-proof/es_gate.swift` (`decideFile`, `AUTH_EXCHANGEDATA`) |
| `allowlist` | Allow-list decision, including directory traversal allows, default denials and directory clone denials. | `macos-es-proof/es_gate.swift` (`decideFile` and vnode-copy handlers) |
| `cache` | A session grant allowed access to the protected inode. | `macos-es-proof/es_gate.swift` (`decideFile`) |
| `edge-error` | The ES gate failed to deliver a kernel response, or denied protected access because it could not establish ancestry. | `macos-es-proof/es_gate.swift` (`AUTH_OPEN`, `respondAuthResult`, `decideFile`) |
| `integrity` | The supervisor detected an abnormal Endpoint Security edge exit and failed the run, or recorded an integrity taint after an unclean restart or a change to policy or protected object identity. | `src/gate_macos.rs` (`record_edge_death`) for edge exit, `src/main.rs` (`cmd_run`) for taint |
| `operator` | A one-time operator grant allowed access to the protected inode. | `macos-es-proof/es_gate.swift` (`decideFile`) |
| `outside-tree` | The gate allowed access for a process classified outside the supervised tree. | `macos-es-proof/es_gate.swift` (`decideFile`, `AUTH_EXCHANGEDATA`) |
| `static` | Deny-list mode denied in-tree access without a matching grant, protected overwrites or exchanges, or directory clones. | `macos-es-proof/es_gate.swift` (`decideFile` and vnode-copy handlers) |

## Original policy rollout

**Target:** Debian 13 arm64, kernel 6.12.74. **Date:** 2026-06-03.

## Verification gates

- `cargo fmt --check` — clean
- `cargo clippy --all-targets -- -D warnings` — clean
- `cargo test` — **25 unit + 5 CLI tests pass**
- `cargo test --test gate_integration -- --ignored` under sudo — **6/6 pass**
  (WO-3 gate regression check after the `gate::run` signature change)

## What shipped

- **`Bulwark.toml` schema** (`serde` + `toml`): `[workspace] allow`, `[protected]
  prompt`, `[default] outside_workspace`, `[default] on_timeout`.
- **Default profile**: `~/.ssh ~/.aws ~/.gnupg ~/.kube ~/.config/gcloud
  ~/Documents ~/Desktop ~/Downloads ~/.* **/.env **/*secret* **/*credential*
  **/*token*`; workspace allow empty (opt-in boundary). Built-in `dev` profile
  adds `~/dev/** /tmp/**`.
- **Deterministic glob matcher** (`*`, `?`, `**`, `**/`, `~/` expansion) — no
  regex dependency; `**/` correctly matches zero or more segments.
- **CLI**: `bulwark run --profile <name> | --policy <file>`; `bulwark allow
  <glob>` / `bulwark deny <glob>` mutate the policy; `bulwark audit <receipts>`
  renders the log; `bulwark check <path>` reports the policy decision.
<!-- WO-240@v1: document the one additive receipt field shadow mode writes. -->
- **`bulwark watch`** (Linux) requests `allow` for every open and normally writes `"source":"watch"`.
  An open the selected policy would deny under `run` adds
  `"would_deny":true`; the field is absent on every other receipt. `bulwark report
  <receipts>` summarises any receipts file (opens, distinct files, would-deny paths,
  credential-store paths, most opened files, suggested `--protect` set).

## Live demo

```
$ bulwark check ~/.ssh/id_ed25519 --profile default
  policy:     protected
  MVP effect: read DENIED (prompt deferred to WO-8)

$ bulwark check ~/dev/proj/main.rs --profile dev
  policy:     allow (workspace)
  MVP effect: read allowed

$ bulwark deny '~/vault/**' --policy ./Bulwark.toml
protected ~/vault/** (written to ./Bulwark.toml)

$ bulwark audit r.jsonl
TS(ms)          PID      DECISION  PATH                  ANCESTRY
1780467195385   1034800  allow     /tmp/ademo/ok.txt     cat(1034800) <- bash <- bulwark <- ...
1780467195385   1034799  deny      /tmp/ademo/secret.env cat(1034799) <- bulwark <- ...

1 allow, 1 deny, 0 unparsed
```

## What `~` means in a protect entry

<!-- WO-145@v2: until 0.9.2, `~` came from $HOME, which under plain sudo on Linux is /root. -->
A protect entry in the default profile, a `[protected]` section or a launch
profile's `protect` list is one of two things. An **absolute** path is
protected exactly as written. An entry starting with **`~/`** means that path
under **every** home directory on the host: root's home, every directory under
`/home` (`/Users` on macOS, minus `Shared`), and the home of every `/etc/passwd`
account with uid 0 or uid 1000 and up that exists, canonicalized and
deduplicated. `~/.ssh` therefore protects every user's `.ssh` and root's, never
one guessed home. Anything else (a bare relative path such as `secrets/`) is
refused before the run starts. The run prints the rule once when a `~/` entry
is in play. The expansion refuses, rather than truncates, past
`MAX_PROTECT_HOMES` (4096) homes. `--protect` on the command line is not a
policy entry: your shell expands its `~` before Bulwark sees it.

<!-- WO-145@v3 (G1/G3): `~/` can still miss a non-enumerated home, or hit a broken one. -->
Two consequences follow when `~/` entries are in play. **G1** — when the run
will execute the agent as a known non-root uid (the `SUDO_UID` default drop,
an explicit `--worker-uid`, or an unprivileged launcher's own uid), Bulwark
requires at least one enumerated home to be *owned* by that uid (a uid owning
ANY listed home counts; its real home may be elsewhere, which without an
NSS/LDAP lookup Bulwark cannot know). If none is, the run refuses before
anything starts, naming the uid and pointing at absolute `--protect` paths —
this is what catches an account served by LDAP/AD/SSSD, or a home outside
`/home`/`/Users`, whose own `~/.ssh` the expansion would otherwise miss. The
check applies uniformly to every explicit non-root `--worker-uid`: there is no
anonymous-worker exemption. **G3** — a non-ENOENT stat failure on an expanded
protect path still refuses the run (fail closed, WO-131), and the refusal names
the home the path was expanded from and, when that home is owned by a
*different* uid, says so. **Allow** — a `~/` workspace allow entry is not
expanded across homes (that would widen a grant); it grants nothing and asks
for an absolute path. Bulwark stats only the expanded protect paths: it never
reads a directory listing *inside* a home, so it does not deliberately trigger
an automount.

## How `check` decides a protected path

<!-- WO-198@v1: check runs the decision-rule contract the gates are moving onto. -->
`bulwark check` decides protection with the same rule contract the gates are
moving onto. Each protect entry protects both the file or directory that exists
when the policy is read (it follows that object through renames) and the
**location** it names (whatever sits there later: a replaced file, a file
created afterwards, a file renamed into it). An entry that does not exist yet
is protected from its nearest existing parent, so it is covered the moment it
appears, including everything below it if it appears as a directory.

- Name matching in protect entries ignores ASCII case (`**/.env` also covers
  `.ENV`); a pattern that matches a directory name (`~/.*`) covers that name,
  not the directory's contents, unless the entry ends in `/**`.
- Entries must be absolute, start with `~/` or start with `**/`. A component may
  hold at most two `*`; an entry at most two wildcard components, two `**`
  components and 16
  components below its anchor; `{a,b}` alternatives are allowed. An entry
  outside these limits, a bare relative entry, `..`, or a non-ASCII name in a
  protect entry is refused by name and nothing is checked.
- A protected file entry stays protected through a hard link made elsewhere:
  the link reaches the same inode. For a directory entry, `check` does not yet
  report a hard link made outside the directory to a file inside it as
  protected (WO-254).
- `check` resolves symlinks and relative paths first, like a real open, and reports the entry that
  decided and its precedence step, for example
  `rule: **/.env (step 3)` (`"rule"` and `"step"` in `--format json`).

## MVP semantics (operator-narrowed)

`default.outside_workspace=prompt` and `default.on_timeout=deny` are stored
canonically, but the Linux MVP has no interactive prompt (deferred to WO-8), so
a `prompt` outcome resolves to **deny** (fail-safe) at the gate and `check`
states this explicitly. The running gate still resolves concrete protected
paths to inodes at launch and does not yet match wildcard entries at decision
time; moving the Linux and macOS gates onto the rule contract that `check`
uses is the next step.

## Acceptance mapping

| # | Requirement | Evidence |
|---|---|---|
| 1 | Bulwark.toml schema | `policy.rs`; round-trip test |
| 2 | Default profile ships | `Policy::default_profile`; demo above |
| 3 | Receipt schema (time, pid_tree, path, decision, reason) | `receipt.rs`; audit demo |
| 4 | `allow`/`deny` mutate policy | `policy_cli.rs`; demo |
| 5 | `audit` renders log | `audit.rs`; demo |
| 6 | `run --profile`/`--policy` select policy | `main.rs cmd_run`/`load_policy` |
| 7 | Tests: glob, default-deny outside, timeout=deny, receipt round-trip | 25 unit + 5 CLI tests |
