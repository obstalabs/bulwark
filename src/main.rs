//! Bulwark — kernel-boundary file-read gate for AI agent process trees.
//!
//! Linux fanotify MVP. `main` stays thin and delegates to the internal modules.

// WO-173@v2: the crate-level allowance is gone; gates are per item.
// The Linux gate exercises the full fanotify/Landlock/socket surface. Other
// platforms compile the portable support code progressively as their gate
// backends land, so each Linux-only item carries its own `allow(dead_code)` gate.

// WO-155@v1: the `fault-injection` feature exists for DEBUG-only tests (it lets
// a test disable a reaping layer). It must never compile into a release binary —
// a stray environment variable there would turn the reaping layers off. This
// makes `cargo build --release --all-features` fail on purpose.
#[cfg(all(feature = "fault-injection", not(debug_assertions)))]
compile_error!("the `fault-injection` feature is debug-only; do not enable it in a release build");

// WO-15@v1: expose the default-deny allow-list policy surface.
mod allowlist;
// WO-5@v1: expose decision receipt rendering for policy commands.
mod audit;
// WO-8@v1: expose off-band consent providers to the command dispatcher.
mod consent;
// WO-18@v1: expose remote deployment selection for SSH dispatch.
mod deploy;
// WO-5@v1: expose policy glob matching to command execution.
mod glob;
// WO-29@v1: expose dispatch-time hivebus key placement.
mod hivebus_keys;
// WO-13@v1: expose persistent integrity state to supervised runs.
mod integrity;
// WO-5@v1: expose policy loading and decisions to the CLI.
mod policy;
// WO-198@v1: the shared decision-time rule contract.
mod rules;
// WO-3@v1: expose Linux process ancestry for gate attribution.
mod proctree;
// WO-3@v1: expose inode-based protected object resolution.
mod protect;
// WO-3@v1: expose gate decision receipt persistence.
mod receipt;
// WO-9@v1: expose remote prompt and verdict lane handling.
mod remote;
// WO-291@v4: build and test the portable read-floor compiler ahead of its caller.
#[allow(dead_code)]
mod sandbox_floor;

// WO-28/WO-23: split the platform gate behind cfg-gated modules.
// Linux uses fanotify. macOS uses Endpoint Security. Other platforms keep a
// fail-closed stub with the same public surface so the portable core builds
// without ever running a command ungated.
// WO-28@v1: isolate Linux enforcement behind the platform gate boundary.
#[cfg(target_os = "linux")]
#[path = "gate.rs"]
mod gate;
// WO-23@v1: wire the macOS Endpoint Security backend into the portable gate seam.
#[cfg(target_os = "macos")]
#[path = "gate_macos.rs"]
mod gate;
// WO-28@v1: keep unsupported platforms fail closed through the gate stub.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[path = "gate_stub.rs"]
mod gate;

// WO-14@v1: connect Linux Landlock enforcement to hardened runs.
#[cfg(target_os = "linux")]
#[path = "hardened.rs"]
mod hardened;
// WO-28@v1: keep hardened mode fail closed on unsupported platforms.
#[cfg(not(target_os = "linux"))]
#[path = "hardened_stub.rs"]
mod hardened;

// cgroup-v2 membership attribution is a Linux-only fanotify-gate support module.
// WO-59@v1: keep Linux process-tree attribution in a dedicated cgroup module.
#[cfg(target_os = "linux")]
mod cgroup;

// WO-8@v1: connect supported platforms to off-band operator consent.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "socket.rs"]
mod socket;
// WO-28@v1: keep socket consent fail closed on unsupported platforms.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[path = "socket_stub.rs"]
mod socket;

// WO-224@v1: keep passwd and environment strings lossless through Unix exec.
// WO-224: preserve non-UTF-8 account paths and inherited environment values.
use std::ffi::{CStr, CString, OsString};
use std::path::{Path, PathBuf};
use std::process::exit;
// WO-209@v1: the ssh launcher's stop flag, verdict-lane liveness clock and shared
// verdict sink need atomics, shared ownership and a monotonic instant.
// WO-209: the watchdog lifetime flag is used only by the Linux gate.
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use allowlist::AllowList;
use consent::{CachingProvider, StaticDeny, Verdict};
use gate::GateMode;
use policy::{AgentDecision, Policy, Protected};
use protect::ProtectedSet;
use receipt::{Decision, Receipt, ReceiptLog};
use socket::SocketProvider;

/// Canonical policy file name used when creating a new file.
const POLICY_FILE: &str = "Bulwark.toml";

/// Accepted policy file names in the current directory, in precedence order.
/// We accept both casings so `bulwark.toml` and `Bulwark.toml` both work on
/// case-sensitive filesystems (Linux); on case-insensitive ones either resolves
/// to the same file anyway.
const POLICY_FILE_CANDIDATES: &[&str] = &["Bulwark.toml", "bulwark.toml"];

// WO-191@v1: leave enough time for a person to answer over the off-band channel.
const DEFAULT_CONSENT_TIMEOUT_SECS: u64 = 90;

/// WO-24: environment variable that points at the signed macOS ES edge binary.
// WO-163@v2: doctor honours the same override the gate does, before auto-discovery.
#[cfg(target_os = "macos")]
const MACOS_ES_GATE_ENV: &str = "BULWARK_MACOS_ES_GATE";

/// WO-24: the bundled ES gate is built for macOS 11.0 or newer.
#[cfg(target_os = "macos")]
const MACOS_MIN_MAJOR: u64 = 11;
#[cfg(target_os = "macos")]
const MACOS_MIN_VERSION: &str = "11.0";

// WO-20@v1: encode machine-readable command output without another dependency.
/// Escape a string for a JSON double-quoted value (minimal rules, no
/// serde_json dependency — matches the receipt/audit writers).
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// WO-8@v1: locate the policy that backs an off-band consent run.
/// Find an existing policy file in the current directory, trying both casings.
fn find_policy_file() -> Option<PathBuf> {
    POLICY_FILE_CANDIDATES
        .iter()
        .map(Path::new)
        .find(|p| p.exists())
        .map(Path::to_path_buf)
}

// WO-117: the directory `find_policy_file` searches, which keys the integrity
// record for auto-discovered policies (both casings share one baseline).
// WO-117 (R2): no fallback to "."; an unresolvable cwd refuses the run.
fn discovery_dir() -> Result<PathBuf> {
    std::env::current_dir()
        .context("cannot resolve the current directory the policy search is keyed by")
}

// WO-117: resolve a `run`'s policy source with the same precedence as
// `load_policy`, so the integrity digest describes the policy actually loaded:
// explicit --protect and --profile load no file (nothing an in-tree agent can
// rewrite), --policy is explicit, otherwise the cwd search, which records the
// directory even when no file exists so a file created there later is a change.
fn run_policy_source(
    protect: &[PathBuf],
    profile: Option<&str>,
    policy_path: Option<&Path>,
) -> Result<Option<integrity::PolicySource>> {
    if !protect.is_empty() {
        return Ok(None);
    }
    if let Some(path) = policy_path {
        return Ok(Some(integrity::PolicySource::Explicit(path.to_path_buf())));
    }
    if profile.is_some() {
        return Ok(None);
    }
    Ok(Some(integrity::PolicySource::Discovered {
        dir: discovery_dir()?,
        file: find_policy_file(),
    }))
}

// WO-20@v1: offer human and JSON output for agent-operable commands.
/// Output format for commands that support machine-readable output. `human` is
/// the default table/text; `json` is the agent interface (one JSON object).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
}

/// Consent channel selection for `bulwark run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ConsentMode {
    // WO-3: static consent mode (Linux MVP).
    /// Deny protected opens by default, no prompt (MVP behavior).
    Static,
    /// Ask the operator off-band over a Unix socket.
    Socket,
    /// Remote gate (used by `bulwark ssh`): a protected open is denied
    /// immediately and a prompt is emitted on the prompt lane to a local
    /// operator; the operator's allow-session reply on the verdict lane updates
    /// the cache so the next open passes. Never blocks the kernel.
    Remote,
}

// WO-3@v1: parse the command-line entry point for supervised runs.
#[derive(Parser)]
#[command(
    name = "bulwark",
    version,
    about = "Kernel-boundary file-read gate for AI agent process trees (Linux fanotify MVP)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

// WO-224@v1: accept session values only when the operator names them in argv.
// WO-224: share the same worker environment option across local launch commands.
#[derive(clap::Args)]
struct WorkerEnvArgs {
    // WO-224@v1: allow independent opt-in for the two session variables.
    // WO-224: parse explicit values separately from the supervisor environment.
    /// Set XDG_RUNTIME_DIR or DBUS_SESSION_BUS_ADDRESS for the dropped worker. Repeatable.
    #[arg(long = "worker-env", value_name = "NAME=VALUE", value_parser = parse_worker_env)]
    overrides: Vec<(String, String)>,
}

// WO-224@v1: scrub the same keys that the CLI can explicitly supply.
// WO-224: keep worker session variables distinct from the passwd-derived identity.
const WORKER_SESSION_VARS: [&str; 2] = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];

// WO-224@v1: only the two scrubbed session variables accept explicit values.
// WO-224: keep HOME, USER and LOGNAME under the selected worker identity.
fn parse_worker_env(value: &str) -> std::result::Result<(String, String), String> {
    // WO-224@v1: preserve any additional equals signs in a bus address.
    // WO-224: require a value in argv even when that value is empty.
    match value.split_once('=') {
        Some((name, value)) if WORKER_SESSION_VARS.contains(&name) => {
            Ok((name.to_owned(), value.to_owned()))
        }
        _ => Err("expected XDG_RUNTIME_DIR=DIR or DBUS_SESSION_BUS_ADDRESS=ADDRESS".into()),
    }
}

// WO-3@v1: dispatch the CLI operations that configure and run the gate.
#[derive(Subcommand)]
enum Cmd {
    /// Run a command under the read gate. Opens of protected inodes by the
    /// supervised process tree are denied at the kernel (EPERM) before any
    /// bytes reach the reader.
    Run {
        /// Protect this path by inode (file or directory; directories are
        /// expanded to the inodes present at launch). Repeatable. Overrides
        /// any policy/profile selection.
        #[arg(long = "protect", value_name = "PATH")]
        protect: Vec<PathBuf>,

        /// Use a named built-in profile (`default`, `dev`).
        #[arg(long = "profile", value_name = "NAME")]
        profile: Option<String>,

        /// Load policy from a Bulwark.toml file.
        #[arg(long = "policy", value_name = "FILE")]
        policy: Option<PathBuf>,

        /// Append per-decision receipts to this file as JSON lines.
        #[arg(long = "receipts", value_name = "FILE")]
        receipts: Option<PathBuf>,

        /// Consent channel for protected opens: `static` (deny-by-default, no
        /// prompt — the MVP behavior) or `socket` (ask the operator off-band
        /// over a Unix socket; see `bulwark consent`).
        #[arg(long = "consent", value_name = "MODE", default_value = "static")]
        consent: ConsentMode,

        // WO-157@v1: disclose the verified lifecycle of the socket's lock directory.
        /// Path for the consent socket when `--consent socket` (default:
        /// `$XDG_RUNTIME_DIR/bulwark-consent.sock` or `/tmp/bulwark-consent.sock`).
        /// Its sibling `.d` lock directory is removed after verified teardown.
        #[arg(long = "consent-socket", value_name = "FILE")]
        consent_socket: Option<PathBuf>,

        // WO-191@v1: use the shared human-scale timeout for direct runs.
        /// Seconds to wait for an operator decision before denying (kernel
        /// deadline safe; default 90).
        #[arg(
            long = "consent-timeout",
            value_name = "SECS",
            default_value_t = DEFAULT_CONSENT_TIMEOUT_SECS
        )]
        consent_timeout: u64,

        /// (`--consent remote`) Host label shown in prompts, so a local operator
        /// watching several remotes knows which one is asking.
        #[arg(long = "host-label", value_name = "NAME", default_value = "remote")]
        host_label: String,

        /// (`--consent remote`) Prompt lane: file the remote gate appends
        /// consent prompts to (the local side tails it).
        #[arg(long = "prompt-out", value_name = "FILE")]
        prompt_out: Option<PathBuf>,

        /// (`--consent remote`) Verdict lane: file the remote gate reads operator
        /// allow-session replies from (the local side appends to it).
        #[arg(long = "verdict-in", value_name = "FILE")]
        verdict_in: Option<PathBuf>,

        /// Default-deny allowlist mode (for CI/CD, non-interactive): the agent
        /// may read ONLY `--allow` paths plus the runtime base set; every other
        /// read is denied with no prompt. See `bulwark base-set` for what the
        /// base set permits. Mutually exclusive with `--protect`/policy modes.
        #[arg(long = "deny-all")]
        deny_all: bool,

        /// In `--deny-all` mode, a path glob the agent is permitted to read.
        /// Repeatable. e.g. `--allow '/var/log/clickhouse/**'`.
        #[arg(long = "allow", value_name = "GLOB")]
        allow: Vec<String>,

        /// In `--deny-all` mode, drop the runtime base set (only for a static
        /// binary that needs nothing but its grants — the agent will usually
        /// fail to start without the base set).
        #[arg(long = "no-base-set")]
        no_base_set: bool,

        /// Hardened mode: enforce the allowlist as a kernel-level Landlock floor
        /// instead of via the fanotify supervisor. Crash-safe — the restriction
        /// lives in the kernel on the agent itself, so there is no supervisor to
        /// kill and `SIGKILL`/crash cannot widen access. Non-interactive; uses
        /// the same `--allow` grants + runtime base set as `--deny-all`. Requires
        /// Landlock (Linux 5.13+).
        #[arg(long = "hardened")]
        hardened: bool,

        // WO-49: worker privilege drop.
        /// drop the supervised agent to this unprivileged uid before it
        /// runs. The supervisor (the gate) stays root and keeps the fanotify fd,
        /// so an unprivileged agent cannot `SIGKILL` it and force the kernel's
        // WO-224@v1: an anonymous numeric uid can also receive a worker environment.
        // WO-224: describe the supported passwd fallback for unnamed UIDs.
        /// fail-open-on-death residual. A uid without a passwd entry uses a synthetic
        /// identity. Refused for uid 0 and when not run as root. WO-144@v1: with `--hardened` the
        /// drop happens in-process, after the Landlock floor and before the exec.
        #[arg(long = "worker-uid", value_name = "UID")]
        worker_uid: Option<u32>,

        // WO-49: worker privilege drop.
        /// primary gid for `--worker-uid` (defaults to the uid). Requires
        /// `--worker-uid`.
        #[arg(long = "worker-gid", value_name = "GID")]
        worker_gid: Option<u32>,

        // WO-224@v1: let a direct run opt into session variables for its worker.
        // WO-224: capture session assignments before the worker command separator.
        #[command(flatten)]
        worker_env: WorkerEnvArgs,

        /// Keep the supervised agent running as root (uid 0). A root agent with
        /// `CAP_SYS_ADMIN` can migrate out of the cgroup scope (remount cgroupfs)
        /// and evade the deny-list/allow-list read gate, so by default Bulwark
        /// auto-drops a would-be-root agent to the invoking user (`SUDO_UID`) when
        /// it can. Pass `--allow-root` to opt out and keep uid 0 — only safe for a
        /// trusted agent. WO-144@v1: `--hardened` drops the same way after the
        /// Landlock floor is applied, and with no `SUDO_UID` or `--worker-uid` it
        /// refuses to run a root agent unless this flag is given.
        // WO-232@v2: document the remote consent waiver where operators select it.
        /// With `--consent remote`, this waives worker and lane owner isolation.
        /// Remote FIFOs still require zero group and other permission bits.
        #[arg(long = "allow-root")]
        allow_root: bool,

        // WO-258@v1: skip the root-from-user-writable-path refusal for development
        // and test harnesses that run a freshly built (user-owned) binary as root.
        /// Skip the refusal to run as root from a user-writable path (development
        /// and test harnesses only). Prints a warning and marks the run summary
        /// `engine_unverified`.
        #[arg(long = "allow-user-writable-engine")]
        allow_user_writable_engine: bool,

        // WO-13: integrity circuit-breaker state file.
        /// Path to the integrity state file (circuit-breaker). Defaults to
        /// `/var/lib/bulwark/state.toml`. Hidden — primarily for tests.
        #[arg(long = "state", value_name = "FILE", hide = true)]
        state: Option<PathBuf>,

        /// Command (and arguments) to run, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    // WO-240@v1: an on-ramp that cannot break the agent and shows what it reads.
    /// Shadow mode: run a command under the gate with NOTHING enforced. Every
    /// open by the supervised tree is allowed and recorded; opens the same
    /// policy would deny under `run` are flagged `would_deny`. Prints a report
    /// at exit. Needs the same privilege as `run` (root). Linux only for now.
    Watch {
        /// Flag opens of this path as would-deny (same selection as `run`).
        /// Repeatable. Without it, the policy/profile selection of `run` applies.
        #[arg(long = "protect", value_name = "PATH")]
        protect: Vec<PathBuf>,

        /// Use a named built-in profile (`default`, `dev`).
        #[arg(long = "profile", value_name = "NAME")]
        profile: Option<String>,

        /// Load policy from a Bulwark.toml file.
        #[arg(long = "policy", value_name = "FILE")]
        policy: Option<PathBuf>,

        /// Write receipts here instead of the default root-owned directory
        /// (`/var/lib/bulwark/watch/`). The file's directory must also be
        /// root-owned and not writable by group or others.
        #[arg(long = "receipts", value_name = "FILE")]
        receipts: Option<PathBuf>,

        /// Report format printed at exit: `human` or `json`.
        #[arg(long = "format", value_name = "FMT", default_value = "human")]
        format: OutputFormat,

        /// Drop the watched agent to this uid (see `run --worker-uid`).
        #[arg(long = "worker-uid", value_name = "UID")]
        worker_uid: Option<u32>,

        /// Primary gid for `--worker-uid` (defaults to the uid).
        #[arg(long = "worker-gid", value_name = "GID")]
        worker_gid: Option<u32>,

        // WO-224@v1: watch uses the same worker drop as run.
        // WO-224: provide the same session override syntax for watched workers.
        #[command(flatten)]
        worker_env: WorkerEnvArgs,

        /// Keep the watched agent at uid 0 (see `run --allow-root`).
        #[arg(long = "allow-root")]
        allow_root: bool,

        // WO-258@v1: see `run --allow-user-writable-engine`.
        /// Skip the refusal to run as root from a user-writable path (development
        /// and test harnesses only).
        #[arg(long = "allow-user-writable-engine")]
        allow_user_writable_engine: bool,

        /// Command (and arguments) to run, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    // WO-240@v1: the shadow-mode report, reproducible from any receipts file.
    /// Summarise a receipts file: total opens, distinct files, would-deny
    /// opens, opens under credential stores, top paths, and a suggested
    /// `--protect` list.
    Report {
        /// Receipts file to read (JSON lines).
        #[arg(value_name = "FILE")]
        receipts: PathBuf,
        /// Output format: `human` or `json`.
        #[arg(long = "format", value_name = "FMT", default_value = "human")]
        format: OutputFormat,
    },

    /// Launch a named agent from Bulwark.toml. Refuses to guess policy: no
    /// config and unknown agents fail closed with an explicit init hint.
    Launch {
        /// Agent profile name from [agents.<name>].
        agent: String,

        /// Add a starter [agents.<agent>] profile and exit without launching.
        #[arg(long = "init")]
        init: bool,

        /// Load launch policy from a Bulwark.toml file.
        #[arg(long = "policy", value_name = "FILE")]
        policy: Option<PathBuf>,

        // WO-325: document where audited launches write when no file is supplied.
        /// Append per-decision receipts to this file as JSON lines. With
        /// `audit = true` and no file specified, a default is used and printed at
        /// startup: root launches write
        /// `/var/lib/bulwark/watch/launch-<timestamp-ms>-<pid>.jsonl` on Linux
        /// (under `/private/var/lib/bulwark/watch/` on macOS), other launches
        /// `bulwark-audit.jsonl`.
        #[arg(long = "receipts", value_name = "FILE")]
        receipts: Option<PathBuf>,

        // WO-157@v1: disclose the verified lifecycle of the socket's lock directory.
        /// Path for the consent socket when the agent has `decision = "ask"`.
        /// Its sibling `.d` lock directory is removed after verified teardown.
        #[arg(long = "consent-socket", value_name = "FILE")]
        consent_socket: Option<PathBuf>,

        // WO-191@v1: keep launch on the same timeout as a direct run.
        /// Seconds to wait for an operator decision before denying (default 90).
        #[arg(
            long = "consent-timeout",
            value_name = "SECS",
            default_value_t = DEFAULT_CONSENT_TIMEOUT_SECS
        )]
        consent_timeout: u64,

        /// Path to the integrity state file. Hidden — primarily for tests.
        #[arg(long = "state", value_name = "FILE", hide = true)]
        state: Option<PathBuf>,

        // WO-224@v1: launch can name session values alongside the profile name.
        // WO-224: let the operator supply worker session variables at invocation time.
        #[command(flatten)]
        worker_env: WorkerEnvArgs,

        // WO-258@v1: see `run --allow-user-writable-engine`.
        /// Skip the refusal to run as root from a user-writable path (development
        /// and test harnesses only).
        #[arg(long = "allow-user-writable-engine")]
        allow_user_writable_engine: bool,
    },

    // WO-13: integrity circuit-breaker taint reset.
    /// Clear the integrity taint marker after an unclean restart or object
    /// drift, once you have reviewed the audit event. This is the
    /// explicit operator acknowledgement: a tainted gate keeps re-prompting (or
    // WO-341@v1: the help says that reset also forgets the remembered files.
    /// denying) until you run this. It also clears the list of protected files
    /// remembered between runs, whether or not a taint is set.
    Reset {
        /// Path to the integrity state file. Defaults to
        /// `/var/lib/bulwark/state.toml`.
        #[arg(long = "state", value_name = "FILE")]
        state: Option<PathBuf>,
    },

    /// Print the runtime base set: the read paths allowed in `--deny-all` mode
    /// so a program can execute (linker, libc, locale, ...). These are allowed
    /// reads — inspect them to understand exactly what allowlist mode permits.
    BaseSet,

    /// Probe whether this kernel supports Landlock (needed for `--hardened`).
    /// Exits 0 if available, 1 if not. Used as a remote preflight by
    /// `bulwark ssh --hardened` so a host that cannot harden fails before launch.
    LandlockCheck,

    // WO-115: state the worker-uid requirement in the help text.
    // WO-114@v2: the requirement covers --auto; the sentence no longer exempts it.
    /// Run an agent on a REMOTE host under Bulwark enforcement, with consent
    /// routed back to the local operator. Enforcement runs on the remote
    /// kernel (SSH is only transport). A protected read is denied immediately
    /// (the remote kernel deadline is met); a prompt appears locally, and your
    /// allow-session reply lets the next read through. Requires the `bulwark`
    /// binary on the remote host. Consent dispatch, with or without `--auto`,
    /// refuses to launch unless the agent runs under `--auto-worker-uid` or a
    /// `--worker-uid` other than root and the SSH login user, so it cannot
    /// answer its own prompts.
    // WO-317: tell operators where the remote consent engine persists decisions.
    /// Consent runs write decision receipts on the remote host at
    /// /var/lib/bulwark/ssh/<run_id>.jsonl.
    Ssh {
        /// Remote target, `user@host`.
        target: String,

        /// Protect this path on the REMOTE host by inode (deny-list mode).
        /// Repeatable. Required unless `--hardened` (which uses `--allow`).
        #[arg(long = "protect", value_name = "PATH")]
        protect: Vec<String>,

        // WO-25: remote hardened Landlock floor.
        /// crash-safe hardened mode — apply a kernel-level Landlock read
        /// floor on the REMOTE agent (allow-list). Survives gate death (no
        /// supervisor). Non-interactive; uses `--allow` grants, not `--protect`.
        /// Requires Landlock (Linux 5.13+) on the remote — checked before launch.
        #[arg(long = "hardened")]
        hardened: bool,

        // WO-25: remote hardened Landlock floor.
        /// in `--hardened` mode, a path glob the remote agent may read.
        /// Repeatable. e.g. `--allow '/var/log/**'`.
        #[arg(long = "allow", value_name = "GLOB")]
        allow: Vec<String>,

        // WO-25: remote hardened Landlock floor.
        /// in `--hardened` mode, drop the runtime base set (rarely needed —
        /// most programs need it to start). Mirrors `bulwark run --no-base-set`.
        #[arg(long = "no-base-set")]
        no_base_set: bool,

        /// Auto-answer prompts with this verdict instead of prompting
        /// interactively (for CI / tests). e.g. `--auto allow-session`.
        #[arg(long = "auto", value_name = "VERDICT")]
        auto: Option<String>,

        /// How to obtain the `bulwark` binary on the remote host:
        /// `auto` (default — memfd, then shm, then existing, then dist),
        /// `never` (require an existing remote binary), `memfd`, `shm`,
        /// `scp` (force pushing the local binary), or `dist` (last-resort fetch).
        #[arg(long = "deploy", value_name = "MODE", default_value = "auto")]
        deploy: String,

        // WO-258@v1 (R258-4): the remote engine at a user-writable path (shm/scp/
        // dist, or an uninstalled binary under --deploy never) runs only with this;
        // production remotes run `sudo bulwark install-root` on the host and
        // --deploy never, so the default stays refuse.
        // WO-272@v1: the remote invocation omits --receipts.
        // WO-317: no longer true: consent runs over SSH now write remote receipts.
        // WO-272: describe where users see the waiver warning.
        // WO-315: local dispatch receipts are independent of the engine waiver.
        /// Allow the REMOTE engine to run from a user-writable path. When the
        /// waiver is used, the engine warns once on stderr, which SSH relays.
        /// Development lanes only. A production remote installs with
        /// `sudo bulwark install-root`.
        #[arg(long = "allow-user-writable-engine")]
        allow_user_writable_engine: bool,

        // WO-29: dispatch-time hivebus key handoff.
        // WO-120: hardened dispatch never places key material; reject the pair at
        // parse time instead of silently skipping the handoff.
        /// relay this hivebus architect PUBLIC key (base64 ed25519, the
        /// form hivebus `--print-public-key` emits) to the remote, so the worker
        /// there can verify architect-signed messages on first contact.
        #[arg(
            long = "hivebus-architect-pub",
            value_name = "FILE",
            conflicts_with = "hardened"
        )]
        hivebus_architect_pub: Option<PathBuf>,

        // WO-29: dispatch-time hivebus key handoff.
        // WO-120: same conflict; an operator must not expect a fingerprint that
        // the hardened path cannot produce.
        /// generate a fresh per-dispatch worker ed25519 seed, place it on
        /// the remote (mode 0600), and print the worker's pinnable public-key
        /// fingerprint locally so you can pin it before first contact.
        #[arg(long = "hivebus-worker-seed-generate", conflicts_with = "hardened")]
        hivebus_worker_seed_generate: bool,

        // WO-315: choose a local sink for the dispatch record.
        /// Append a local dispatch receipt when either hivebus flag or
        /// --worker-uid is set for a consent run. Defaults to ssh-<timestamp>-<pid>.jsonl
        /// in /var/lib/bulwark/watch as root (/private/var/lib/bulwark/watch on macOS).
        /// For other users, defaults to
        /// ${XDG_STATE_HOME:-$HOME/.local/state}/bulwark/ssh-receipts.jsonl.
        #[arg(long = "receipts", value_name = "FILE")]
        receipts: Option<PathBuf>,

        // WO-49: worker privilege drop.
        // WO-115: consent needs a uid that cannot open the lanes.
        // WO-114@v2: --auto runs are held to the same rule.
        /// drop the remote agent to this unprivileged uid. The remote gate
        /// stays root (it holds the fanotify fd), so the agent cannot `SIGKILL` it
        /// and force the kernel's fail-open-on-death residual. The account must
        /// already exist on the remote host. For consent, `--auto` included, it
        /// must differ from the SSH login user, who owns the consent lanes.
        // WO-210@v2: refuse a worker uid before hardened dispatch can skip it.
        #[arg(long = "worker-uid", value_name = "UID", conflicts_with = "hardened")]
        worker_uid: Option<u32>,

        // WO-50: anonymous auto-picked worker uid.
        /// drop the remote agent to a fresh ANONYMOUS unprivileged uid that
        /// bulwark picks on the remote (no account is created — zero setup, nothing
        /// to tear down). Same protection as `--worker-uid` without a pre-existing
        /// account. Mutually exclusive with `--worker-uid`.
        // WO-210@v2: refuse automatic uid selection on the hardened path.
        #[arg(long = "auto-worker-uid", conflicts_with_all = ["worker_uid", "hardened"])]
        auto_worker_uid: bool,

        // WO-149@v1: let root integration dispatches isolate remote integrity state.
        /// Path to the remote integrity state file. Hidden — primarily for tests.
        #[arg(long = "state", value_name = "FILE", hide = true)]
        state: Option<PathBuf>,

        /// Command (and arguments) to run on the remote host, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Answer one pending off-band consent request (operator side). Connects to
    /// the consent socket of a running `bulwark run --consent socket`.
    Consent {
        /// Consent socket to connect to.
        #[arg(long = "socket", value_name = "FILE")]
        socket: Option<PathBuf>,
        /// Non-interactive verdict (`allow-once|allow-session|deny|deny-forever`).
        /// If omitted, prompt on stdin.
        #[arg(long = "verdict", value_name = "VERDICT")]
        verdict: Option<String>,
    },

    /// Add a protected glob to the policy file (creates it from the default
    /// profile if absent).
    Deny {
        /// Glob to protect (e.g. `~/.config/**` or `**/*token*`).
        glob: String,
        /// Policy file to mutate (default: ./Bulwark.toml).
        #[arg(long = "policy", value_name = "FILE")]
        policy: Option<PathBuf>,
    },

    /// Add a workspace-allow glob to the policy file (creates it from the
    /// default profile if absent).
    Allow {
        /// Glob to allow (e.g. `~/dev/myproject/**`).
        glob: String,
        /// Policy file to mutate (default: ./Bulwark.toml).
        #[arg(long = "policy", value_name = "FILE")]
        policy: Option<PathBuf>,
    },

    /// Render the receipt log.
    Audit {
        /// Receipts file to read (JSON lines).
        #[arg(value_name = "FILE")]
        receipts: PathBuf,
        /// Output format: `human` (table) or `json` (one object: counts +
        /// per-decision records) for agent consumption.
        #[arg(long = "format", value_name = "FMT", default_value = "human")]
        format: OutputFormat,
    },

    /// Report what the active policy decides for a path, without running
    /// anything. Useful for testing a policy: does this file get allowed,
    /// protected, or fall through to the outside-workspace default?
    Check {
        /// Absolute path to classify.
        #[arg(value_name = "PATH")]
        path: String,
        /// Use a named built-in profile (`default`, `dev`).
        #[arg(long = "profile", value_name = "NAME")]
        profile: Option<String>,
        /// Load policy from a Bulwark.toml file.
        #[arg(long = "policy", value_name = "FILE")]
        policy: Option<PathBuf>,
        /// Output format: `human` or `json` (the classification as one object).
        #[arg(long = "format", value_name = "FMT", default_value = "human")]
        format: OutputFormat,
    },

    /// Write a default `Bulwark.toml` policy in the current directory so you can
    /// edit what is protected. Idempotent: refuses to overwrite an existing file
    /// unless `--force`.
    Init {
        /// Path to write (default: `Bulwark.toml` in the current directory).
        #[arg(long = "policy", value_name = "FILE")]
        policy: Option<PathBuf>,
        /// Start from a named built-in profile (`default`, `dev`).
        #[arg(long = "profile", value_name = "NAME")]
        profile: Option<String>,
        /// Overwrite an existing policy file.
        #[arg(long = "force")]
        force: bool,
    },

    // WO-258@v1: install this engine to a root-owned location so `sudo bulwark`
    // never executes a binary a non-root uid can replace.
    /// Install this build to a root-owned directory and print the invocation to
    /// use for privileged runs. Copies the engine (and, on macOS, the Endpoint
    /// Security gate bundle) to `<prefix>/bulwark/<version>/`, verifies the copy
    /// is root-owned 0755, and prints `sudo <path> run ...`.
    InstallRoot {
        /// Directory to install under (default /usr/local/libexec).
        #[arg(
            long = "prefix",
            value_name = "DIR",
            default_value = "/usr/local/libexec"
        )]
        prefix: PathBuf,

        /// Do not copy the macOS Endpoint Security gate bundle (e.g. it is
        /// already installed separately).
        #[arg(long = "no-gate")]
        no_gate: bool,

        // WO-258@v1: an operator who thinks the installed copy is pinned should
        // learn it changed, so a reinstall over the same version refuses by default.
        /// Overwrite an existing engine at the same version path instead of
        /// refusing (a changed engine is otherwise never silent).
        #[arg(long = "force")]
        force: bool,
    },

    /// Preflight: check that this host can actually enforce — kernel version,
    /// root/`CAP_SYS_ADMIN` for fanotify, and Landlock for `--hardened`. Run it
    /// before relying on the gate. Exit 0 if everything required is present.
    // WO-164@v2: a preflight an operator or orchestrating agent runs before relying on the gate.
    Doctor {
        /// Output format: `human` or `json` (per-check results as one object).
        #[arg(long = "format", value_name = "FMT", default_value = "human")]
        format: OutputFormat,
    },
}

// WO-332@v1: preserve signal exit status after local deployment cleanup.
// WO-85@v1: dispatch private memfd loader entrypoints before parsing public commands.
fn main() -> Result<()> {
    let mut raw_args = std::env::args();
    let _program = raw_args.next();
    if let Some(internal) = raw_args.next() {
        // Dependency-free remote memfd loader entrypoints. These stay out
        // of clap's public command surface and are used only by deploy.rs.
        if internal == "__memfd-probe" {
            return Ok(());
        }
        if internal == "__memfd-exec" {
            let command = raw_args.collect::<Vec<_>>();
            return cmd_internal_memfd_exec(&command);
        }
        // WO-292@v1: the read-floor trampoline runs here, before any other work, so the
        // process that calls sandbox_init is a fresh single-threaded image.
        #[cfg(target_os = "macos")]
        if internal == sandbox_floor::FLOOR_EXEC_ARG {
            sandbox_floor::floor_exec_main(raw_args.collect());
        }
        // WO-292@v1: test-only launcher for the floor handshake (fault-injection builds).
        #[cfg(all(target_os = "macos", feature = "fault-injection"))]
        if internal == "__floor-spawn" {
            return cmd_internal_floor_spawn(raw_args.collect());
        }
    }

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run {
            protect,
            profile,
            policy,
            receipts,
            consent,
            consent_socket,
            consent_timeout,
            host_label,
            prompt_out,
            verdict_in,
            deny_all,
            allow,
            no_base_set,
            hardened,
            worker_uid,
            worker_gid,
            // WO-224@v1: take explicit session values from the run arguments.
            // WO-224: keep parsed overrides separate from inherited variables.
            worker_env,
            allow_root,
            allow_user_writable_engine,
            state,
            command,
        } => {
            // WO-133@v3: --allow is consumed only by --hardened (the Linux
            // Landlock floor) and --deny-all (allow-list mode). On the default
            // deny-list path it was silently ignored, so the operator got a
            // different gate than the one they named. Refuse here, on the `run`
            // surface, before cmd_run, any root or state check, and any spawn.
            // `launch` resolves a profile's allow list on its own terms
            // (resolve_launch_plan) and does not pass through this arm.
            if !allow.is_empty() && !hardened && !deny_all {
                anyhow::bail!(
                    "allow-lists apply only with --hardened (Linux) or --deny-all; nothing was run"
                );
            }
            let code = cmd_run(RunArgs {
                protect: &protect,
                launch_protect: &[],
                profile: profile.as_deref(),
                policy_path: policy.as_deref(),
                // WO-117: `run` resolves a source here and snapshots it once inside cmd_run.
                policy_input: match run_policy_source(
                    &protect,
                    profile.as_deref(),
                    policy.as_deref(),
                )? {
                    Some(source) => PolicyInput::Resolve(source),
                    None => PolicyInput::None,
                },
                receipts: receipts.as_deref(),
                consent,
                consent_socket,
                consent_timeout,
                host_label,
                prompt_out,
                verdict_in,
                deny_all,
                allow: &allow,
                no_base_set,
                hardened,
                worker_uid,
                worker_gid,
                // WO-224@v1: carry session assignments to the exec preparation.
                // WO-224: apply these values only when the run drops its worker.
                worker_env,
                allow_root,
                // WO-269@v1: keep direct run's engine check in cmd_run.
                // WO-269: pass the requested waiver until the engine is checked.
                engine_check: EngineCheck::Pending(allow_user_writable_engine),
                state: state.as_deref(),
                command: &command,
                watch: false, // WO-240@v1: only `bulwark watch` sets shadow mode.
                watch_json: false,
            })?;
            exit(code);
        }
        // WO-240@v1: shadow mode shares run's policy, privilege drop and reaping.
        Cmd::Watch {
            protect,
            profile,
            policy,
            receipts,
            format,
            worker_uid,
            worker_gid,
            // WO-224@v1: extract the watch command's explicit session values.
            // WO-224: match the run command's source of environment overrides.
            worker_env,
            allow_root,
            allow_user_writable_engine,
            command,
        } => {
            let code = cmd_run(RunArgs {
                protect: &protect,
                launch_protect: &[],
                profile: profile.as_deref(),
                policy_path: policy.as_deref(),
                policy_input: match run_policy_source(
                    &protect,
                    profile.as_deref(),
                    policy.as_deref(),
                )? {
                    Some(source) => PolicyInput::Resolve(source),
                    None => PolicyInput::None,
                },
                receipts: receipts.as_deref(),
                consent: ConsentMode::Static,
                consent_socket: None,
                consent_timeout: DEFAULT_CONSENT_TIMEOUT_SECS,
                host_label: String::new(),
                prompt_out: None,
                verdict_in: None,
                deny_all: false,
                allow: &[],
                no_base_set: false,
                hardened: false,
                worker_uid,
                worker_gid,
                // WO-224@v1: prepare watched workers with the run environment rules.
                // WO-224: retain operator session assignments for the watched child.
                worker_env,
                allow_root,
                // WO-269@v1: keep watch's engine check in cmd_run.
                // WO-269: watch supplies the waiver flag to the shared check.
                engine_check: EngineCheck::Pending(allow_user_writable_engine),
                state: None,
                command: &command,
                watch: true,
                watch_json: matches!(format, OutputFormat::Json),
            })?;
            exit(code);
        }
        // WO-240@v1: the same report `watch` prints, from any receipts file.
        Cmd::Report { receipts, format } => {
            audit::report(&receipts, matches!(format, OutputFormat::Json))?;
            Ok(())
        }
        Cmd::Reset { state } => cmd_reset(state.as_deref()),
        Cmd::Launch {
            agent,
            init,
            policy,
            receipts,
            consent_socket,
            consent_timeout,
            state,
            // WO-224@v1: use session overrides from launch argv.
            // WO-224: only the invocation supplies these session values.
            worker_env,
            allow_user_writable_engine,
        } => {
            let code = cmd_launch(
                &agent,
                policy.as_deref(),
                init,
                receipts.as_deref(),
                consent_socket,
                consent_timeout,
                state.as_deref(),
                // WO-224@v1: forward CLI overrides into the profile launch.
                // WO-224: pass these values on to the profile's dropped worker.
                worker_env,
                allow_user_writable_engine,
            )?;
            exit(code);
        }
        Cmd::Deny { glob, policy } => cmd_mutate(&glob, policy.as_deref(), Mutate::Deny),
        Cmd::Allow { glob, policy } => cmd_mutate(&glob, policy.as_deref(), Mutate::Allow),
        Cmd::Audit { receipts, format } => {
            audit::render(&receipts, matches!(format, OutputFormat::Json))?;
            Ok(())
        }
        Cmd::Check {
            path,
            profile,
            policy,
            format,
        } => cmd_check(&path, profile.as_deref(), policy.as_deref(), format),
        Cmd::Init {
            policy,
            profile,
            force,
        } => cmd_init(policy.as_deref(), profile.as_deref(), force),
        Cmd::Doctor { format } => {
            let code = cmd_doctor(format);
            exit(code);
        }
        Cmd::InstallRoot {
            prefix,
            no_gate,
            force,
        } => cmd_install_root(&prefix, no_gate, force),
        Cmd::Consent { socket, verdict } => cmd_consent(socket, verdict.as_deref()),
        Cmd::BaseSet => {
            println!("# Bulwark runtime base set — read paths allowed in --deny-all mode");
            println!("# so a program can execute. These are ALLOWED reads.");
            for g in allowlist::RUNTIME_BASE_SET {
                println!("{g}");
            }
            Ok(())
        }
        Cmd::LandlockCheck => match hardened::abi_version() {
            Some(v) => {
                println!("landlock available (ABI v{v})");
                exit(0);
            }
            None => {
                eprintln!("landlock not available — --hardened requires Linux 5.13+");
                exit(1);
            }
        },
        Cmd::Ssh {
            target,
            protect,
            hardened,
            allow,
            no_base_set,
            auto,
            deploy,
            allow_user_writable_engine,
            hivebus_architect_pub,
            hivebus_worker_seed_generate,
            // WO-315: capture the dispatcher's local receipts option.
            receipts,
            worker_uid,
            auto_worker_uid,
            state,
            command,
        } => {
            let mode = deploy::DeployMode::parse(&deploy)
                .ok_or_else(|| anyhow::anyhow!("invalid --deploy mode: {deploy}"))?;
            let hivebus = HivebusDispatch {
                architect_pub: hivebus_architect_pub.as_deref(),
                worker_seed_generate: hivebus_worker_seed_generate,
            };
            let ssh = SshArgs {
                target: &target,
                protect: &protect,
                hardened,
                allow: &allow,
                no_base_set,
                auto: auto.as_deref(),
                deploy_mode: mode,
                hivebus,
                // WO-315: keep the local path with the dispatcher.
                receipts: receipts.as_deref(),
                worker_uid,
                auto_worker_uid,
                allow_user_writable_engine,
                state: state.as_deref(),
                command: &command,
            };
            // WO-332@v1: report a stop during download after the cleanup guard has unwound.
            let result = cmd_ssh(ssh);
            let signal = SSH_STOP_SIGNAL.load(Ordering::SeqCst);
            if result.is_err() && signal != 0 {
                exit(128 + signal);
            }
            let code = result?;
            exit(code);
        }
    }
}

// ===== WO-258: root must never execute a binary a non-root uid can replace =====

/// Why a single path component (the running executable, or one of its ancestor
/// directories) can be modified by a non-root principal. The returned clause
/// is a sentence fragment to append after the offending path.
// WO-276@v1: macOS extended ACLs can grant write independently of POSIX modes.
// WO-276: check the component's ACL after ownership and mode checks pass.
fn writable_clause(path: &Path, meta: &std::fs::Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    // WO-276@v1: an unsafe owner or mode is enough to reject the component.
    // WO-276: pass the link type from lstat so link modes are ignored.
    if let Some(clause) = writable_mode_clause(meta.uid(), meta.mode(), meta.is_symlink()) {
        return Some(clause);
    }
    // WO-276: check Darwin ACLs through the link itself.
    #[cfg(target_os = "macos")]
    {
        macos_acl::writable_clause(path)
    }
    // WO-276: POSIX ACL masks are already reflected in the mode bits.
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        None
    }
}

// WO-276@v1: a symlink's mode bits do not govern its replacement.
// WO-276: isolate the owner and mode decision so it can be tested without chown.
fn writable_mode_clause(uid: u32, mode: u32, is_symlink: bool) -> Option<String> {
    // WO-276@v1: a link's owner can control the link even with a trusted parent.
    // WO-276: require root to own every entry, including symlinks.
    if uid != 0 {
        return Some(format!("is writable by uid {uid}"));
    }
    // WO-276: report the permission bits without the file type bits.
    let mode = mode & 0o7777;
    // WO-276@v1: symlink replacement is controlled by the containing directory.
    // WO-276: apply the group/other mode check to non-symlink entries.
    if !is_symlink && mode & 0o022 != 0 {
        return Some(format!("has mode {mode:o} (group/other writable)"));
    }
    None
}

// WO-276: keep the Darwin ACL bindings and their return conventions on macOS.
#[cfg(target_os = "macos")]
mod macos_acl {
    use anyhow::{Context, Result};
    use std::ffi::{c_char, c_int, c_uint, c_void, CString};
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    // WO-276: request the extended ACL type from Darwin's sys/acl.h.
    const ACL_TYPE_EXTENDED: c_uint = 0x100;
    // WO-276: only allow entries can grant write.
    const ACL_EXTENDED_ALLOW: c_uint = 1;
    // WO-276: start the Darwin entry walk at the first entry.
    const ACL_FIRST_ENTRY: c_int = 0;
    // WO-276: advance the walk using the ACL's internal cursor.
    const ACL_NEXT_ENTRY: c_int = -1;
    // WO-276: membership.h distinguishes a user ID from a group ID.
    const ID_TYPE_UID: c_int = 0;
    // WO-276: a grant to any group can reach a non-root member.
    const ID_TYPE_GID: c_int = 1;
    // WO-276: include every sys/acl.h right that can change the object or its security.
    const ACL_WRITE_PERMISSIONS: u64 = (1 << 2) // write data / add file
        | (1 << 4)  // delete
        | (1 << 5)  // append data / add subdirectory
        | (1 << 6)  // delete child
        | (1 << 8)  // write attributes
        | (1 << 10) // write extended attributes
        | (1 << 12) // write security
        | (1 << 13); // change owner

    // WO-276: bind the Darwin ACL and membership APIs missing from libc.
    extern "C" {
        // WO-276: retrieve the named component's ACL without following a final symlink.
        fn acl_get_link_np(path: *const c_char, acl_type: c_uint) -> *mut c_void;
        // WO-276: validate the ACL before interpreting the iterator's end condition.
        fn acl_valid(acl: *mut c_void) -> c_int;
        // WO-276: borrow entries from the live ACL allocation.
        fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry: *mut *mut c_void) -> c_int;
        // WO-276: distinguish grants from denials.
        fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_uint) -> c_int;
        // WO-276: inspect the full permission set of a grant.
        fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> c_int;
        // WO-276: obtain the UUID of the user or group named by a grant.
        fn acl_get_qualifier(entry: *mut c_void) -> *mut c_void;
        // WO-276: release both ACLs and qualifiers with their native allocator.
        fn acl_free(object: *mut c_void) -> c_int;
        // WO-276: distinguish a grant to uid 0 from one to gid 0 or another principal.
        fn mbr_uuid_to_id(uuid: *const u8, id: *mut libc::id_t, id_type: *mut c_int) -> c_int;
    }

    // WO-276@v1: an unreadable ACL cannot establish that a path is safe.
    // WO-276: identify the principal or the ACL API error in the refusal.
    pub(super) fn writable_clause(path: &Path) -> Option<String> {
        match read_write_grant(path) {
            Ok(Some(principal)) => Some(format!("has an ACL entry allowing write to {principal}")),
            Ok(None) => None,
            Err(error) => Some(format!("has an ACL check error ({error:#})")),
        }
    }

    // WO-276@v1: read each component's ACL without dereferencing symlinks.
    // WO-276: release the ACL after the scan, including when the scan fails.
    fn read_write_grant(path: &Path) -> Result<Option<String>> {
        // WO-276: pass the filesystem's path bytes to Darwin losslessly.
        let c_path = CString::new(path.as_os_str().as_bytes()).context("encode ACL path")?;
        // WO-276: hold the returned ACL for the entire entry walk.
        let acl = unsafe { acl_get_link_np(c_path.as_ptr(), ACL_TYPE_EXTENDED) };
        // WO-276@v1: Darwin returns ENOENT for both an absent ACL and an absent path.
        // WO-276: confirm the component still exists before accepting a missing ACL.
        if acl.is_null() {
            // WO-276: read errno before checking the path again.
            let error = io::Error::last_os_error();
            // WO-276: use lstat so a dangling link still counts as present.
            if error.raw_os_error() == Some(libc::ENOENT) && path.symlink_metadata().is_ok() {
                return Ok(None);
            }
            return Err(error).context("acl_get_link_np");
        }

        // WO-276: keep the scan result while releasing the non-null ACL handle.
        let result = unsafe { scan_write_grants(acl) };
        check_status(unsafe { acl_free(acl) }, "acl_free (ACL)")?;
        result
    }

    // WO-276@v1: consider every allow entry that can modify a root path component.
    // WO-276: the caller keeps the ACL handle alive throughout the scan.
    unsafe fn scan_write_grants(acl: *mut c_void) -> Result<Option<String>> {
        check_status(acl_valid(acl), "acl_valid")?;
        // WO-276: Darwin writes a borrowed entry pointer on each successful call.
        let mut entry = std::ptr::null_mut();
        // WO-276: select the first entry before advancing the cursor.
        let mut selector = ACL_FIRST_ENTRY;
        loop {
            // WO-276@v1: on a validated ACL, EINVAL for FIRST or NEXT marks the end.
            // WO-276: report other iterator errors as unsafe.
            if acl_get_entry(acl, selector, &mut entry) != 0 {
                // WO-276: retain the iterator error for the refusal message.
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINVAL) {
                    return Ok(None);
                }
                return Err(error).context("acl_get_entry");
            }
            selector = ACL_NEXT_ENTRY;

            // WO-276: separate allow/deny tags from their permission masks.
            let mut tag = 0;
            check_status(acl_get_tag_type(entry, &mut tag), "acl_get_tag_type")?;
            // WO-276@v1: a deny entry cannot grant any of the write rights.
            if tag != ACL_EXTENDED_ALLOW {
                continue;
            }
            // WO-276: only write-capable grants need a principal lookup.
            let mut mask = 0;
            check_status(
                acl_get_permset_mask_np(entry, &mut mask),
                "acl_get_permset_mask_np",
            )?;
            // WO-276@v1: read and search grants leave the component immutable.
            // WO-276: continue past grants that contain none of the write rights.
            if mask & ACL_WRITE_PERMISSIONS == 0 {
                continue;
            }

            // WO-276: Darwin allocates a 16-byte UUID for an allow entry.
            let qualifier = acl_get_qualifier(entry).cast::<[u8; 16]>();
            // WO-276@v1: an unavailable qualifier prevents verifying the grant.
            if qualifier.is_null() {
                return Err(io::Error::last_os_error()).context("acl_get_qualifier");
            }
            // WO-276: copy the UUID so the qualifier can be freed before lookup.
            let uuid = qualifier.read();
            check_status(acl_free(qualifier.cast()), "acl_free (qualifier)")?;
            // WO-276: require both uid type and value zero to exempt a root grant.
            let (mut id, mut id_type) = (0, 0);
            // WO-276: the membership API returns an error code directly.
            let status = mbr_uuid_to_id(uuid.as_ptr(), &mut id, &mut id_type);
            // WO-276@v1: the root exemption applies only to a resolved uid 0.
            if status == 0 && id_type == ID_TYPE_UID && id == 0 {
                continue;
            }

            // WO-276: keep the principal identifiable even on lookup failure.
            let hex = format!("{:032x}", u128::from_be_bytes(uuid));
            // WO-276@v1: a failed lookup cannot exclude a non-root principal.
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status))
                    .with_context(|| format!("mbr_uuid_to_id for ACL principal {hex}"));
            }
            // WO-276: label the UUID with its principal type for the operator.
            let kind = match id_type {
                ID_TYPE_UID => "user",
                ID_TYPE_GID => "group",
                _ => "principal",
            };
            return Ok(Some(format!(
                "{kind}:{}-{}-{}-{}-{}",
                &hex[..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..],
            )));
        }
    }

    // WO-276@v1: fail closed when an ACL API reports an error.
    // WO-276: retain the API name and its errno in the diagnostic.
    fn check_status(status: c_int, operation: &'static str) -> Result<()> {
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error()).context(operation)
        }
    }
}

/// Walk the resolved executable and every ancestor directory up to `/`, returning
/// the first writable component and the clause that names why it is unsafe.
// WO-258@v1: find the first exe-or-ancestor component writable by a non-root uid.
// WO-276@v1: macOS checks ACLs all the way up the resolved ancestor chain.
// WO-276: supply the path of every component for the ACL query.
fn first_user_writable_component(exe: &Path) -> Option<(PathBuf, String)> {
    let mut cur = exe.canonicalize().unwrap_or_else(|_| exe.to_path_buf());
    loop {
        if let Ok(meta) = std::fs::metadata(&cur) {
            // WO-276: query the ACL of this exact executable or directory.
            if let Some(clause) = writable_clause(&cur, &meta) {
                return Some((cur, clause));
            }
        }
        let parent = cur.parent()?;
        cur = parent.to_path_buf();
    }
}

/// Walk the raw (un-canonicalized) path and return the first symlink that a non-root
/// user controls directly or through its containing directory. The returned path
/// is the RAW symlink, so the operator sees the component they configured.
// WO-270@v1: name a user-retargetable symlink on the edge path, not just its target.
// WO-276@v1: a root-owned directory can contain a non-root-owned symlink.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
// WO-276: check the raw link itself as well as its containing directory.
fn first_user_writable_symlink(raw: &Path) -> Option<(PathBuf, String)> {
    let mut prefix = PathBuf::new();
    for comp in raw.components() {
        prefix.push(comp);
        let Ok(meta) = std::fs::symlink_metadata(&prefix) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        let Some(dir) = prefix.parent() else {
            continue;
        };
        if let Some((holder, clause)) = first_user_writable_component(dir) {
            return Some((
                prefix.clone(),
                format!(
                    "is a symlink in {}, which {clause}, so it can be retargeted",
                    holder.display()
                ),
            ));
        }
        // WO-276@v1: a trusted parent alone cannot establish that the link is safe.
        // WO-276: apply ownership and ACL checks to the link without dereferencing it.
        if let Some(clause) = writable_clause(&prefix, &meta) {
            return Some((prefix, clause));
        }
    }
    None
}

/// WO-258@v1: refuse to proceed as uid 0 from a location a non-root uid can
/// modify, so a trojaned binary (or a swapped symlink) cannot own the next
/// privileged launch. Runs before any gate starts or any config is read. With
/// `allow_user_writable_engine`, a genuine writable component is warned about
/// once and the run proceeds; the returned bool is `true` only when a waiver was
/// actually used — a clean root-owned engine makes the flag inert.
fn refuse_root_from_user_writable_path(allow_user_writable_engine: bool) -> Result<bool> {
    if unsafe { libc::geteuid() } != 0 {
        return Ok(false);
    }
    let exe = std::env::current_exe().context("cannot resolve the running executable")?;

    // The engine and, on macOS, the ES edge it spawns as a second root process
    // are the same boundary: root must not execute either from a user-writable
    // path (WO-258 R258-2). Compute offenders first so the waiver below never
    // fires (or the summary never reads `engine_unverified`) on a clean engine.
    let mut offenders: Vec<(PathBuf, String)> = Vec::new();
    if let Some(o) = first_user_writable_component(&exe) {
        offenders.push(o);
    }
    // WO-270@v1: check the pinned edge — the exact canonical path the gate will
    // spawn — and name any symlink on the raw path that a non-root uid could retarget.
    #[cfg(target_os = "macos")]
    if let Some(edge) = gate::pinned_edge() {
        if let Some(o) = first_user_writable_symlink(&edge.raw) {
            offenders.push(o);
        }
        if let Some(o) = first_user_writable_component(&edge.canonical) {
            offenders.push(o);
        }
    }

    if offenders.is_empty() {
        return Ok(false);
    }

    let (path, clause) = &offenders[0];
    if !allow_user_writable_engine {
        // WO-270@v1: carry the clause so a symlink offender says why it is unsafe.
        anyhow::bail!("{} ({})", refusal_message(path), clause);
    }

    // One loud, named warning; the caller marks the summary `engine_unverified`.
    eprintln!(
        "[bulwark] WARNING engine component {} {}; development and test use only",
        path.display(),
        clause
    );
    Ok(true)
}

/// The refusal message, factored out so a non-root test can assert it names both
/// the offending path and the fix.
// WO-258@v1: factor the refusal text so a non-root test can assert the path and fix.
fn refusal_message(offender: &Path) -> String {
    format!(
        "refusing to run as root: {} is writable by a non-root uid, so the binary \
         (or an ancestor) could be replaced and own the next root launch. Install the \
         engine to a root-owned location with `sudo bulwark install-root` and use the \
         invocation it prints, or chown the binary and every ancestor to root and \
         chmod them 0755.",
        offender.display()
    )
}

/// `bulwark install-root`: copy this engine (and on macOS the gate bundle) to a
/// root-owned 0755 hierarchy, check for non-root write access after the copy,
/// and print the root invocation to use.
// WO-258@v1: copy the engine (and the macOS gate) to a root-owned 0755 hierarchy.
// WO-276@v1: a copied engine or ancestor can retain macOS ACL write grants.
// WO-276: refuse an ACL-writable installation and report the offending path and grant.
fn cmd_install_root(prefix: &Path, no_gate: bool, force: bool) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("install-root must run as root (sudo bulwark install-root)");
    }

    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize().or(Ok(p)))
        .context("cannot resolve the running executable")?;
    let target_dir = prefix.join("bulwark").join(env!("CARGO_PKG_VERSION"));
    std::fs::create_dir_all(&target_dir)
        .with_context(|| format!("create {}", target_dir.display()))?;

    let engine = target_dir.join("bulwark");
    // WO-258@v1: refuse to silently replace an installed engine; an operator who
    // thinks a pinned copy is immutable must be told it changed.
    if engine.exists() && !force {
        anyhow::bail!(
            "{} already exists; pass --force to replace it (a changed engine is never silent)",
            engine.display()
        );
    }
    // WO-277@v1: a forced reinstall can repair the running engine in place.
    // WO-277: device and inode identify aliases of the running engine.
    // WO-276: copying onto the running engine's inode can fail with ETXTBSY (text file busy).
    if !same_file(&exe, &engine) {
        std::fs::copy(&exe, &engine)
            .with_context(|| format!("copy engine to {}", engine.display()))?;
    }
    harden_path_root_0755(&engine)?;
    // The directories the engine sits in must be root-owned 0755 too, or a
    // non-root uid could swap the engine out from underneath root later.
    harden_path_root_0755(&target_dir)?;
    if let Some(version_parent) = target_dir.parent() {
        harden_path_root_0755(version_parent)?;
    }

    // Verify the DESTINATION chain, not just the self-image: installing under a
    // user-writable ancestor (e.g. an Intel Homebrew-owned /usr/local) would be a
    // root-owned file under a user-owned directory, which the gate must refuse.
    // WO-276@v1: verify the written engine and its ancestors before installing the gate.
    // WO-276: retain the macOS ACL diagnosis in the install refusal.
    if let Some((offender, clause)) = first_user_writable_component(&engine) {
        // WO-276: include the reason from the ACL-aware check on macOS.
        let detail = if cfg!(target_os = "macos") {
            format!(" ({clause})")
        } else {
            String::new()
        };
        anyhow::bail!(
            "install would land under a user-writable hierarchy: {} is writable by a \
             non-root uid{detail}; pick a root-owned --prefix",
            offender.display()
        );
    }

    // macOS: carry the signed Endpoint Security gate bundle beside the engine so
    // `sudo <engine> run` can discover it next to the CLI.
    #[cfg(target_os = "macos")]
    if !no_gate {
        copy_gate_bundle(&target_dir)?;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = no_gate;

    println!("installed engine: {}", engine.display());
    println!(
        "run as root:      sudo {} run --protect <path> -- <agent>",
        engine.display()
    );
    Ok(())
}

// WO-277@v1: recognize a self-copy even when the paths are spelled differently.
// WO-277: compare the file that each path opens, including hard links and symlinks.
fn same_file(src: &Path, dst: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // WO-277@v1: decide identity by device and inode so aliases match.
    // WO-277: a missing destination takes the regular copy path.
    match (std::fs::metadata(src), std::fs::metadata(dst)) {
        (Ok(src), Ok(dst)) => (src.dev(), src.ino()) == (dst.dev(), dst.ino()),
        _ => false,
    }
}

/// chown a path to root:root, chmod 0755, then verify both took effect.
// WO-258@v1: chown root:root and chmod 0755, then verify both took effect.
fn harden_path_root_0755(path: &Path) -> Result<()> {
    use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
    chown(path, Some(0), Some(0)).with_context(|| format!("chown root:root {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .with_context(|| format!("chmod 0755 {}", path.display()))?;
    let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.uid() != 0 {
        anyhow::bail!("owner is not root after chown: {}", path.display());
    }
    if meta.mode() & 0o777 != 0o755 {
        anyhow::bail!("mode is not 0755 after chmod: {}", path.display());
    }
    Ok(())
}

/// Copy the ES gate bundle next to the installed engine and verify the installed
/// bundle's ownership, modes and signature.
#[cfg(target_os = "macos")]
// WO-258@v1: copy the signed ES gate bundle beside the installed engine.
// WO-275@v1: verify the release signature on the installed bundle.
// WO-275: apply the signature check to both fresh copies and in-place repairs.
// WO-284@v1: use the macOS gate module's bundle lookup and signature verifier.
fn copy_gate_bundle(target_dir: &Path) -> Result<()> {
    let edge = gate::resolve_edge_path().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot locate the macOS gate bundle; it must ship beside the CLI or via \
             BULWARK_MACOS_ES_GATE"
        )
    })?;
    // WO-284: resolve the source bundle with the same ancestor lookup used at launch.
    let app = gate::find_app_bundle(&edge)?;
    let app_name = app.file_name().expect("app bundle name").to_owned();
    let dst = target_dir.join(app_name);
    // WO-271@v1: re-running install-root from the installed engine discovers the
    // installed bundle as its own source; never delete or copy onto itself — just
    // take ownership in place and verify.
    let same = match (app.canonicalize(), dst.canonicalize()) {
        (Ok(a), Ok(d)) => a == d,
        _ => false,
    };
    if same {
        chown_tree_root(&dst)?;
    } else {
        // WO-271@v1: a --force reinstall starts from an empty bundle, so no stale
        // entry from an earlier (user-owned) copy survives the ownership pass.
        if std::fs::symlink_metadata(&dst).is_ok() {
            std::fs::remove_dir_all(&dst)
                .with_context(|| format!("remove previous gate bundle {}", dst.display()))?;
        }
        // WO-284: copy from the bundle path borrowed from the resolved edge.
        copy_tree(app, &dst).context("copy gate bundle")?;
    }
    verify_tree_root_owned(&dst)?;
    // WO-275@v1: authenticate the destination after the ownership pass.
    // WO-275: discard a rejected bundle even when it replaces an earlier install.
    // WO-284@v1: keep rejecting failed signatures during an install or repair.
    // WO-284: enforce the same signature requirement at installation and launch.
    if let Err(error) = gate::verify_gate_bundle_signature(&dst) {
        // WO-275: retain the signature diagnosis if removing the bundle also fails.
        std::fs::remove_dir_all(&dst)
            .with_context(|| format!("{error:#}\nremove rejected gate bundle {}", dst.display()))?;
        return Err(error);
    }
    Ok(())
}

/// lchown every entry under `root` (and `root`) to root:wheel, not following symlinks.
#[cfg(target_os = "macos")]
// WO-271@v1: repair ownership of an already-installed bundle in place.
fn chown_tree_root(root: &Path) -> Result<()> {
    std::os::unix::fs::lchown(root, Some(0), Some(0))
        .with_context(|| format!("chown root:wheel {}", root.display()))?;
    if std::fs::symlink_metadata(root)?.is_dir() {
        for entry in std::fs::read_dir(root).with_context(|| format!("read {}", root.display()))? {
            chown_tree_root(&entry?.path())?;
        }
    }
    Ok(())
}

/// Recursive copy that preserves file bytes and permission bits (used for the
/// signed gate bundle, whose internal modes must not be rewritten), then makes
/// every copied entry root:wheel. `std::fs::copy` clones on APFS, and a clone made
/// by root keeps the SOURCE owner, so without the chown a Homebrew-owned bundle
/// lands user-owned inside the root-owned install (WO-271).
#[cfg(target_os = "macos")]
// WO-258@v1: recursive copy that preserves modes, for the signed gate bundle.
// WO-271@v1: chown each copied entry to root:wheel without following symlinks.
fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    if src.is_dir() {
        std::fs::create_dir_all(dst).with_context(|| format!("create {}", dst.display()))?;
        for entry in std::fs::read_dir(src).with_context(|| format!("read {}", src.display()))? {
            let entry = entry?;
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        std::fs::copy(src, dst)
            .with_context(|| format!("copy {} to {}", src.display(), dst.display()))?;
    }
    std::os::unix::fs::lchown(dst, Some(0), Some(0))
        .with_context(|| format!("chown root:wheel {}", dst.display()))?;
    Ok(())
}

/// Verify every entry under `root` (and `root` itself), without following
/// symlinks, with the same owner, mode and ACL checks as the root-path refusal.
/// Fails naming the first offending path.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
// WO-271@v1: install-root proves the WHOLE installed bundle, not just the engine.
// WO-276@v1: a verifier must catch write grants even on files with clean modes.
// WO-276: check each installed entry's own ACL and use link metadata for its ownership.
fn verify_tree_root_owned(root: &Path) -> Result<()> {
    let meta =
        std::fs::symlink_metadata(root).with_context(|| format!("stat {}", root.display()))?;
    // WO-276@v1: verify every installed entry before accepting the bundle.
    // WO-276: report the grant on an ACL-writable bundle entry.
    if let Some(clause) = writable_clause(root, &meta) {
        anyhow::bail!(
            "installed gate bundle entry {} {clause}; install-root refuses to leave a \
             non-root-writable file in a root-owned install",
            root.display()
        );
    }
    if meta.is_dir() {
        for entry in std::fs::read_dir(root).with_context(|| format!("read {}", root.display()))? {
            verify_tree_root_owned(&entry?.path())?;
        }
    }
    Ok(())
}

// WO-307: /private/var passes the ancestor check on macOS and lets root create a private runtime directory.
const MACOS_CONSENT_RUNTIME_DIR: &str = "/private/var/bulwark";

/// WO-147@v1: the root-owned runtime consent socket path, shared by the
/// root gate default and the non-root client's preference check.
// WO-307: use the same macOS directory for discovery and for engine-side creation.
fn runtime_consent_socket() -> PathBuf {
    if cfg!(target_os = "macos") {
        Path::new(MACOS_CONSENT_RUNTIME_DIR).join("consent.sock")
    } else {
        PathBuf::from("/run/bulwark/consent.sock")
    }
}

/// Default consent socket path. Root (euid 0) always uses the root-owned runtime
/// dir — `/run/bulwark/consent.sock` (macOS `/private/var/bulwark/consent.sock`) —
/// REGARDLESS of `$XDG_RUNTIME_DIR`, so `ensure_root_parent` actually governs the
/// root default. Non-root keeps `$XDG_RUNTIME_DIR/bulwark-consent.sock`, else
/// `/tmp/bulwark-consent.sock`.
// WO-147@v1: choose the root-owned runtime socket independently of user runtime state.
// WO-307: document the macOS root default under the directory the engine can create.
fn default_consent_socket() -> PathBuf {
    if unsafe { libc::geteuid() } == 0 {
        return runtime_consent_socket();
    }
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir).join("bulwark-consent.sock");
        }
    }
    PathBuf::from("/tmp/bulwark-consent.sock")
}

/// WO-147@v1: the `bulwark consent` client default. A non-root operator
/// answering a root gate (`sudo bulwark run`) must reach the same root-owned
/// runtime socket, so prefer it when its node exists; otherwise keep the
/// per-user default.
fn client_consent_socket() -> PathBuf {
    if unsafe { libc::geteuid() } != 0 {
        let runtime = runtime_consent_socket();
        if socket::bound_path(&runtime).exists() {
            return runtime;
        }
    }
    default_consent_socket()
}

/// `bulwark consent` — operator side: answer one pending request.
// WO-147@v1: connect the operator client to the hardened consent socket default.
fn cmd_consent(socket: Option<PathBuf>, verdict: Option<&str>) -> Result<()> {
    let sock = socket.unwrap_or_else(client_consent_socket);
    let v = match verdict {
        Some(s) => Some(Verdict::parse(s).with_context(|| format!("unrecognized verdict '{s}'"))?),
        None => None,
    };
    let sent = socket::answer_once(&sock, v)?;
    println!("sent: {sent}");
    Ok(())
}

/// WO-145@v2: the enumerated homes owned by `uid`.
// WO-145@v2: require a non-root worker to own an enumerated host home.
fn homes_owned_by_uid(homes: &[String], uid: u32) -> Vec<&str> {
    use std::os::unix::fs::MetadataExt;
    homes
        .iter()
        .filter(|h| {
            std::fs::metadata(h)
                .map(|m| m.uid() == uid)
                .unwrap_or(false)
        })
        .map(|s| s.as_str())
        .collect()
}

/// WO-145@v2: the enumerated home `path` was expanded from, if any — the
/// longest home that equals `path` or is a directory ancestor of it.
// WO-145@v2: retain the source home for expanded-path diagnostics.
fn origin_home<'a>(path: &str, homes: &'a [String]) -> Option<&'a str> {
    homes
        .iter()
        .filter(|h| **h == path || path.starts_with(&format!("{h}/")))
        .max_by_key(|h| h.len())
        .map(|s| s.as_str())
}

/// WO-145@v2: the two stat errors that prove a protect path is absent
/// (NotFound, and ENOTDIR when a component is a regular file) — the same rule
/// the lenient resolver applies, so the pre-flight stat agrees with it.
// WO-145@v2: distinguish absent paths from protection errors that must refuse launch.
fn protect_stat_is_absent(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOTDIR)
}

/// WO-145@v2: the refusal message for an expanded protect path whose stat
/// failed with something other than "absent". Naming the origin home (and that
/// it belongs to a different user) and pointing at absolute --protect turns a
/// bare EACCES/EIO into a diagnosable failure.
// WO-145@v2: explain which expanded home caused a fail-closed stat refusal.
fn describe_g3_stat_error(path: &str, origin: &str, other: bool, err: &std::io::Error) -> String {
    let other_clause = if other {
        " (that home belongs to a different user)"
    } else {
        ""
    };
    format!(
        "cannot stat protected path {path} (expanded from home {origin}){other_clause}: {err}; \
         pass absolute --protect paths for that user's protected files; nothing was run"
    )
}

/// `bulwark ssh user@host --protect <paths> -- <agent>` — the local launcher.
///
/// Enforcement runs on the REMOTE kernel: this bootstraps the remote gate over
/// SSH (it does not inspect the encrypted SSH stream, which would be theatre).
/// The remote gate uses two control lanes — a prompt lane (remote → here) and a
/// verdict lane (here → remote) — kept separate from the agent's own stdio.
///
/// A protected read on the remote host is denied immediately; the prompt
/// surfaces locally, and an `allow-session` reply lets the next read through.
/// This is a prototype-grade trust channel: SSH provides transport + auth, the
/// lanes carry structured control messages, and grants are scoped per
/// identity/session/epoch (see `remote.rs`). It is NOT yet mTLS-hardened and
/// assumes the `bulwark` binary is present on the remote host.
/// Build the remote gate orchestration script. Pure (no I/O) so the inert
/// behavior is regression-locked by a unit test: the hivebus handoff is placed by
/// a SEPARATE ssh session (see `place_hivebus_material`), never woven into this
/// script — so this output does not depend on the hivebus flags at all.
// WO-85@v1: compose streamed remote deployment into the gate bootstrap script.
// WO-87@v1: remove both run and deployment directories on every script exit.
// WO-153@v1: create the remote run directory once before any material is placed.
fn build_remote_run_dir_command(remote_dir: &str) -> String {
    format!("mkdir -m 700 {remote_dir}")
}

/// The run directory, as every command after the one that made it has to check it.
// WO-348@v1: no such script makes, writes or removes anything before this check has passed.
fn run_dir(remote_dir: &str) -> deploy::EarlierDir<'_> {
    deploy::EarlierDir {
        name: "run directory",
        path: remote_dir,
        owner: None,
        on_refusal: "",
    }
}

// WO-149@v1: quote a remote integrity-state path without changing the absent case.
fn remote_state_arg(state: Option<&Path>) -> String {
    match state {
        Some(path) => format!("--state {} ", shell_quote(&path.to_string_lossy())),
        None => String::new(),
    }
}

// WO-317: keep durable decision evidence outside the SSH run directory.
const REMOTE_RECEIPTS_DIR: &str = "/var/lib/bulwark/ssh";

// WO-317: accept only the fixed-width lowercase hex token used by the client.
fn validate_remote_run_id(run_id: &str) -> Result<()> {
    anyhow::ensure!(
        run_id.len() == 32
            && run_id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid SSH receipt run ID: expected 32 lowercase hexadecimal digits"
    );
    Ok(())
}

// WO-317: bind the validated run identifier to its remote evidence path.
fn remote_receipts_path(run_id: &str) -> Result<PathBuf> {
    validate_remote_run_id(run_id)?;
    Ok(Path::new(REMOTE_RECEIPTS_DIR).join(format!("{run_id}.jsonl")))
}

// WO-317: the client reports where the record is; it never reads it back or claims it is complete.
struct RemoteReceiptsNotice<'a> {
    // WO-317: print the same durable location at the beginning and end.
    path: &'a Path,
    // WO-317: stays false on every error return, so those exits carry the warning too.
    ended_normally: bool,
}

// WO-317: report the location after every return from a started session.
impl Drop for RemoteReceiptsNotice<'_> {
    // WO-317: an engine that was cut off cannot report its own loss, so the client says it may have.
    fn drop(&mut self) {
        use std::io::Write;

        // WO-317: a hung-up terminal must not turn the exit notice into a panic.
        let mut stderr = std::io::stderr();
        let path = self.path.display();
        let _ = writeln!(stderr, "[bulwark] remote receipts (exit): {path}");
        if !self.ended_normally {
            let _ = writeln!(stderr, "[bulwark] remote record may be incomplete: {path}");
        }
    }
}

// WO-317: ssh reports a lost link as 255 and a remote shell reports a signal as 128 plus its number.
fn remote_ended_normally(exit_code: Option<i32>, stop_signal: i32) -> bool {
    stop_signal == 0 && matches!(exit_code, Some(0..=128))
}

// WO-317: pass the remote evidence location to the consent engine.
#[allow(clippy::too_many_arguments)]
fn build_gate_script(
    remote_dir: &str,
    prompt_lane: &str,
    verdict_lane: &str,
    remote_invocation: &str,
    deploy_prelude: Option<&str>,
    deploy_cleanup_dir: Option<&str>,
    target: &str,
    protect_args: &str,
    state: Option<&Path>,
    worker_uid: Option<u32>,
    agent: &str,
    // WO-258@v1: opt-in waiver for a remote dev-lane engine at a user-writable path.
    allow_user_writable_engine: bool,
    // WO-317: optional for existing script fixtures that exercise only the lanes.
    receipts: Option<&Path>,
) -> String {
    // WO-317: quote the persistent remote path as a single engine argument.
    let receipts = receipts
        .map(|path| format!("--receipts {} ", shell_quote(&path.to_string_lossy())))
        .unwrap_or_default();
    // WO-49: emit `--worker-uid <uid> ` on the remote sudo line when requested.
    // Empty otherwise, so the script is byte-identical to the pre-WO-49 form when
    // no worker uid is set (the inert regression test depends on this).
    let worker = match worker_uid {
        Some(uid) => format!("--worker-uid {uid} "),
        None => String::new(),
    };
    // WO-50: `sudo env VAR=...` supplies an identity even to remote engines
    // that pass their inherited environment directly through setuid.
    // WO-224@v1: keep old remote engines working with the shared synthetic identity.
    // WO-224: use the same run-directory and login-name rule for anonymous workers.
    let env_prefix = match worker_uid {
        Some(_) => {
            // WO-224@v1: keep the remote run directory as the synthetic home.
            // WO-224: expand one shared name for both login environment variables.
            let WorkerIdentity { home, name } = anonymous_worker_identity(remote_dir.into());
            // WO-209@v1: arm the remote verdict-lane liveness drain. It rides the
            // existing `sudo env` identity prefix (sudo strips exported vars), adds
            // no `run` flag, and only appears on worker dispatches — `bulwark ssh`
            // always resolves a worker uid, direct `bulwark run` never sets it.
            format!(
                "env HOME={} USER={name} LOGNAME={name} {VERDICT_KEEPALIVE_ENV}={REMOTE_VERDICT_KEEPALIVE_SECS} ",
                home.display(),
                name = name.to_string_lossy()
            )
        }
        None => String::new(),
    };
    // WO-317: forward the debug-only writer fault through sudo for localhost tests.
    #[cfg(feature = "fault-injection")]
    let env_prefix = if !receipts.is_empty()
        && !env_prefix.is_empty()
        && std::env::var_os("BULWARK_TEST_LOG_WRITER_BLOCK").is_some()
    {
        format!("{env_prefix}BULWARK_TEST_LOG_WRITER_BLOCK=1 ")
    } else {
        env_prefix
    };
    let remote_invocation = invocation_with_worker_env(remote_invocation, &env_prefix);
    let state = remote_state_arg(state);
    // WO-348@v1: learn from the prelude whether an earlier connection made the deploy directory.
    let staging = deploy_cleanup_dir.map(|dir| {
        let prelude = deploy_prelude.unwrap_or_default();
        deploy::Staging::new(dir, prelude)
    });
    let deploy_prelude = deploy_prelude.map(|s| format!("{s}\n")).unwrap_or_default();
    // WO-222@v2: only include a streamed directory after its mkdir succeeded.
    // WO-348@v1: and a directory from an earlier connection only after its check succeeded.
    let deploy_init = staging.map_or("", |stage| stage.owned_init());
    // WO-348@v1: the run directory has passed by then, so a refused staged gate takes it along.
    let remove_run = format!(
        "  sudo -n rm -rf {remote_dir} 2>/dev/null || rm -rf {remote_dir} 2>/dev/null || true\n"
    );
    let staged = staging
        .filter(|stage| stage.earlier)
        .map(|stage| deploy::staged_dir(stage.dir, &remove_run));
    // WO-348@v1: cleanup tests both directories again, at the moment it removes them.
    let remove = deploy::private_dir_removal(&cleanup_targets(remote_dir, deploy_cleanup_dir));
    // WO-258@v1: the waiver is opt-in and absent by default, so the default script
    // is byte-identical to the pre-waiver form; when set it emits one token.
    let waiver = if allow_user_writable_engine {
        " --allow-user-writable-engine"
    } else {
        ""
    };

    // `mkdir {dir}` (NOT `-p`) so a pre-existing directory at the run path is a
    // hard error under `set -e` — combined with the unguessable random suffix in
    // `{dir}`, an attacker cannot pre-create the run directory to squat the
    // lanes. `mkfifo` without `2>/dev/null || true` then fails closed if the
    // verdict/prompt FIFO already exists, so the gate never adopts a FIFO it did
    // not create (which an attacker could otherwise read prompts from or write
    // forged verdicts into to self-answer the off-band consent).
    // WO-153@v1: the exclusive mkdir now runs before material placement; this
    // script accepts only the same login user's directory before creating lanes.
    // WO-192@v1: hold both FIFO ends across removal to release blocked control opens.
    // WO-192@v2: confine fatal dash opens; macOS sh hangs on command exec in EXIT traps.
    // WO-222@v2: initialize streamed directory ownership before installing cleanup.
    // WO-348@v1: every refusal of the run directory comes before the trap, so it removes nothing.
    // WO-348@v1: superseded: a taken lane is refused after the trap, which removes our directories.
    let body = format!(
        r#"set -e
{deploy_init}{remove}
cleanup() {{
  rc=$?
  trap - EXIT INT TERM HUP
  # WO-192@v2: confine fatal dash opens; macOS sh hangs on command exec in EXIT traps.
  # WO-348@v1: check the run directory again before anything in it is opened or removed.
  ( if private_dir {remote_dir} "$login_uid"; then
      if [ -p {pl} ] && [ ! -h {pl} ]; then
        exec 8<>{pl}
      fi
      if [ -p {vl} ] && [ ! -h {vl} ]; then
        exec 9<>{vl}
      fi
    fi
    remove_private_dirs
  ) 2>/dev/null || true
  # WO-348@v1: a second pass, for the case that a failed open has ended the first one.
  remove_private_dirs
  exit "$rc"
}}
trap cleanup EXIT INT TERM HUP
# WO-348@v1: refuse a taken lane only now, so that the cleanup removes our directories.
for lane in {pl} {vl}; do
  if [ -e "$lane" ] || [ -h "$lane" ]; then
    echo "[bulwark] run directory refused: $lane already exists" >&2
    exit 73
  fi
done
mkfifo -m 600 {pl} {vl}
{deploy}{invoke} run --consent remote --host-label {hl} \
  --prompt-out {pl} --verdict-in {vl} \
  {state}{worker}{receipts}{protect}{waiver} -- {agent}
"#,
        pl = prompt_lane,
        vl = verdict_lane,
        deploy = deploy_prelude,
        invoke = remote_invocation,
        hl = shell_quote(target),
        state = state,
        worker = worker,
        protect = protect_args,
        agent = agent,
        waiver = waiver,
    );
    // WO-348@v1: the run directory first, then a staged gate, and only then the script above.
    deploy::earlier_dir_command(&run_dir(remote_dir), staged.as_ref(), &body)
}

/// WO-25: build the remote script for `bulwark ssh --hardened`. Unlike the
/// consent script, hardened mode is non-interactive and crash-safe: the remote
/// `bulwark run --hardened` applies a Landlock floor then *becomes* the agent (no
/// supervisor, no consent lanes). So there are no FIFOs, no `--consent remote`, no
/// prompt/verdict machinery — just the floor and the agent. Pure (no I/O) so the
/// exact bytes are pinned by a unit test.
// WO-149@v1: compose optional remote state with hardened mode arguments once.
fn hardened_remote_args(allow_args: &str, state: Option<&Path>, no_base_set: bool) -> String {
    let no_base = if no_base_set { "--no-base-set " } else { "" };
    format!("{}{no_base}{allow_args}", remote_state_arg(state))
}

// WO-222@v2: launch with the gate already staged by the Landlock preflight.
// WO-348@v1: superseded: this script stages a streamed gate itself and checks an earlier one.
fn build_hardened_gate_script(
    remote_dir: &str,
    remote_invocation: &str,
    // WO-348@v1: the directory comes with the shell text that creates or checks it.
    staging: Option<deploy::Staging>,
    run_args: &str,
    agent: &str,
    // WO-258@v1: opt-in waiver for a remote dev-lane engine at a user-writable path.
    allow_user_writable_engine: bool,
) -> String {
    // WO-222@v2: reserve the run directory before arming its cleanup.
    let create = deploy::remote_dir_create(remote_dir);
    // WO-222@v2: on refusal discard only the previously staged deployment.
    // WO-348@v1: and only if it still is that deployment; a streamed one does not exist yet.
    let create = match staging {
        Some(stage) if stage.earlier => format!(
            "(\n{create}\n) || {{\nrm -rf {} 2>/dev/null || true\nexit 73\n}}",
            stage.dir
        ),
        _ => create,
    };
    // WO-348@v1: an inherited flag must not arm the cleanup of a directory that is not checked.
    let (deploy_init, deploy_prelude) = match staging {
        Some(stage) => (stage.owned_init(), format!("{}\n", stage.prelude)),
        None => ("", String::new()),
    };
    // WO-348@v1: cleanup tests both directories again, at the moment it removes them.
    let remove =
        deploy::private_dir_removal(&cleanup_targets(remote_dir, staging.map(|stage| stage.dir)));
    // WO-258@v1: emit the waiver token only when requested, so the default script
    // stays unchanged.
    let waiver = if allow_user_writable_engine {
        " --allow-user-writable-engine"
    } else {
        ""
    };
    // WO-348@v1: nothing runs between the staging or the check and the gate.
    let body = format!(
        r#"{deploy_init}{create}
{remove}
cleanup() {{
  rc=$?
  trap - EXIT INT TERM HUP
  remove_private_dirs
  exit "$rc"
}}
trap cleanup EXIT INT TERM HUP
{deploy_prelude}{invoke} run --hardened {args}{waiver} -- {agent}
"#,
        invoke = remote_invocation,
        args = run_args,
        agent = agent,
        // WO-258@v1: the {waiver} token above and this matching arg join the opt-in waiver into the run line.
        waiver = waiver,
    );
    // WO-348@v1: an earlier gate's directory is checked before this script does anything.
    deploy::staged_command(staging, &body)
}

// WO-85@v1: run Landlock preflight through the selected streamed deployment.
// WO-87@v1: clean a streamed deployment when preflight fails.
// WO-222@v2: a streamed preflight may clean only its own deployment.
// WO-348@v1: a streamed copy goes with every preflight, an earlier gate only with a failed one.
fn build_hardened_preflight_script(
    remote_invocation: &str,
    // WO-348@v1: absent for an installed gate, which needs neither staging nor cleanup.
    staging: Option<deploy::Staging>,
) -> String {
    let Some(stage) = staging else {
        return format!("set -e\n{remote_invocation} landlock-check\n");
    };
    // WO-222@v2: cleanup needs mkdir confirmation only for streamed deployments.
    // WO-348@v1: superseded: an earlier directory needs its check before any cleanup too.
    let only_failed = if stage.earlier {
        r#"[ "$rc" -ne 0 ] && "#
    } else {
        ""
    };
    // WO-348@v1: no command here needs sudo, the login user owns all that it may remove.
    let body = format!(
        r#"{deploy_init}{remove}
cleanup() {{
  rc=$?
  trap - EXIT INT TERM HUP
  if {only_failed}[ -n "$deploy_owned" ]; then
    # WO-348@v1: this checks the directory again, before anything in it is removed.
    remove_private_dirs
  fi
  exit "$rc"
}}
trap cleanup EXIT INT TERM HUP
{prelude}
{remote_invocation} landlock-check
"#,
        // WO-348@v1: an earlier directory has passed its check by then, a new one is not made yet.
        deploy_init = stage.owned_init(),
        remove = deploy::plain_dir_removal(stage.dir),
        prelude = stage.prelude,
    );
    // WO-348@v1: like the launch, it starts with the check of an earlier gate's directory.
    deploy::staged_command(staging, &body)
}

// WO-87@v1: collect remote artifacts that teardown must remove together.
fn cleanup_targets(remote_dir: &str, deploy_cleanup_dir: Option<&str>) -> String {
    match deploy_cleanup_dir {
        // WO-348@v1: name the deploy directory only once this script has created or checked it.
        Some(dir) => format!("{remote_dir} ${{deploy_owned:+{dir}}}"),
        None => remote_dir.to_string(),
    }
}

// WO-50@v1: place worker identity variables inside sudo's remote invocation.
fn invocation_with_worker_env(remote_invocation: &str, env_prefix: &str) -> String {
    if env_prefix.is_empty() {
        return remote_invocation.to_string();
    }
    if let Some(rest) = remote_invocation.strip_prefix("sudo -n ") {
        return format!("sudo -n {env_prefix}{rest}");
    }
    if let Some(rest) = remote_invocation.strip_prefix("sudo ") {
        return format!("sudo {env_prefix}{rest}");
    }
    format!("{env_prefix}{remote_invocation}")
}

// WO-209@v1: client-side SSH keepalive. After a silent network drop the local
// ssh sessions notice the dead peer within INTERVAL * COUNT_MAX seconds instead
// of waiting for the OS TCP keepalive (Linux default ~2h11m). The REMOTE drain
// bound is the verdict-lane liveness window below, not this option.
const SSH_SERVER_ALIVE_INTERVAL_SECS: &str = "5";
const SSH_SERVER_ALIVE_COUNT_MAX: &str = "3";

// WO-209@v1: three missed heartbeats mirror the SSH count-max.
// WO-209: the gate sends probes every 5 s and measures its 15 s window
// from the newest confirmed probe's issue time, using its own clock.
#[cfg_attr(not(any(test, target_os = "linux")), allow(dead_code))]
const REMOTE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
const REMOTE_VERDICT_KEEPALIVE_SECS: u64 = 15;
// WO-209@v1: the dispatcher arms the remote watchdog through this environment
// variable inside the existing `sudo env` identity prefix — no new `run` flag,
// so the emitted gate line stays compatible with older remote engines.
const VERDICT_KEEPALIVE_ENV: &str = "BULWARK_VERDICT_KEEPALIVE";
// WO-209@v1: a comment-shaped liveness line: every existing verdict parser
// (remote::parse_verdict_reply) skips it, so old engines ignore it and the
// consent message format is unchanged.
const REMOTE_KEEPALIVE_LINE: &str = "# bulwark-keepalive";
// WO-209@v1: watchdog poll granularity, part of REMOTE_STOP_BOUND's polling allowance.
// WO-209: the watchdog now runs only on the supervised Linux gate.
#[cfg(target_os = "linux")]
const REMOTE_KEEPALIVE_WATCHDOG_POLL: Duration = Duration::from_millis(100);

// WO-209: docs/remote.md's end-to-end stop bound, from a local stop or a lost link
// to the last supervised remote process gone: the 15 s liveness window, the gate's
// existing 2 s grace and 2 s SIGTERM-to-kill drain, under 1 s of watchdog and
// event-loop polling, and 5 s headroom for a loaded host. A unit test pins this
// sum against the gate's own drain constants so the documented number cannot drift.
// WO-333@v1: share the existing 25-second stop bound with the client result wait.
const REMOTE_STOP_BOUND: Duration = Duration::from_secs(25);

// WO-209: a probe the full prompt queue refused waits here (its issue stamp in ms)
// and goes out ahead of the next queued record; this value means none is waiting.
#[cfg(any(test, target_os = "linux"))]
const NO_PARKED_PROBE: u64 = u64::MAX;

// WO-209: the one probe wire form, shared by the watchdog and the prompt sink.
#[cfg(any(test, target_os = "linux"))]
fn remote_probe_line(stamp: u64) -> String {
    format!("{REMOTE_KEEPALIVE_LINE} {stamp}\n")
}

// WO-209: one watchdog decision, kept pure so its expiry arithmetic is unit-tested.
#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, PartialEq, Eq)]
enum LivenessStep {
    // WO-209: the newest echoed probe was issued a full window ago: drain.
    Expire,
    // WO-209: issue a probe stamped on the gate's own clock; the next one is due at `next`.
    Probe { stamp: u64, next: Duration },
    // WO-209: neither expiry nor a probe is due yet.
    Wait,
}

// WO-209: expiry counts from the issue time of the newest echoed probe
// (`confirmed`), so a late echo can never push the deadline past the window, and
// a confirmation sampled ahead of `elapsed` saturates instead of wrapping.
#[cfg(any(test, target_os = "linux"))]
fn liveness_step(
    elapsed: Duration,
    confirmed: Duration,
    next_probe: Duration,
    timeout: Duration,
) -> LivenessStep {
    if elapsed.saturating_sub(confirmed) >= timeout {
        LivenessStep::Expire
    } else if elapsed >= next_probe {
        LivenessStep::Probe {
            stamp: elapsed.as_millis() as u64,
            next: elapsed + REMOTE_KEEPALIVE_INTERVAL,
        }
    } else {
        LivenessStep::Wait
    }
}

// WO-209@v1: set by the launcher's signal handler (async-signal-safe store only);
// the session wait loop does the teardown. 0 means no stop signal arrived.
static SSH_STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

// WO-209@v1: async-signal-safe: only record which signal arrived.
extern "C" fn on_ssh_stop_signal(sig: libc::c_int) {
    SSH_STOP_SIGNAL.store(sig, Ordering::SeqCst);
}

// WO-209@v1: a SIGTERM/SIGINT/SIGHUP to the LOCAL `bulwark ssh` pid must close
// the ssh transports instead of orphaning them (the verified WO-209 leak). Only
// the ssh dispatcher installs these; local `bulwark run` is untouched.
// WO-332@v1: share signal setup with the scoped download handlers.
fn install_ssh_stop_handlers() {
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        let _ = set_ssh_stop_handler(sig, std::ptr::null_mut());
    }
}

// WO-332@v1: allow download setup to save and restore the prior signal action.
fn set_ssh_stop_handler(
    signal: libc::c_int,
    previous: *mut libc::sigaction,
) -> std::io::Result<()> {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = on_ssh_stop_signal as extern "C" fn(libc::c_int) as usize;
    action.sa_flags = 0;
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
        // WO-332@v1: let the caller register cleanup only after sigaction succeeds.
        if libc::sigaction(signal, &action, previous) == -1 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

// WO-209@v1: one option set for every long-lived ssh session (primary, prompt,
// verdict): host-key policy plus the keepalive that bounds silent-drop detection.
fn ssh_session_options() -> Vec<String> {
    vec![
        "-o".into(),
        "StrictHostKeyChecking=accept-new".into(),
        "-o".into(),
        format!("ServerAliveInterval={SSH_SERVER_ALIVE_INTERVAL_SECS}"),
        "-o".into(),
        format!("ServerAliveCountMax={SSH_SERVER_ALIVE_COUNT_MAX}"),
    ]
}

// WO-209@v1: on Linux, ssh sessions must not outlive a SIGKILLed launcher: the
// kernel signals them when the parent dies. macOS has no pdeathsig; there the
// remote liveness watchdog is the bound (the orphaned sessions carry no
// heartbeats, so the remote gate still drains).
#[cfg(target_os = "linux")]
fn ssh_pdeathsig(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    let parent = std::process::id();
    unsafe {
        cmd.pre_exec(move || {
            // WO-209: restore the default before arming the parent-death signal.
            // The inherited launcher handler would swallow it before exec.
            if libc::signal(libc::SIGTERM, libc::SIG_DFL) == libc::SIG_ERR {
                return Err(std::io::Error::last_os_error());
            }
            // WO-209: unblock SIGTERM even if the launcher inherited it blocked.
            let mut unblocked: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut unblocked);
            libc::sigaddset(&mut unblocked, libc::SIGTERM);
            if libc::sigprocmask(libc::SIG_UNBLOCK, &unblocked, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // WO-209@v1: close the fork/prctl race if the parent already died.
            if libc::getppid() != parent as libc::pid_t {
                // WO-209: refuse to exec an orphan even in the fork/prctl gap.
                libc::_exit(128 + libc::SIGTERM);
            }
            Ok(())
        });
    }
}

// WO-209@v1: non-Linux launchers rely on the remote liveness drain instead.
#[cfg(not(target_os = "linux"))]
fn ssh_pdeathsig(_cmd: &mut std::process::Command) {}

// WO-209@v1: every ssh session starts from the shared keepalive option set and
// the parent-death bound; callers add -tt (before the host), host and command.
fn ssh_session_command() -> std::process::Command {
    let mut cmd = std::process::Command::new("ssh");
    cmd.args(ssh_session_options());
    ssh_pdeathsig(&mut cmd);
    cmd
}

// WO-85@v1: stream an optional deployment payload into the remote bootstrap.
// WO-332@v1: pass the already open gate file to SSH stdin.
fn spawn_remote_script(
    target: &str,
    remote_script: &str,
    // WO-332@v1: the caller resolves and opens any streamed payload.
    payload: Option<std::fs::File>,
    allocate_tty: bool,
) -> Result<std::process::Child> {
    // WO-209@v1: shared keepalive + parent-death options; -tt stays before the host.
    let mut cmd = ssh_session_command();
    if allocate_tty {
        cmd.arg("-tt");
    }
    cmd.arg(target).arg(remote_script);
    // WO-332@v1: use the same verified inode even after staging cleanup.
    if let Some(payload) = payload {
        cmd.stdin(payload);
    } else {
        cmd.stdin(std::process::Stdio::null());
    }
    cmd.spawn()
        .with_context(|| format!("cannot ssh to {target}"))
}

// WO-85@v1: wait for a streamed remote bootstrap and preserve its exit status.
// WO-332@v1: forward the open gate file for synchronous launches.
fn run_remote_script_status(
    target: &str,
    remote_script: &str,
    // WO-332@v1: accept the same payload type as the asynchronous launch.
    payload: Option<std::fs::File>,
    allocate_tty: bool,
) -> Result<std::process::ExitStatus> {
    let mut child = spawn_remote_script(target, remote_script, payload, allocate_tty)?;
    child.wait().context("remote session failed")
}

/// WO-29: optional hivebus key material to carry to the remote at dispatch.
/// Both fields default-off; when neither is set, `bulwark ssh` behaves exactly as
/// before (no key handoff, byte-identical remote script).
#[derive(Clone, Copy, Default)]
struct HivebusDispatch<'a> {
    /// Local file with the architect's base64 ed25519 PUBLIC key to relay.
    architect_pub: Option<&'a Path>,
    /// Generate + place a fresh per-dispatch worker seed, print its fingerprint.
    worker_seed_generate: bool,
}

// WO-29@v1: keep dispatch-time key handoff inert unless explicitly requested.
impl HivebusDispatch<'_> {
    // WO-29@v1: distinguish an untouched dispatch from either key handoff mode.
    /// True when no hivebus handoff was requested — the feature stays fully inert.
    fn is_inert(&self) -> bool {
        self.architect_pub.is_none() && !self.worker_seed_generate
    }
}

// WO-25@v1: carry hardened remote dispatch options without a positional argument list.
/// Arguments for `bulwark ssh`. A struct (not a long positional list) because the
/// command grew several modes — deny-list consent, hivebus handoff, worker-uid
/// drop, and the WO-25 hardened floor.
struct SshArgs<'a> {
    target: &'a str,
    protect: &'a [String],
    hardened: bool,
    allow: &'a [String],
    no_base_set: bool,
    auto: Option<&'a str>,
    deploy_mode: deploy::DeployMode,
    hivebus: HivebusDispatch<'a>,
    // WO-315: carry the local dispatch receipt destination.
    receipts: Option<&'a Path>,
    worker_uid: Option<u32>,
    auto_worker_uid: bool,
    // WO-258@v1: waiver for the REMOTE engine (development deploy lanes only).
    allow_user_writable_engine: bool,
    // WO-149@v1: forward a test-isolated integrity state path to remote runs.
    state: Option<&'a Path>,
    command: &'a [String],
}

// WO-110@v4: a consent worker must not be root or own its consent FIFOs.
// WO-114@v2: this covers --auto too; the verdict lane accepts any well-formed allow
// line, so a lane-owning agent could answer its own `--auto deny`.
fn remote_consent_worker_uid(
    target: &str,
    worker_uid: Option<u32>,
    auto_worker_uid: bool,
    run_id: u32,
) -> Result<u32> {
    let remedy = "use --auto-worker-uid or --worker-uid with a non-root uid different from the SSH login uid";
    let explicit_worker = if auto_worker_uid {
        None
    } else {
        match worker_uid {
            Some(uid) if uid != 0 => Some(uid),
            _ => anyhow::bail!("refusing remote consent: {remedy}"),
        }
    };

    let login = run_remote_capture(target, "id -u").with_context(|| {
        format!("refusing remote consent: cannot query SSH login uid on {target}; {remedy}")
    })?;
    let login_uid = if !login.is_empty() && login.bytes().all(|b| b.is_ascii_digit()) {
        login.parse::<u32>().ok()
    } else {
        None
    }
    .with_context(|| {
        format!("refusing remote consent: invalid SSH login uid on {target}; {remedy}")
    })?;

    let uid = match explicit_worker {
        Some(uid) => uid,
        None => pick_remote_worker_uid(target, run_id).with_context(|| {
            format!("refusing remote consent: cannot resolve worker uid; {remedy}")
        })?,
    };
    if uid == 0 || uid == login_uid {
        anyhow::bail!(
            "refusing remote consent: worker uid {uid} can access the lanes \
             owned by SSH login uid {login_uid}; {remedy}"
        );
    }
    Ok(uid)
}

// WO-182@v1: bound remote FIFO discovery without falling through on absence.
const REMOTE_LANE_WAIT_ATTEMPTS: u16 = 100;
// WO-182@v1: retain the existing ten-second discovery window in named form.
const REMOTE_LANE_WAIT_INTERVAL: &str = "0.1";
// WO-182@v1: share the missing-lane sentinel between the shell and its watcher.
const REMOTE_LANE_ABSENT_EXIT_CODE: i32 = 74;
// WO-182@v1: observe control-session failure without blocking on the primary gate.
const REMOTE_CONTROL_POLL_INTERVAL: Duration = Duration::from_millis(10);
// WO-182@v1: allow the primary SSH session to report a gate that just closed its FIFOs.
// WO-333@v1: retain the release grace for lane exits before clean prompt EOF.
const REMOTE_CONTROL_EXIT_GRACE: Duration = Duration::from_secs(2);
// WO-333@v1: allow the remote stop bound plus five seconds for cleanup after clean prompt EOF.
const REMOTE_RESULT_WAIT_BOUND: Duration = Duration::from_secs(REMOTE_STOP_BOUND.as_secs() + 5);

/// Build the command of one lane: check the run directory, wait for the FIFO in it,
/// then run `open`, the shell text that opens the lane.
// WO-182@v1: make a missing or non-FIFO remote lane a terminal launcher error.
// WO-348@v1: it returns the whole command, so a lane is neither sought nor opened before the check.
fn build_remote_lane_wait(fifo: &str, attempts: u16, interval: &str, open: &str) -> String {
    let remote_dir = fifo.rsplit_once('/').expect("absolute remote lane").0;
    // WO-348@v1: a finished run leaves no directory, so wait as for a lane until its result is in.
    let wait_if_gone = format!(
        r#"  i=0
  while [ "$dir_entry" = missing ] && [ "$i" -lt {attempts} ]; do
    i=$((i + 1))
    sleep {interval}
  done
"#
    );
    let fifo = shell_quote(fifo);
    let absent_code = REMOTE_LANE_ABSENT_EXIT_CODE;
    // WO-348@v1: all of this runs only after the run directory has passed.
    let body = format!(
        r#"# WO-182@v1: bound FIFO discovery and refuse absence after the deadline.
i=0
while [ "$i" -lt {attempts} ]; do
  [ -p {fifo} ] && break
  i=$((i + 1))
  sleep {interval}
done
# WO-182@v1: stop instead of letting a following command create or miss the lane.
[ -p {fifo} ] || {{ echo "[bulwark] remote FIFO did not appear: {fifo}" >&2; exit {absent_code}; }}
{open}"#
    );
    // WO-348@v1: both lanes refuse the run directory in the same words as the gate.
    let dir = deploy::EarlierDir {
        on_refusal: &wait_if_gone,
        ..run_dir(remote_dir)
    };
    deploy::earlier_dir_command(&dir, None, &body)
}

// WO-182@v1: read prompts only after the existing FIFO passes the bounded wait.
fn build_remote_prompt_reader(fifo: &str, attempts: u16, interval: &str) -> String {
    // WO-348@v1: hand over only the open; the check and the wait come before it.
    let open = format!(
        "# WO-182@v1: stream only the verified existing prompt FIFO.\nexec cat {}",
        shell_quote(fifo)
    );
    build_remote_lane_wait(fifo, attempts, interval, &open)
}

// WO-182@v1: stream verdicts through an existing FIFO without O_CREAT redirection.
fn build_remote_verdict_writer(fifo: &str, attempts: u16, interval: &str) -> String {
    // WO-182@v1: GNU dd spells the no-create conversion as conv=nocreat.
    // WO-348@v1: hand over only the open; the check and the wait come before it.
    let open = format!(
        "# WO-182@v1: GNU dd accepts nocreat as a conversion, preserving fail-closed removal.\n\
         while IFS= read -r l; do printf '%s\\n' \"$l\"; done | \
         dd bs=1 of={} conv=nocreat status=none",
        shell_quote(fifo)
    );
    build_remote_lane_wait(fifo, attempts, interval, &open)
}

// WO-182@v1: reap every SSH session before returning any control-watch failure.
fn stop_remote_gate_and_controls(
    gate: &mut std::process::Child,
    prompt_reader: &mut std::process::Child,
    verdict_writer: &mut std::process::Child,
) {
    let _ = gate.kill();
    let _ = prompt_reader.kill();
    let _ = verdict_writer.kill();
    let _ = gate.wait();
    let _ = prompt_reader.wait();
    let _ = verdict_writer.wait();
}

// WO-182@v1: fail absent lanes immediately and let normal teardown report gate status.
// WO-209@v1: `Ok(None)` reports a local stop signal — the transports were reaped
// here and the remote tree drains through the gate's own shutdown, not a new kill.
// WO-333@v1: give clean prompt EOF a bounded result wait while keeping other lane exits on the release grace.
fn wait_remote_gate_and_controls(
    gate: &mut std::process::Child,
    prompt_reader: &mut std::process::Child,
    verdict_writer: &mut std::process::Child,
) -> Result<Option<std::process::ExitStatus>> {
    // WO-333@v1: retain the first ordinary lane exit and independently track clean prompt EOF.
    let mut pending_exit = None;
    let mut result_deadline = None;
    // WO-348@v1: a lane that refuses the run directory fails the launch, also after a clean result.
    let mut refused_lane = None;

    // WO-333@v1: route every failure through transport reaping and the final stop check.
    let failure = 'watch: loop {
        // WO-209@v1: a trapped SIGTERM/SIGINT/SIGHUP closes all three ssh sessions
        // promptly; the remote gate drains via SIGHUP (pty) or the liveness window.
        if SSH_STOP_SIGNAL.load(Ordering::SeqCst) != 0 {
            stop_remote_gate_and_controls(gate, prompt_reader, verdict_writer);
            return Ok(None);
        }
        // WO-333@v1: defer poll errors to the same cleanup path as lane failures.
        let gate_status = match gate.try_wait().context("poll remote gate session") {
            Ok(status) => status,
            Err(error) => break error,
        };

        // WO-333@v1: poll both lanes before accepting a result so either absence sentinel can win.
        for (lane, outcome) in [
            ("prompt", prompt_reader.try_wait()),
            ("verdict", verdict_writer.try_wait()),
        ] {
            let status = match outcome.with_context(|| format!("poll remote {lane} lane")) {
                Ok(Some(status)) => status,
                Ok(None) => continue,
                Err(error) => break 'watch error,
            };
            if status.code() == Some(REMOTE_LANE_ABSENT_EXIT_CODE) {
                break 'watch anyhow::anyhow!(
                    "remote {lane} lane closed before the gate (status {status})"
                );
            }
            // WO-348@v1: keep the refusal, and leave the gate the usual grace to report its own.
            if status.code() == Some(deploy::DIR_REFUSED_EXIT_CODE) {
                refused_lane.get_or_insert((lane, status));
            }
            // WO-333@v1: only prompt EOF can replace the short grace with the result wait.
            if lane == "prompt" && status.success() {
                result_deadline
                    .get_or_insert_with(|| std::time::Instant::now() + REMOTE_RESULT_WAIT_BOUND);
            } else {
                pending_exit.get_or_insert_with(|| {
                    (
                        lane,
                        status,
                        std::time::Instant::now() + REMOTE_CONTROL_EXIT_GRACE,
                    )
                });
            }
        }

        // WO-333@v1: an observed gate result wins over ordinary lane exits.
        if let Some(status) = gate_status {
            if SSH_STOP_SIGNAL.load(Ordering::SeqCst) != 0 {
                stop_remote_gate_and_controls(gate, prompt_reader, verdict_writer);
                return Ok(None);
            }
            // WO-348@v1: a failed gate keeps its code; a success does not outweigh a refused lane.
            if let Some((lane, refusal)) = refused_lane.filter(|_| status.success()) {
                break anyhow::anyhow!(
                    "remote {lane} lane closed before the gate (status {refusal})"
                );
            }
            return Ok(Some(status));
        }

        // WO-333@v1: use the prompt deadline when present and preserve the release lane diagnostic otherwise.
        let now = std::time::Instant::now();
        let wait = if let Some(deadline) = result_deadline {
            if now >= deadline {
                break anyhow::anyhow!(
                    "remote run ended but its result was not received within {} seconds",
                    REMOTE_RESULT_WAIT_BOUND.as_secs()
                );
            }
            (deadline - now).min(REMOTE_CONTROL_POLL_INTERVAL)
        } else if let Some((lane, status, deadline)) = pending_exit {
            if now >= deadline {
                break anyhow::anyhow!(
                    "remote {lane} lane closed before the gate (status {status})"
                );
            }
            (deadline - now).min(REMOTE_CONTROL_POLL_INTERVAL)
        } else {
            REMOTE_CONTROL_POLL_INTERVAL
        };
        std::thread::sleep(wait);
    };

    // WO-333@v1: a process-group stop can close a lane between the initial signal check and reaping.
    stop_remote_gate_and_controls(gate, prompt_reader, verdict_writer);
    if SSH_STOP_SIGNAL.load(Ordering::SeqCst) != 0 {
        return Ok(None);
    }
    Err(failure)
}

// WO-315: distinguish the shared root default from paths picked by the caller or user environment.
#[derive(Debug, PartialEq, Eq)]
enum SshReceiptsPath {
    // WO-315: an explicit sink takes precedence regardless of effective uid.
    Explicit(PathBuf),
    // WO-315: defer root state directory creation and naming to the shared helper.
    RootDefault,
    // WO-315: preserve the per-user filename and directory creation behavior.
    UserDefault(PathBuf),
}

// WO-315: resolve the local destination without touching the filesystem.
fn ssh_receipts_path(
    euid: u32,
    explicit: Option<&Path>,
    xdg_state_home: Option<&Path>,
    home: Option<&Path>,
) -> Result<SshReceiptsPath> {
    if let Some(path) = explicit {
        return Ok(SshReceiptsPath::Explicit(path.to_path_buf()));
    }
    // WO-315: a privileged default must be independent of the caller's environment.
    if euid == 0 {
        return Ok(SshReceiptsPath::RootDefault);
    }
    // WO-315: treat an empty XDG_STATE_HOME like an unset variable.
    let state = match xdg_state_home.filter(|path| !path.as_os_str().is_empty()) {
        Some(path) => path.to_path_buf(),
        None => home
            .filter(|path| !path.as_os_str().is_empty())
            .context("set XDG_STATE_HOME, HOME, or --receipts for SSH dispatch receipts")?
            .join(".local/state"),
    };
    // WO-315: retain the existing per-user path bytes.
    Ok(SshReceiptsPath::UserDefault(
        state.join("bulwark/ssh-receipts.jsonl"),
    ))
}

// WO-315: prepare the default directory and apply existing privileged receipt checks.
fn prepare_ssh_receipts(explicit: Option<&Path>) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;

    // WO-315: use the same effective uid for selection and explicit-path validation.
    let euid = unsafe { libc::geteuid() };
    // WO-315: only the default path may create parent directories.
    match ssh_receipts_path(
        euid,
        explicit,
        std::env::var_os("XDG_STATE_HOME").as_deref().map(Path::new),
        std::env::var_os("HOME").as_deref().map(Path::new),
    )? {
        // WO-315: explicit root sinks still require the full privileged check.
        SshReceiptsPath::Explicit(path) if euid == 0 => check_run_receipts_path(&path),
        SshReceiptsPath::Explicit(path) => Ok(path),
        // WO-315: use the engine state directory and a distinct SSH filename prefix.
        SshReceiptsPath::RootDefault => default_state_receipts("ssh"),
        SshReceiptsPath::UserDefault(path) => {
            // WO-315: the default always includes a bulwark directory.
            let dir = path.parent().expect("default SSH receipts have a parent");
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .with_context(|| {
                    format!("cannot create SSH receipts directory {}", dir.display())
                })?;
            Ok(path)
        }
    }
}

// WO-332@v1: stream the verified gate into the supervised SSH session.
// WO-9@v1: coordinate the remote gate and its prompt and verdict lanes.
fn cmd_ssh(args: SshArgs) -> Result<i32> {
    use std::io::{BufRead, BufReader, Write};

    let SshArgs {
        target,
        protect,
        hardened,
        allow,
        no_base_set,
        auto,
        deploy_mode,
        hivebus,
        // WO-315: consume the local path only for a requested dispatch receipt.
        receipts,
        worker_uid,
        auto_worker_uid,
        allow_user_writable_engine,
        state,
        command,
    } = args;

    if command.is_empty() {
        anyhow::bail!("no command given");
    }

    // WO-25: hardened is allow-list (Landlock floor); the default path is deny-list
    // (fanotify + consent). The modes are opposite — reject mixing them, and route
    // hardened to its own (consent-free, crash-safe) dispatch.
    if hardened {
        if !protect.is_empty() {
            anyhow::bail!("--hardened uses --allow grants on the remote, not --protect");
        }
        if allow.is_empty() {
            anyhow::bail!("--hardened requires at least one --allow <glob>");
        }
        reject_widening_hardened_grants(allow)?;
        return cmd_ssh_hardened(
            target,
            allow,
            no_base_set,
            deploy_mode,
            state,
            command,
            allow_user_writable_engine,
        );
    }
    if protect.is_empty() {
        anyhow::bail!("--protect is required (or use --hardened with --allow)");
    }

    // WO-315: an automatically resolved uid alone does not request a file receipt.
    let record_dispatch = !hivebus.is_inert() || worker_uid.is_some();

    // A unique run dir on the remote host holds the two lane FIFOs. The name
    // carries an UNGUESSABLE random token (not just the local pid): the dir lives
    // in world-writable /tmp on the remote, so a predictable name would let a
    // local attacker pre-create the verdict FIFO and self-answer the off-band
    // consent. With a random suffix the attacker cannot pre-create the path, and
    // the gate script's `mkdir` (no -p) + `mkfifo` (no `|| true`) fail closed if
    // the path is somehow occupied.
    let run_id = std::process::id();
    // WO-110@v4: refuse unsafe worker identities before any remote deployment.
    // WO-114@v2: --auto is no longer exempt; every consent dispatch runs the agent
    // as a uid that cannot open the lanes, so `--auto deny` is a real boundary.
    // WO-50: `--auto-worker-uid` resolves a fresh anonymous uid ON THE REMOTE
    // inside this check and flows it into the SAME path `--worker-uid` uses. No
    // account is created, so there is nothing to tear down.
    let worker_uid = Some(remote_consent_worker_uid(
        target,
        worker_uid,
        auto_worker_uid,
        run_id,
    )?);
    // WO-315: check the local receipt sink before staging anything on the remote host.
    let receipt_path = record_dispatch
        .then(|| prepare_ssh_receipts(receipts))
        .transpose()?;
    // WO-315: retain the human dispatch message even without a file destination.
    let mut receipts = ReceiptLog::new(receipt_path.as_deref())?;
    // WO-317: use one random token for the remote run directory and its receipt file.
    let run_token = {
        // WO-317: require a fresh 128-bit token before provisioning a remote run.
        let mut bytes = [0u8; 16];
        getrandom::getrandom(&mut bytes)
            .map_err(|error| anyhow::anyhow!("cannot generate SSH receipt run ID: {error}"))?;
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    // WO-317: reject a malformed token before building either path.
    let remote_receipts = remote_receipts_path(&run_token)?;
    // WO-222@v2: keep deployment paths independent of the receipt and lane paths.
    let deploy_id = format!("{run_id}-{}", deploy::remote_dir_token()?);
    // Resolve delivery before choosing the lane base; streamed
    // modes keep runtime control files in /dev/shm so /tmp can be absent.
    let remote_bulwark = deploy::resolve_remote_bulwark(target, deploy_mode, &deploy_id)?;
    // WO-317: retain the local PID on the transient directory while reusing the receipt token.
    // WO-222@v2: the lane name no longer derives from the deploy directory.
    let remote_dir = format!(
        "{}/bulwark-remote-{run_id}-{run_token}",
        remote_bulwark.run_dir_base()
    );
    let prompt_lane = format!("{remote_dir}/prompts");
    let verdict_lane = format!("{remote_dir}/verdicts");

    // WO-114@v2: no second worker resolution here; the uid was settled above for
    // every consent dispatch, before the remote deployment resolved.
    let protect_args = protect
        .iter()
        .map(|p| format!("--protect {}", shell_quote(p)))
        .collect::<Vec<_>>()
        .join(" ");
    let agent = command
        .iter()
        .map(|a| shell_quote(a))
        .collect::<Vec<_>>()
        .join(" ");

    // WO-222@v2: check the parent without disclosing or changing the lane reservation.
    run_remote_quiet(
        target,
        &deploy::remote_parent_check(remote_bulwark.run_dir_base()),
        None,
    )
    .context("check remote run directory parent")?;
    // WO-153@v1: reserve the unpredictable run path exactly once as the SSH
    // login user, before optional material placement can create descendants.
    run_remote_quiet(target, &build_remote_run_dir_command(&remote_dir), None)
        .context("create remote run directory")?;

    // WO-29: carry hivebus key material to the remote BEFORE the gate runs the
    // agent, so the worker there has a trustworthy first key introduction. The
    // material is placed by a separate, synchronous ssh session that pipes each
    // value over stdin to `cat >` — the secret seed never appears in argv on
    // either host (no remote `bash -c '<seed>'`, no local ssh arg), satisfying the
    // WO-45 contract. Returns the fingerprints for the operator print + receipt.
    let hivebus_placed = if hivebus.is_inert() {
        None
    } else {
        Some(place_hivebus_material(
            target,
            &remote_dir,
            hivebus,
            worker_uid,
        )?)
    };

    // WO-29: surface the worker's pinnable fingerprint to the operator (stderr,
    // off the agent's stdout) so it can be pinned on the hivebus side BEFORE the
    // worker's first contact, and record a dispatch receipt (fingerprints only,
    // never seed bytes).
    // WO-50: surface the resolved worker uid (auto-picked or explicit) so the
    // operator sees which anonymous uid the agent runs as — the auditable trace.
    if let Some(uid) = worker_uid {
        eprintln!("[bulwark] worker dropped to uid {uid} on {target}");
    }
    if hivebus_placed.is_some() || worker_uid.is_some() {
        let placed = hivebus_placed.as_ref();
        if let Some(p) = placed {
            if let Some(fp) = &p.worker_fingerprint {
                eprintln!("[bulwark] hivebus worker key fingerprint (pin this): {fp}");
            }
            if let Some(fp) = &p.architect_fingerprint {
                eprintln!("[bulwark] hivebus architect key relayed, fingerprint: {fp}");
            }
        }
        receipts.record_dispatch(&receipt::DispatchReceipt {
            target,
            worker_pub_fingerprint: placed.and_then(|p| p.worker_fingerprint.as_deref()),
            architect_pub_fingerprint: placed.and_then(|p| p.architect_fingerprint.as_deref()),
            worker_uid,
        });
    }
    // WO-315: drain the local dispatch record before launching the remote gate.
    drop(receipts);

    // The remote orchestration script is now JUST the gate: create the FIFOs,
    // run the gate (it appends prompts to the prompt lane and reads verdicts
    // from the verdict lane), clean up. The operator loop runs LOCALLY (below),
    // so prompts cross the network to this machine and verdicts cross back —
    // SSH is transport, the operator UI is local, enforcement stays remote.
    let remote_script = build_gate_script(
        &remote_dir,
        &prompt_lane,
        &verdict_lane,
        remote_bulwark.gate_invocation(),
        remote_bulwark.prelude(),
        remote_bulwark.cleanup_dir(),
        target,
        &protect_args,
        state,
        worker_uid,
        &agent,
        allow_user_writable_engine,
        // WO-317: send the remote file path independently of the local dispatch sink.
        Some(&remote_receipts),
    );

    // WO-317: print the remote evidence location before starting the gate.
    eprintln!(
        "[bulwark] remote receipts (start): {}",
        remote_receipts.display()
    );
    // WO-317: report the path after the supervised session finishes.
    let mut receipts_notice = RemoteReceiptsNotice {
        path: &remote_receipts,
        ended_normally: false,
    };

    eprintln!("[bulwark] ssh {target}: enforcement on the REMOTE kernel; consent routed locally");

    // WO-209@v1: from here on a stop signal must close the ssh transports, not
    // orphan them. Installed only for the consent ssh dispatch (hardened returned
    // above; local `bulwark run` installs its own handlers in its own process).
    // WO-209: install only after setup, right before the supervised session: a
    // stop during the one-shot setup sessions keeps its default action and ends
    // the launcher at once, before any remote tree exists. A stop that lands
    // from here on is seen by the wait loop's first check.
    install_ssh_stop_handlers();

    // Primary channel: run the gate + agent. The agent's stdout/stderr flow here.
    // Its LOCAL stdin is redirected from /dev/null: with `-tt`, ssh would forward
    // the local terminal's input to the remote, which would steal the operator's
    // keystrokes from the interactive consent prompt below. The remote PTY (`-tt`)
    // is kept so remote `sudo` still has a tty; the agent simply sees EOF on stdin.
    let mut gate = spawn_remote_script(
        target,
        &remote_script,
        // WO-332@v1: stream the open payload without a local download path.
        remote_bulwark.open_payload()?,
        !remote_bulwark.needs_binary_stdin(),
    )?;

    // Control channels (separate ssh sessions, structured lanes — never the
    // agent's stdio):
    //  - prompt reader: `cat <prompt_fifo>` streams CONSENT lines to us.
    //  - verdict writer: `cat > <verdict_fifo>` carries our replies back.
    //
    // Each waits for its FIFO to exist before opening it: the primary channel
    // creates the FIFOs via `mkfifo`, and these control sessions can connect
    // before that runs — without the wait, `cat` would fail on a missing path,
    // the reader would die, and the gate would block forever opening the prompt
    // FIFO with no reader. The bounded wait avoids that startup race.
    // WO-209@v1: keepalive + parent-death bound on the prompt transport too.
    let mut prompt_reader = ssh_session_command()
        .arg(target)
        .arg(build_remote_prompt_reader(
            &prompt_lane,
            REMOTE_LANE_WAIT_ATTEMPTS,
            REMOTE_LANE_WAIT_INTERVAL,
        ))
        .stdout(std::process::Stdio::piped())
        // Null its stdin: an inherited stdin would make this ssh consume the
        // operator's keystrokes (ssh forwards stdin to the remote), starving the
        // interactive consent prompt. It only needs to stream the prompt lane out.
        .stdin(std::process::Stdio::null())
        .spawn()
        .with_context(|| format!("cannot open prompt lane on {target}"))?;
    // The verdict sink is a shell read-loop, NOT `cat > fifo`: coreutils `cat`
    // block-buffers its output to the FIFO, so a verdict would not reach the gate
    // until EOF (after the agent already finished). Opening the FIFO once for the
    // whole loop and `printf`-ing each line gives an unbuffered write per verdict.
    // WO-182@v1: dd opens without O_CREAT and writes each byte as it arrives.
    // WO-209@v1: keepalive + parent-death bound on the verdict transport too.
    let mut verdict_writer = ssh_session_command()
        .arg(target)
        .arg(build_remote_verdict_writer(
            &verdict_lane,
            REMOTE_LANE_WAIT_ATTEMPTS,
            REMOTE_LANE_WAIT_INTERVAL,
        ))
        .stdin(std::process::Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot open verdict lane on {target}"))?;

    let prompt_out = prompt_reader.stdout.take().expect("piped stdout");
    // WO-209@v1: operator verdicts and liveness keepalives share one verdict sink.
    let verdict_in = Arc::new(Mutex::new(
        verdict_writer.stdin.take().expect("piped stdin"),
    ));
    let auto = auto.map(str::to_string);

    // The LOCAL operator loop: for each prompt, decide a verdict and write it on
    // the verdict lane, echoing the scoped grant verbatim. Runs on its own thread
    // so the agent's stdio is unblocked on the primary channel.
    // WO-209@v1: the operator owns one clone of the shared verdict sink.
    let operator_verdict_in = Arc::clone(&verdict_in);
    // WO-209: bound pending consent prompts while the operator is blocked on tty input.
    let (prompts, operator_input) = std::sync::mpsc::sync_channel(256);
    // WO-209: receive liveness probes even while a local interactive decision is pending.
    std::thread::spawn(move || {
        // WO-209: keep transport intake separate from operator interaction.
        for line in BufReader::new(prompt_out)
            .lines()
            .map_while(std::result::Result::ok)
        {
            if SSH_STOP_SIGNAL.load(Ordering::SeqCst) != 0 {
                break;
            }
            if line.starts_with(REMOTE_KEEPALIVE_LINE) {
                // WO-209: echo the gate's issue timestamp; only the gate sets the deadline.
                let mut sink = verdict_in.lock().expect("verdict sink lock");
                if SSH_STOP_SIGNAL.load(Ordering::SeqCst) != 0 || writeln!(sink, "{line}").is_err()
                {
                    break;
                }
            } else {
                // WO-209: a full operator queue leaves the gate's default deny in force.
                let _ = prompts.try_send(line);
            }
        }
    });
    // WO-209: leave a blocked interactive operator behind when the CLI exits.
    std::thread::spawn(move || {
        for line in operator_input {
            let fields = match remote::parse_prompt(&line) {
                Some(f) => f,
                None => continue, // not a CONSENT line
            };
            let grant = match remote::prompt_grant(&fields) {
                Some(g) => g.to_string(),
                None => continue,
            };
            // Show the request to the operator on stderr (off the agent stdout).
            eprintln!("{}", remote::render_prompt(&fields));
            let verdict = match &auto {
                // CI / non-interactive: answer every prompt the same way.
                Some(v) => Verdict::parse(v).unwrap_or(Verdict::Deny),
                // Interactive: read one decision from the local tty.
                None => prompt_local_operator(),
            };
            let reply = remote::verdict_line(verdict, &grant);
            // WO-209@v1: serialize with the keepalive thread on the shared sink.
            let mut sink = operator_verdict_in.lock().expect("verdict sink lock");
            if writeln!(sink, "{reply}").is_err() {
                break;
            }
            let _ = sink.flush();
        }
    });

    // WO-182@v1: a lane startup failure terminates the dispatch instead of hanging.
    let status = wait_remote_gate_and_controls(&mut gate, &mut prompt_reader, &mut verdict_writer)?;

    match status {
        // WO-209@v1: local stop signal — the wait loop already reaped all three
        // ssh sessions. Do not join the operator thread: it may be blocked on a
        // local tty read, and process exit ends it. The remote tree drains on its
        // own named bound through the gate's existing shutdown.
        None => Ok(128 + SSH_STOP_SIGNAL.load(Ordering::SeqCst)),
        Some(status) => {
            // WO-209: reap the SSH sessions even when the operator is blocked on stdin.
            stop_remote_gate_and_controls(&mut gate, &mut prompt_reader, &mut verdict_writer);
            // WO-317: a terminal interrupt can end ssh before the wait loop sees the stop.
            receipts_notice.ended_normally =
                remote_ended_normally(status.code(), SSH_STOP_SIGNAL.load(Ordering::SeqCst));
            Ok(status.code().unwrap_or(1))
        }
    }
}

/// WO-25: `bulwark ssh --hardened` — apply a crash-safe Landlock read floor on the
/// remote agent. Non-interactive (no consent lanes, no operator relay): the remote
/// `bulwark run --hardened` installs the floor then becomes the agent, so there is
/// no supervisor to kill and gate death cannot widen access.
// WO-332@v1: use one verified gate file for the hardened preflight and launch.
fn cmd_ssh_hardened(
    target: &str,
    allow: &[String],
    no_base_set: bool,
    deploy_mode: deploy::DeployMode,
    state: Option<&Path>,
    command: &[String],
    allow_user_writable_engine: bool,
) -> Result<i32> {
    // Make a runnable bulwark available on the remote first (so the preflight can
    // call it), then PREFLIGHT: the remote kernel must support Landlock, or
    // `--hardened` would silently degrade. Fail BEFORE launching the agent.
    let run_id = std::process::id();
    // WO-222@v2: allocate an independent deployment directory name.
    let deploy_id = format!("{run_id}-{}", deploy::remote_dir_token()?);
    // WO-348@v1: the preflight and the launch each stage the gate in a directory of their own.
    let preflight_id = format!("{run_id}-{}", deploy::remote_dir_token()?);
    // WO-222@v2: reserve distinct random material for the hardened run path.
    let run_dir_id = format!("{run_id}-{}", deploy::remote_dir_token()?);
    let remote_bulwark = deploy::resolve_remote_bulwark(target, deploy_mode, &deploy_id)?;
    // WO-348@v1: only a streamed gate is staged twice, any other is checked where it is.
    let preflight_copy = remote_bulwark.preflight_copy(&preflight_id);
    let preflight = preflight_copy.as_ref().unwrap_or(&remote_bulwark);
    let check_script =
        build_hardened_preflight_script(preflight.plain_invocation(), preflight.staging());
    // WO-332@v1: rewind the same gate for preflight and final launch.
    // WO-222@v2: keep the staged gate for launch after preflight succeeds.
    // WO-348@v1: superseded: a streamed gate is sent again, only an scp or dist gate is kept.
    let check =
        run_remote_script_status(target, &check_script, remote_bulwark.open_payload()?, false)
            .with_context(|| format!("cannot ssh to {target} for the Landlock preflight"))?;
    // WO-222@v2: retain the directory refusal diagnosis from streamed staging.
    if check.code() == Some(73) {
        anyhow::bail!("remote deploy directory refused on {target}");
    }
    if !check.success() {
        anyhow::bail!(
            "remote {target} does not support Landlock (needs Linux 5.13+); \
             cannot use --hardened"
        );
    }

    // WO-222@v2: disclose the hardened run path only in the script that reserves it.
    let remote_dir = format!(
        "{}/bulwark-remote-{run_dir_id}",
        remote_bulwark.run_dir_base()
    );
    let allow_args = allow
        .iter()
        .map(|g| format!("--allow {}", shell_quote(g)))
        .collect::<Vec<_>>()
        .join(" ");
    let agent = command
        .iter()
        .map(|a| shell_quote(a))
        .collect::<Vec<_>>()
        .join(" ");
    let run_args = hardened_remote_args(&allow_args, state, no_base_set);

    // WO-222@v2: launch using the directory already populated by preflight.
    // WO-348@v1: superseded: stage or check the gate in the connection that starts it with sudo.
    let remote_script = build_hardened_gate_script(
        &remote_dir,
        remote_bulwark.gate_invocation(),
        remote_bulwark.staging(),
        &run_args,
        &agent,
        allow_user_writable_engine,
    );

    eprintln!(
        "[bulwark] ssh {target}: HARDENED — kernel Landlock floor on the remote agent (crash-safe)"
    );

    // No consent lanes, no operator relay: just run the floored agent and wait.
    // The agent's stdout/stderr flow on this channel; stdin is null (no operator).
    let status = run_remote_script_status(
        target,
        &remote_script,
        // WO-332@v1: stream the open payload without a local download path.
        // WO-222@v2: use the existing staged gate and preserve the rung's tty policy.
        // WO-348@v1: superseded: stdin carries a streamed gate and ends with it, without a tty.
        remote_bulwark.open_payload()?,
        !remote_bulwark.needs_binary_stdin(),
    )?;

    Ok(status.code().unwrap_or(1))
}

// WO-29@v1: return only fingerprints for key material placed at dispatch.
/// Fingerprints of the hivebus material placed on a remote, for the operator
/// print + dispatch receipt. Never carries seed bytes.
struct HivebusPlaced {
    worker_fingerprint: Option<String>,
    architect_fingerprint: Option<String>,
}

// WO-153@v1: create the HiveBus directory exclusively inside the reserved run path.
// WO-348@v1: and only while that path still is the directory that an earlier connection made.
fn build_hivebus_dir_command(remote_dir: &str, worker_uid: Option<u32>) -> String {
    let hb_dir = format!("{remote_dir}/hivebus");
    let chown_dir = match worker_uid {
        Some(uid) => format!(" && sudo chown {uid} {hb_dir}"),
        None => String::new(),
    };
    // WO-348@v1: a taken name, a link included, is refused by name like every other refusal.
    let body = format!(
        r#"if ! sudo mkdir {hb_dir}; then
  echo "[bulwark] could not exclusively create remote dir {hb_dir}" >&2
  exit 73
fi
sudo chmod 0700 {hb_dir}{chown_dir}"#
    );
    // WO-348@v1: the builder checks the run directory before the first command with sudo.
    deploy::earlier_dir_command(&run_dir(remote_dir), None, &body)
}

/// The script that writes stdin to the new file `name` in the hivebus directory.
/// That directory has to belong to the worker uid, or to root without one. The
/// file goes to `owner`, or stays with root.
// WO-348@v1: both key files take one path, so neither is written before every check has passed.
fn build_hivebus_file_command(
    remote_dir: &str,
    worker_uid: Option<u32>,
    name: &str,
    mode: &str,
    owner: Option<u32>,
) -> String {
    let hb_dir = format!("{remote_dir}/hivebus");
    let path = format!("{hb_dir}/{name}");
    let chown_file = match owner {
        Some(uid) => format!(" && sudo chown {uid} {path}"),
        None => String::new(),
    };
    // WO-348@v1: go on only if sudo confirms that the name is free; stdin is left for the write.
    let body = format!(
        r#"if ! sudo test ! -e {path} </dev/null || ! sudo test ! -h {path} </dev/null; then
  echo "[bulwark] hivebus file refused: {path} already exists or cannot be checked" >&2
  exit 73
fi
sudo tee {path} >/dev/null && sudo chmod {mode} {path}{chown_file}"#
    );
    let hivebus_dir = deploy::EarlierDir {
        name: "hivebus directory",
        path: &hb_dir,
        // WO-348@v1: this is the owner that the directory got when it was created.
        owner: Some(worker_uid.unwrap_or(0)),
        on_refusal: "",
    };
    // WO-348@v1: the builder checks the run directory first and then the one inside it.
    deploy::earlier_dir_command(&run_dir(remote_dir), Some(&hivebus_dir), &body)
}

/// WO-29: place hivebus key material on the remote under `{remote_dir}/hivebus/`,
/// per the WO-45 ownership contract: `worker.seed` mode 0600 and `architect.pub`
/// mode 0644, both owned by the gate uid (root in the MVP — the placement runs
/// under `sudo`, matching the gate that later reads them).
///
/// Each value is streamed over the placement ssh session's STDIN to `cat >`, so
/// the secret seed never appears in argv on the local host (ssh args) or the
/// remote host (no `bash -c '<seed>'`). The fresh worker seed is generated here
/// and dropped as soon as it is written — only fingerprints are returned.
fn place_hivebus_material(
    target: &str,
    remote_dir: &str,
    hivebus: HivebusDispatch,
    worker_uid: Option<u32>,
) -> Result<HivebusPlaced> {
    // Load + validate the architect public key locally first, so a bad key fails
    // the dispatch before we touch the remote.
    let architect = match hivebus.architect_pub {
        Some(p) => Some(hivebus_keys::ArchitectKey::load_base64_file(p)?),
        None => None,
    };
    let worker = if hivebus.worker_seed_generate {
        Some(hivebus_keys::WorkerKey::generate()?)
    } else {
        None
    };

    // One `tee` per value, each its own ssh session piping the value on stdin —
    // leak-free (no argv) and the simplest framing. The owner follows the gate:
    // root by default, or the dropped worker uid (WO-49) so the unprivileged agent
    // can read its OWN seed. The seed is the worker's own key — this is hygiene
    // (keep other remote users out), not secret-isolation (WO-45).
    let mut worker_fingerprint = None;
    let mut architect_fingerprint = None;

    // create the hivebus dir (0700) before placing files in it. When the worker
    // is dropped to a uid, chown the dir to it so the unprivileged agent can
    // traverse in and read its seed; otherwise it stays root-owned as today.
    // WO-348@v1: the script takes the run directory, because it checks that one first.
    run_remote_quiet(
        target,
        &build_hivebus_dir_command(remote_dir, worker_uid),
        None,
    )
    .context("create remote hivebus dir")?;

    // architect public key (0644) — public, but still piped for a uniform path.
    if let Some(a) = &architect {
        run_remote_quiet(
            target,
            // WO-348@v1: this file stays root's, also in a directory of the worker uid.
            &build_hivebus_file_command(remote_dir, worker_uid, "architect.pub", "0644", None),
            Some(&a.public_base64()),
        )
        .context("place architect pubkey on remote")?;
        architect_fingerprint = Some(a.fingerprint());
    }

    // worker seed (0600) — the secret. Piped over stdin, never argv. When a worker
    // uid is set, chown the seed to it (same 0600) so the dropped agent reads its
    // own key; otherwise root-owned as today (WO-45 forward-compat: one chown).
    if let Some(w) = &worker {
        run_remote_quiet(
            target,
            // WO-348@v1: the file gets the owner of its directory, as before.
            &build_hivebus_file_command(remote_dir, worker_uid, "worker.seed", "0600", worker_uid),
            Some(&w.seed_base64()),
        )
        .context("place worker seed on remote")?;
        worker_fingerprint = Some(w.fingerprint());
    }

    Ok(HivebusPlaced {
        worker_fingerprint,
        architect_fingerprint,
    })
}

// WO-29@v1: place remote hivebus material through standard input rather than argv.
/// Run a one-shot remote command over ssh, optionally piping `stdin_data` to it.
/// Used for hivebus placement: the data goes on STDIN so it never lands in argv.
///
/// No `-tt` here on purpose: a PTY would echo and line-process the piped base64,
/// corrupting the value written to `tee`. Placement assumes the same passwordless
/// `sudo` the gate session already requires, so no interactive tty is needed.
fn run_remote_quiet(target: &str, remote_cmd: &str, stdin_data: Option<&str>) -> Result<()> {
    use std::io::Write;
    let mut child = std::process::Command::new("ssh")
        .args(["-o", "StrictHostKeyChecking=accept-new"])
        .arg(target)
        .arg(remote_cmd)
        .stdin(if stdin_data.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::null())
        .spawn()
        .with_context(|| format!("ssh {target} (hivebus placement)"))?;
    if let Some(data) = stdin_data {
        let mut stdin = child.stdin.take().expect("piped stdin");
        // Write the value + newline, then close stdin so `tee` sees EOF.
        stdin
            .write_all(data.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .context("write hivebus value to remote stdin")?;
        drop(stdin);
    }
    let status = child.wait().context("remote hivebus placement failed")?;
    if !status.success() {
        anyhow::bail!("remote hivebus placement exited {:?}", status.code());
    }
    Ok(())
}

// WO-50@v1: return the anonymous worker uid selected on the remote host.
/// Run a one-shot remote command over ssh and return its trimmed stdout. Like
/// `run_remote_quiet` but captures stdout (used to read a value back from the
/// remote, e.g. the WO-50 picked uid). Errors on a non-zero remote exit.
fn run_remote_capture(target: &str, remote_cmd: &str) -> Result<String> {
    let out = std::process::Command::new("ssh")
        .args(["-o", "StrictHostKeyChecking=accept-new"])
        .arg(target)
        .arg(remote_cmd)
        .stdin(std::process::Stdio::null())
        .output()
        .with_context(|| format!("ssh {target}"))?;
    if !out.status.success() {
        anyhow::bail!(
            "remote command on {target} exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// WO-50: shell snippet that picks a free unprivileged uid on the remote. Seeds the
/// candidate from the dispatch's run id (so two concurrent dispatches start at
/// different candidates), then probes upward while the uid or gid is taken, and
/// fails (exit 73) if the 60000..64999 range is exhausted. Uses only `getent`
/// (universal) — no account is created. Pinned by a unit test.
fn remote_uid_pick_snippet(run_id: u32) -> String {
    let seed = 60000 + (run_id % 4000);
    format!(
        "n={seed}; \
         while getent passwd \"$n\" >/dev/null 2>&1 || getent group \"$n\" >/dev/null 2>&1; do \
         n=$((n+1)); \
         if [ \"$n\" -ge 65000 ]; then echo 'no free uid in 60000-64999' >&2; exit 73; fi; \
         done; \
         echo \"$n\""
    )
}

/// WO-50: resolve a fresh anonymous worker uid on the remote host. Returns the
/// picked numeric uid; creates no account (nothing to tear down).
// WO-110@v4: identity selection does not require deploying the gate first.
fn pick_remote_worker_uid(target: &str, run_id: u32) -> Result<u32> {
    let out = run_remote_capture(target, &remote_uid_pick_snippet(run_id))
        .context("pick a free worker uid on the remote")?;
    out.trim()
        .parse::<u32>()
        .map_err(|_| anyhow::anyhow!("remote returned an unexpected worker-uid value: {out:?}"))
}

// WO-18@v1: collect the local operator decision for a remote consent prompt.
/// Read one consent decision from the local controlling terminal. Defaults to
/// deny on EOF or an unrecognized key, so a closed terminal never auto-allows.
fn prompt_local_operator() -> Verdict {
    use std::io::Write;
    eprint!("[bulwark] allow this read? [a]llow-session / [d]eny (default deny): ");
    let _ = std::io::stderr().flush();
    let mut input = String::new();
    if std::io::stdin().read_line(&mut input).unwrap_or(0) == 0 {
        return Verdict::Deny;
    }
    match input.trim() {
        "a" | "allow" | "allow-session" => Verdict::AllowSession,
        _ => Verdict::Deny,
    }
}

// WO-9@v1: quote remote command arguments without changing their shell value.
/// Single-quote a string for safe embedding in a remote shell command.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

// WO-85@v1: execute a streamed Linux payload directly from an anonymous memfd.
#[cfg(target_os = "linux")]
fn cmd_internal_memfd_exec(command: &[String]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    if command.is_empty() {
        anyhow::bail!("internal memfd loader requires argv");
    }

    let name = std::ffi::CString::new("bulwark-gate")?;
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        anyhow::bail!("memfd_create failed: {}", std::io::Error::last_os_error());
    }

    let mut file = unsafe { std::fs::File::from_raw_fd(fd as libc::c_int) };
    std::io::copy(&mut std::io::stdin().lock(), &mut file).context("stream payload to memfd")?;
    file.flush().context("flush memfd payload")?;
    let raw_fd = file.as_raw_fd();

    if unsafe { libc::fchmod(raw_fd, 0o500) } != 0 {
        anyhow::bail!("fchmod memfd failed: {}", std::io::Error::last_os_error());
    }
    if unsafe { libc::lseek(raw_fd, 0, libc::SEEK_SET) } < 0 {
        anyhow::bail!("rewind memfd failed: {}", std::io::Error::last_os_error());
    }

    let argv: Vec<std::ffi::CString> = command
        .iter()
        .map(|a| std::ffi::CString::new(a.as_bytes()))
        .collect::<std::result::Result<_, _>>()?;
    let mut argv_ptr: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_ptr.push(std::ptr::null());

    extern "C" {
        static mut environ: *mut *mut libc::c_char;
    }

    unsafe {
        libc::fexecve(
            raw_fd,
            argv_ptr.as_ptr(),
            environ as *const *const libc::c_char,
        );
    }
    Err(anyhow::anyhow!(std::io::Error::last_os_error())).context("fexecve memfd payload")
}

// WO-85@v1: refuse the Linux-only memfd loader on unsupported platforms.
#[cfg(not(target_os = "linux"))]
fn cmd_internal_memfd_exec(_command: &[String]) -> Result<()> {
    anyhow::bail!("internal memfd loader is only supported on Linux")
}

// WO-292@v1: test-only: `__floor-spawn [--protect P]... [--raw-profile F] -- CMD...` installs
// the read floor without a gate and exits with the agent's status. `--raw-profile` passes
// an uncompiled profile so a test can make sandbox_init refuse.
#[cfg(all(target_os = "macos", feature = "fault-injection"))]
fn cmd_internal_floor_spawn(args: Vec<String>) -> Result<()> {
    let mut protect = Vec::new();
    let mut raw_profile = None;
    let mut rest = args.into_iter();
    let command: Vec<String> = loop {
        match rest.next().as_deref() {
            Some("--protect") => protect.push(PathBuf::from(
                rest.next().context("--protect needs a path")?,
            )),
            Some("--raw-profile") => {
                raw_profile = Some(PathBuf::from(
                    rest.next().context("--raw-profile needs a file")?,
                ))
            }
            Some("--") => break rest.collect(),
            other => anyhow::bail!("__floor-spawn: unexpected argument {other:?}"),
        }
    };
    let profile = match raw_profile {
        Some(path) => {
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?
        }
        None => sandbox_floor::compile_floor_profile(&protect, &sandbox_floor::RealFs)?,
    };
    let code = gate::run_floor_ungated(profile, &command)?;
    std::process::exit(code)
}

/// Hardened launch: apply the Landlock read floor for `allow_globs`, then exec
/// `command`. The Bulwark process is replaced by the agent, which now carries a
/// kernel-enforced restriction for its whole life — crash-safe, no supervisor.
/// Only returns on error (a successful `execvp` never returns).
// WO-144@v1: drop to the resolved worker identity before hardened exec.
// WO-224@v1: keep the worker environment across the in-process credential drop.
// WO-224: use the prepared environment for Landlock launches as well as forks.
fn run_hardened(
    allow_globs: &[String],
    command: &[String],
    // WO-224@v1: the passwd lookup must finish before Landlock restricts reads.
    // WO-224: receive the prepared environment with the drop credentials.
    worker: Option<Worker>,
) -> Result<i32> {
    if command.is_empty() {
        anyhow::bail!("no command given");
    }
    hardened::apply_read_floor(allow_globs)?;
    // WO-144@v1: the floor is applied as root (it needs nothing from root, but
    // that is who launched us) and then the process drops to the worker before
    // it becomes the agent. Until now this mode exec'd at uid 0 under sudo: the
    // floor confined reads by path, and root still owned every surface the
    // floor let through. A failed drop never execs. Linux only, like the floor
    // itself: off Linux `apply_read_floor` has already refused above.
    // WO-224@v1: retain the worker environment through the in-process drop.
    // WO-224: borrow the prepared worker so exec can use it after setuid.
    #[cfg(target_os = "linux")]
    if let Some(w) = &worker {
        hardened::drop_to_worker(w.creds.uid, w.creds.gid)?;
    }

    // WO-224@v1: pass the executable name to the shared exec helper as a C string.
    // WO-224: use the same C string type for the hardened launcher and forked workers.
    let prog = CString::new(command[0].as_bytes())?;
    // WO-224@v1: keep argument storage in scope across the shared exec helper.
    // WO-224: pass the hardened command through the same exec ABI as the gates.
    let argv: Vec<CString> = command
        .iter()
        .map(|a| CString::new(a.as_bytes()))
        .collect::<std::result::Result<_, _>>()?;
    let mut argv_ptr: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_ptr.push(std::ptr::null());

    // SAFETY: standard execvp; on success the image is replaced and this never
    // returns. On failure we fall through to report the error.
    // WO-224@v1: install the worker environment for exec in the single-threaded launcher.
    // WO-224: keep the existing executable lookup with or without a drop.
    unsafe {
        exec_worker(&prog, &argv_ptr, worker.as_ref());
    }
    Err(anyhow::anyhow!(std::io::Error::last_os_error()))
        .with_context(|| format!("cannot exec {}", command[0]))
}

// WO-159@v1: return mount marks and diagnostics without performing platform I/O.
struct MountMarkPlan {
    paths: Vec<PathBuf>,
    // WO-159@v1: carry Linux read failures to the caller without printing in the helper.
    #[cfg(any(target_os = "linux", test))]
    warning: Option<String>,
}

// WO-159@v1: parse Linux mount text independently from its procfs source.
#[cfg(any(target_os = "linux", test))]
fn parse_mount_points(raw: &str) -> Vec<PathBuf> {
    const SKIP_FSTYPES: &[&str] = &[
        "cgroup",
        "cgroup2",
        "devpts",
        "mqueue",
        "hugetlbfs",
        "debugfs",
        "tracefs",
        "securityfs",
        "pstore",
        "bpf",
        "configfs",
        "fusectl",
        "binfmt_misc",
        "autofs",
    ];
    let mut seen = std::collections::HashSet::new();
    let mut mounts = Vec::new();
    for line in raw.lines() {
        let mut f = line.split_whitespace();
        let _dev = f.next();
        let mount_point = match f.next() {
            Some(m) => m,
            None => continue,
        };
        let fstype = f.next().unwrap_or("");
        if SKIP_FSTYPES.contains(&fstype) {
            continue;
        }
        // /proc/mounts escapes spaces as \040; un-escape for the path.
        let mount_point = mount_point.replace("\\040", " ");
        if seen.insert(mount_point.clone()) {
            mounts.push(PathBuf::from(mount_point));
        }
    }
    if mounts.is_empty() {
        mounts.push(PathBuf::from("/"));
    }
    mounts
}

// WO-159@v1: preserve Linux's warning when its mount source cannot be read.
#[cfg(any(target_os = "linux", test))]
fn mount_mark_plan_from_read(raw: std::io::Result<String>) -> MountMarkPlan {
    match raw {
        Ok(raw) => MountMarkPlan {
            paths: parse_mount_points(&raw),
            warning: None,
        },
        Err(e) => MountMarkPlan {
            paths: vec![PathBuf::from("/")],
            warning: Some(format!(
                "[bulwark] WARN cannot read /proc/mounts ({e}); marking only / — other mounts will not be gated"
            )),
        },
    }
}

// WO-159@v1: never invoke the Linux mount reader on non-Linux hosts.
fn mount_mark_plan_with_reader<F>(reader: F) -> MountMarkPlan
where
    F: FnOnce() -> std::io::Result<String>,
{
    #[cfg(target_os = "linux")]
    {
        mount_mark_plan_from_read(reader())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _reader = reader;
        MountMarkPlan {
            paths: vec![PathBuf::from("/")],
            #[cfg(test)]
            warning: None,
        }
    }
}

// WO-15@v1: enumerate filesystems covered by default-deny allow-list mode.
// WO-159@v1: avoid Linux mount reads and warnings on non-Linux gates.
/// On Linux, enumerate the mount points of every real filesystem from `/proc/mounts`, so
/// allow-list mode can mark them all. Marking only `/` would miss separate
/// mounts (tmpfs, a data volume, network shares) and silently allow reads
/// there — fatal for a default-deny guarantee. We skip a few pseudo
/// filesystems that cannot hold a readable on-disk secret and would only add
/// event noise (`cgroup`, `devpts`, ...) but keep `proc`/`sysfs`/`tmpfs`/real
/// block and network filesystems. On any error we fall back to `/` and warn —
/// a noisy over-mark is safer than a silent gap.
/// Off Linux, this returns `/` without reading `/proc/mounts`.
fn real_mount_points() -> Vec<PathBuf> {
    let plan = mount_mark_plan_with_reader(|| std::fs::read_to_string("/proc/mounts"));
    #[cfg(target_os = "linux")]
    if let Some(warning) = &plan.warning {
        eprintln!("{warning}");
    } else {
        eprintln!(
            "[bulwark] allow-list: marking {} mounted filesystem(s)",
            plan.paths.len()
        );
    }
    plan.paths
}

// WO-269@v1: launch checks the engine before reading its policy.
// WO-269: distinguish the CLI waiver flag from the completed check result.
enum EngineCheck {
    // WO-258@v1: allow an opt-in waiver for a user-writable engine (dev/test only).
    // WO-269: run and watch supply the flag for the pending check.
    Pending(bool),
    // WO-269: launch supplies whether the check actually used a waiver.
    Checked(bool),
}

// WO-269: resolve either input when entering cmd_run.
impl EngineCheck {
    // WO-269@v1: reuse the pre-policy engine check on the launch path.
    // WO-269: invoke the checker only for pending checks.
    fn resolve(&self, check: impl FnOnce(bool) -> Result<bool>) -> Result<bool> {
        match self {
            Self::Pending(allow_waiver) => check(*allow_waiver),
            Self::Checked(waived) => Ok(*waived),
        }
    }
}

// WO-8@v1: carry consent and policy inputs into one supervised run.
/// Arguments for a `run` invocation.
struct RunArgs<'a> {
    protect: &'a [PathBuf],
    // WO-141@v1: a launch profile's protect entries, resolved like [protected].
    launch_protect: &'a [String],
    profile: Option<&'a str>,
    policy_path: Option<&'a Path>,
    // WO-117: how `cmd_run` obtains the policy it digests: nothing (--protect or
    // --profile), a source to snapshot once, or the snapshot `launch` took.
    policy_input: PolicyInput,
    receipts: Option<&'a Path>,
    consent: ConsentMode,
    consent_socket: Option<PathBuf>,
    consent_timeout: u64,
    // WO-173@v2: Linux-only: label remote prompts emitted by the fanotify gate.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    host_label: String,
    // WO-173@v2: Linux-only: carry the fanotify gate's remote prompt lane.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    prompt_out: Option<PathBuf>,
    // WO-173@v2: Linux-only: carry the fanotify gate's remote verdict lane.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    verdict_in: Option<PathBuf>,
    deny_all: bool,
    allow: &'a [String],
    no_base_set: bool,
    hardened: bool,
    /// WO-49: drop the supervised worker to this uid before exec (the supervisor
    /// stays root). `None` keeps the agent at the supervisor's uid (today's
    /// behavior). The paired gid, if not given explicitly, defaults to the uid.
    worker_uid: Option<u32>,
    worker_gid: Option<u32>,
    // WO-224@v1: keep explicit session assignments with the worker request.
    // WO-224: every entry point carries the argv values to the shared run path.
    worker_env: WorkerEnvArgs,
    /// Keep a would-be-root agent at uid 0 instead of auto-dropping it to the
    /// invoking user. Opt-out of the safe default; only for a trusted agent.
    allow_root: bool,
    // WO-269@v1: use one engine check result to mark the run summary.
    // WO-269: carry launch's completed check or the flag for run and watch.
    engine_check: EngineCheck,
    state: Option<&'a Path>,
    command: &'a [String],
    // WO-240@v1: shadow mode reuses run's policy resolution but enforces nothing.
    /// `bulwark watch`: allow every open, flag would-deny, print a report at exit.
    watch: bool,
    /// Report format for `watch` (`json` when true).
    watch_json: bool,
}

/// WO-27: owned launch plan derived from [agents.<name>] and then passed into
/// the existing run path.
#[derive(Debug)]
struct LaunchPlan {
    // WO-141@v1: the profile's protect entries as written (`~/.ssh`,
    // `**/.env`); cmd_run expands and resolves them exactly like a policy
    // file's [protected] section. They used to be handed over as PathBufs to
    // the strict `--protect` resolver, which stat'ed them literally, so the
    // starter profile never launched.
    protect: Vec<String>,
    allow: Vec<String>,   // WO-27: allow grants for default-deny launches
    consent: ConsentMode, // WO-27: configured static/socket decision channel
    deny_all: bool,       // WO-27: route allow-only profiles into allow-list mode
    audit: bool,          // WO-27: profile-controlled default receipt logging
    command: Vec<String>, // WO-27: resolved command vector
}

// WO-27@v1: resolve the policy that defines a named launch profile.
fn launch_policy_path(agent: &str, policy_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = policy_path {
        return Ok(path.to_path_buf());
    }
    find_policy_file().ok_or_else(|| {
        anyhow::anyhow!(
            "no Bulwark.toml found -- run: bulwark init\nwrites a starter policy here; then re-run: bulwark launch {agent}"
        )
    })
}

// WO-117: `launch` hands `run` a --protect plan, so it must also hand over the
// policy source it was derived from, or the launch path would never record a
// policy digest and an in-tree rewrite of Bulwark.toml would go unnoticed.
fn launch_policy_source(
    agent: &str,
    policy_path: Option<&Path>,
) -> Result<integrity::PolicySource> {
    let resolved = launch_policy_path(agent, policy_path)?;
    Ok(match policy_path {
        Some(_) => integrity::PolicySource::Explicit(resolved),
        None => integrity::PolicySource::Discovered {
            dir: discovery_dir()?,
            file: Some(resolved),
        },
    })
}

// WO-325: choose the audit default without touching the state directory for explicit paths or unaudited launches.
// WO-325: take the effective uid so tests exercise the same platform decision as the CLI.
fn launch_default_receipts(
    audit: bool,
    explicit: Option<&Path>,
    // WO-325: distinguish root and non-root launches without querying the process in tests.
    euid: libc::uid_t,
    state_receipts: impl FnOnce() -> Result<PathBuf>,
) -> Result<Option<PathBuf>> {
    if !audit || explicit.is_some() {
        return Ok(None);
    }
    // WO-325: macOS root launches need the trusted state directory just as Linux root launches do.
    if euid == 0 && cfg!(any(target_os = "linux", target_os = "macos")) {
        return state_receipts().map(Some);
    }
    Ok(Some(PathBuf::from("bulwark-audit.jsonl")))
}

// WO-117@v1: enforce and digest one immutable snapshot of a launch policy.
// WO-258@v1: cmd_launch gained an eighth flag for the engine waiver; keep the arg list intact.
// WO-224@v1: pass the operator's session assignments through a named launch.
// WO-224: launch uses the same worker environment preparation as run.
#[allow(clippy::too_many_arguments)]
fn cmd_launch(
    agent: &str,
    policy_path: Option<&Path>,
    init: bool,
    receipts: Option<&Path>,
    consent_socket: Option<PathBuf>,
    consent_timeout: u64,
    state: Option<&Path>,
    // WO-224@v1: launch argv is the source of explicit session overrides.
    // WO-224: carry the parsed values without consulting inherited session variables.
    worker_env: WorkerEnvArgs,
    allow_user_writable_engine: bool,
) -> Result<i32> {
    if init {
        let target = policy_path
            .map(Path::to_path_buf)
            .or_else(find_policy_file)
            .unwrap_or_else(|| PathBuf::from(POLICY_FILE));
        return cmd_launch_init(agent, &target).map(|()| 0);
    }

    // WO-258@v1: same root-from-user-writable-path refusal as cmd_run, but placed
    // here because launch reads policy in this function before delegating.
    // WO-269@v1: retain the result of the pre-policy refusal check.
    // WO-269: forward whether a waiver was used so cmd_run can reuse it.
    let waived = refuse_root_from_user_writable_path(allow_user_writable_engine)?;

    // WO-117 (R1): one open and one read; the plan and the integrity record
    // both come from this snapshot, and cmd_run receives it instead of re-reading.
    let policy_source = launch_policy_source(agent, policy_path)?;
    let snapshot = snapshot_policy(&policy_source)?;
    let plan = resolve_launch_plan(agent, &snapshot.policy)?;
    // WO-325: root Linux and macOS launches use the trusted watch directory independently of the working directory.
    let default_receipts = launch_default_receipts(
        plan.audit,
        receipts,
        // WO-325: select the default using the same effective uid as the privileged receipts check.
        unsafe { libc::geteuid() },
        || default_state_receipts("launch"),
    )?;
    // WO-325: tell operators where to find this launch's automatically selected receipts.
    if let Some(path) = &default_receipts {
        eprintln!("[bulwark] launch receipts: {}", path.display());
    }
    // WO-141@v1: an allow list in a deny-list launch profile is still dropped
    // (its meaning is bulwark/WO-136's decision); say so once, by name, so the
    // starter profile's allow entries are not silently a promise the run does
    // not keep.
    if !plan.protect.is_empty() && !plan.allow.is_empty() {
        eprintln!(
            "[bulwark] note: [agents.{agent}] allow list ({}) is not applied in a deny-list \
             launch (protect is set); what allow means here is undecided (bulwark/WO-136)",
            plan.allow.join(", ")
        );
    }
    cmd_run(RunArgs {
        protect: &[],
        launch_protect: &plan.protect,
        profile: None,
        policy_path: None,
        policy_input: PolicyInput::Ready(Box::new(snapshot)),
        receipts: receipts.or(default_receipts.as_deref()),
        consent: plan.consent,
        consent_socket,
        consent_timeout,
        host_label: "local".to_string(),
        prompt_out: None,
        verdict_in: None,
        deny_all: plan.deny_all,
        allow: &plan.allow,
        no_base_set: false,
        hardened: false,
        worker_uid: None,
        worker_gid: None,
        // WO-224@v1: use launch argv for the automatically dropped worker.
        // WO-224: forward the same override fields that direct run supplies.
        worker_env,
        allow_root: false,
        // WO-269@v1: the launch path already performed the check and any warning.
        // WO-269: supply the result for the shared summary marking.
        engine_check: EngineCheck::Checked(waived),
        state,
        command: &plan.command,
        watch: false, // WO-240@v1: only `bulwark watch` sets shadow mode.
        watch_json: false,
    })
}

// WO-27@v1: initialize a named launch profile in the selected policy.
fn cmd_launch_init(agent: &str, policy_path: &Path) -> Result<()> {
    let mut policy = if policy_path.exists() {
        Policy::load(policy_path)?
    } else {
        Policy::default_profile()
    };
    let added = policy.add_agent(agent);
    policy.save(policy_path)?;
    if added {
        println!(
            "added [agents.{agent}] to {} (review it, then run: bulwark launch {agent})",
            policy_path.display()
        );
    } else {
        println!(
            "[agents.{agent}] already exists in {}",
            policy_path.display()
        );
    }
    Ok(())
}

// WO-141@v1: carry profile protect entries into the shared policy-resolution path.
fn resolve_launch_plan(agent: &str, policy: &Policy) -> Result<LaunchPlan> {
    let profile = policy.agents.get(agent).ok_or_else(|| {
        anyhow::anyhow!("no agent configured for {agent}; run: bulwark launch --init {agent}")
    })?;
    if profile.command.is_empty() {
        anyhow::bail!("agent {agent} has no command configured");
    }
    if profile.protect.is_empty() && profile.allow.is_empty() {
        anyhow::bail!("agent {agent} has neither protect nor allow policy configured");
    }
    if matches!(profile.decision, AgentDecision::Allow) && !profile.protect.is_empty() {
        anyhow::bail!(
            "agent {agent} sets decision=allow with protected paths; refusing to launch unprotected"
        );
    }
    let deny_all = profile.protect.is_empty() && !profile.allow.is_empty();
    Ok(LaunchPlan {
        protect: profile.protect.clone(),
        allow: profile.allow.clone(),
        consent: consent_mode_for_agent_decision(profile.decision),
        deny_all,
        audit: profile.audit,
        command: profile.command.clone(),
    })
}

// WO-27@v1: map a launch profile decision to the portable consent mode.
fn consent_mode_for_agent_decision(decision: AgentDecision) -> ConsentMode {
    match decision {
        AgentDecision::Deny | AgentDecision::Allow => ConsentMode::Static,
        AgentDecision::Ask => {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                ConsentMode::Socket
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                // WO-27: unsupported platforms keep fail-closed launch behavior.
                ConsentMode::Static
            }
        }
    }
}

/// WO-49: validate + resolve the optional `--worker-uid`/`--worker-gid` into the
/// credentials the gate drops the supervised child to. Returns `None` when no
/// worker uid was requested (the agent keeps the supervisor's uid, as before).
///
/// Refuses two foot-guns up front: dropping to uid 0 (a no-op that hides intent),
/// and requesting a drop when the supervisor is not root (it cannot drop
/// privileges it does not hold — fail loudly rather than exec un-dropped).
/// Safe default for an agent that would otherwise run as root. A uid-0 agent
/// with `CAP_SYS_ADMIN` can leave the cgroup scope by remounting cgroupfs, which
/// evades the deny-list/allow-list read gate (the reparent-proof attribution
/// only binds a process that cannot write the cgroup tree). So, when no explicit
/// `--worker-uid` was given and the operator did not pass `--allow-root`:
///
/// - if the supervisor itself is not root, there is nothing to drop — return
///   `None` (the agent already runs unprivileged);
/// - if we were invoked via `sudo` (`SUDO_UID` set to a non-root user), drop the
///   agent to that user — the common, least-surprising case: the agent runs as
///   *you*, not root, and cannot reach the platform's root-only evasion;
/// - otherwise (genuine root with no sudo origin) we have no safe uid to pick, so
///   warn loudly and proceed at uid 0 rather than break a legitimately-root host.
// WO-232@v2: remote consent reports an unresolved root worker at lane validation.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn root_default_worker(warn_if_root: bool) -> Result<Option<gate::WorkerCreds>> {
    // Platform-specific reason a root agent is unsafe (same fix: drop the uid).
    #[cfg(target_os = "linux")]
    let why_long = "a root agent with CAP_SYS_ADMIN can remount cgroupfs to leave the \
                    scope and evade the gate";
    #[cfg(target_os = "macos")]
    let why_long = "a root agent can SIGKILL the Endpoint Security edge, and the kernel \
                    allows opens in the brief window before the supervisor reaps it";

    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        return Ok(None);
    }

    // Prefer the invoking user from sudo. Success is the safe, expected path, so
    // it is SILENT — the effective uid still appears in the gate's startup line
    // and in every receipt. Only the case where we CANNOT drop is worth a warning.
    let sudo_uid = std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok());
    let sudo_gid = std::env::var("SUDO_GID").ok().and_then(|s| s.parse().ok());
    if let Some(uid) = sudo_uid {
        if uid != 0 {
            let gid = sudo_gid.unwrap_or(uid);
            return Ok(Some(gate::WorkerCreds { uid, gid }));
        }
    }

    // Genuine root with no sudo origin: no safe uid to pick. THIS is the loud
    // case — the protection is not in effect, the operator needs to know.
    // WO-232@v2: keep the fallback warning for modes that can start a root worker.
    if warn_if_root {
        eprintln!(
            "[bulwark] WARNING: the supervised agent runs as root (uid 0) and {why_long}. \
         For an untrusted agent use --worker-uid <uid> (drop privilege) or --hardened. \
         Pass --allow-root to silence this and keep uid 0 deliberately."
        );
    }
    Ok(None)
}

/// WO-144@v1: the uid the hardened agent runs as. An explicit `--worker-uid`
/// wins (validated by [`resolve_worker_creds`]); an unprivileged launcher has
/// nothing to drop; a root launcher drops to the sudo origin (`SUDO_UID`, gid
/// from `SUDO_GID` or the uid), the same default the forking gate applies.
/// Real root with no sudo origin and no `--worker-uid` is refused before
/// anything runs, unless `--allow-root` keeps uid 0 on purpose: hardened mode
/// has no supervisor for a root agent to be dangerous to, but it is the only
/// mode whose agent would otherwise hold root behind a read floor.
fn hardened_worker_creds(
    worker_uid: Option<u32>,
    worker_gid: Option<u32>,
    allow_root: bool,
) -> Result<Option<gate::WorkerCreds>> {
    if let Some(w) = resolve_worker_creds(worker_uid, worker_gid)? {
        return Ok(Some(w));
    }
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } != 0 || allow_root {
            return Ok(None);
        }
        let sudo_uid: Option<u32> = std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok());
        let sudo_gid: Option<u32> = std::env::var("SUDO_GID").ok().and_then(|s| s.parse().ok());
        if let Some(uid) = sudo_uid.filter(|u| *u != 0) {
            return Ok(Some(gate::WorkerCreds {
                uid,
                gid: sudo_gid.unwrap_or(uid),
            }));
        }
        anyhow::bail!(
            "--hardened would run the agent as root: launched as uid 0 with no sudo origin \
             (SUDO_UID) to drop to. Pass --worker-uid <uid> to name the agent's uid, or \
             --allow-root to keep uid 0 deliberately; nothing was run"
        );
    }
    #[cfg(not(unix))]
    {
        let _ = allow_root;
        Ok(None)
    }
}

// WO-49@v1: validate worker credentials before dropping the supervised child.
fn resolve_worker_creds(
    worker_uid: Option<u32>,
    worker_gid: Option<u32>,
) -> Result<Option<gate::WorkerCreds>> {
    let Some(uid) = worker_uid else {
        if worker_gid.is_some() {
            anyhow::bail!("--worker-gid requires --worker-uid");
        }
        return Ok(None);
    };
    if uid == 0 {
        anyhow::bail!("--worker-uid 0 is not a privilege drop; omit the flag to run as root");
    }
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            anyhow::bail!(
                "--worker-uid needs a root supervisor to drop from (euid={euid}); run under sudo"
            );
        }
    }
    // Default the gid to the uid when not given explicitly — the conventional
    // per-user primary group on a freshly provisioned account.
    let gid = worker_gid.unwrap_or(uid);
    Ok(Some(gate::WorkerCreds { uid, gid }))
}

// WO-224@v1: represent the values shared by the local exec and remote bootstrap.
// WO-224: keep the home and login name together as one worker identity.
struct WorkerIdentity {
    // WO-224@v1: a worker home can be a non-UTF-8 passwd path.
    // WO-224: preserve the directory bytes for HOME.
    home: PathBuf,
    // WO-224@v1: use the same account name for USER and LOGNAME.
    // WO-224: preserve the passwd login name as an OS string.
    name: OsString,
}

// WO-224@v1: share the run-directory and synthetic login identity with SSH.
// WO-224: use the dispatch directory as HOME when a numeric UID has no account.
fn anonymous_worker_identity(home: PathBuf) -> WorkerIdentity {
    WorkerIdentity {
        home,
        name: "bulwark-worker".into(),
    }
}

// WO-224@v1: look up the target UID before forking or applying Landlock.
// WO-224: distinguish an anonymous UID from an account lookup failure.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn passwd_worker_identity(uid: u32) -> Result<Option<WorkerIdentity>> {
    use std::os::unix::ffi::OsStringExt;

    // WO-224@v1: use caller-owned NSS storage so no static passwd record escapes.
    // WO-224: grow the buffer when a directory-service record needs more room.
    let mut buffer = vec![0u8; 4096];
    loop {
        // WO-224@v1: libc initializes the record only on a successful lookup.
        // WO-224: read the passwd record only when NSS returns a result.
        let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
        // WO-224@v1: an unset result pointer distinguishes an anonymous UID.
        // WO-224: check NSS's result pointer alongside its return code.
        let mut found = std::ptr::null_mut();
        // WO-224@v1: use the reentrant passwd lookup on both supported platforms.
        // WO-224: pass the full storage length so NSS can detect insufficient space.
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        // WO-224@v1: only a successful lookup with no entry uses the synthetic identity.
        // WO-224: report lookup failures before launching under the wrong environment.
        match status {
            libc::ERANGE => buffer.resize(buffer.len() * 2, 0),
            0 if found.is_null() => return Ok(None),
            0 => {
                // WO-224@v1: copy the fields while the NSS buffer is still live.
                // WO-224: keep both identity strings independent of the passwd record.
                let entry = unsafe { entry.assume_init() };
                anyhow::ensure!(
                    !entry.pw_dir.is_null() && !entry.pw_name.is_null(),
                    "passwd entry for worker uid {uid} is missing its home or name"
                );
                return Ok(Some(unsafe {
                    WorkerIdentity {
                        home: OsString::from_vec(CStr::from_ptr(entry.pw_dir).to_bytes().to_vec())
                            .into(),
                        name: OsString::from_vec(CStr::from_ptr(entry.pw_name).to_bytes().to_vec()),
                    }
                }));
            }
            error => {
                return Err(std::io::Error::from_raw_os_error(error))
                    .with_context(|| format!("cannot look up passwd entry for worker uid {uid}"));
            }
        }
    }
}

// WO-224@v1: build the worker env from supplied inputs without changing the supervisor's.
// WO-224: inject passwd lookup and run-directory selection for non-root tests.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn build_worker_environment(
    uid: u32,
    inherited: impl IntoIterator<Item = (OsString, OsString)>,
    explicit: &WorkerEnvArgs,
    lookup: impl FnOnce(u32) -> Result<Option<WorkerIdentity>>,
    run_dir: impl FnOnce() -> Result<PathBuf>,
) -> Result<std::collections::BTreeMap<OsString, OsString>> {
    // WO-224@v1: the effective worker UID selects the account and home.
    // WO-224: resolve the run directory only for a passwd-less worker.
    let identity = match lookup(uid)? {
        Some(identity) => identity,
        None => anonymous_worker_identity(run_dir()?),
    };
    // WO-224@v1: preserve unrelated inherited environment keys.
    // WO-224: edit a child-only snapshot of the supervisor environment.
    let mut env = inherited
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    // WO-224@v1: strip the supervisor's session endpoints unless set in argv.
    // WO-224: replace inherited session addresses with only the named overrides.
    for key in WORKER_SESSION_VARS {
        env.remove(std::ffi::OsStr::new(key));
    }
    // WO-224@v1: the CLI can put back only the session values it named.
    // WO-224: retain the exact values supplied in the worker environment arguments.
    env.extend(
        explicit
            .overrides
            .iter()
            .map(|(key, value)| (key.into(), value.into())),
    );
    // WO-224@v1: both login names follow the account or shared synthetic identity.
    // WO-224: replace all three supervisor identity variables in the child environment.
    env.extend([
        ("HOME".into(), identity.home.into_os_string()),
        ("USER".into(), identity.name.clone()),
        ("LOGNAME".into(), identity.name),
    ]);
    Ok(env)
}

// WO-224@v1: carry the credential drop and its prebuilt environment to exec.
// WO-224: keep the backing C strings alive through fork and exec.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) struct Worker {
    // WO-224@v1: use the same UID for identity lookup and credential drop.
    // WO-224: pair the existing credentials with their environment.
    creds: gate::WorkerCreds,
    // WO-224@v1: own the storage that envp's entries point into.
    // WO-224: retain the C strings while the child can use their pointers.
    _entries: Vec<CString>,
    // WO-224@v1: assemble the null-terminated environment pointer array before fork.
    // WO-224: keep environment allocation out of the forked child.
    envp: Vec<*mut libc::c_char>,
}

// WO-302@v1: the read floor checks the exact NAME=VALUE entries the worker will exec with.
#[cfg(target_os = "macos")]
impl Worker {
    // WO-302@v1: read-only view of the prepared environment, for checks before fork.
    pub(crate) fn env_entries(&self) -> &[CString] {
        &self._entries
    }
}

// WO-224@v1: the unsupported gate never starts a worker.
// WO-224: keep its credential-only interface and fail-closed behavior.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
type Worker = gate::WorkerCreds;

// WO-224@v1: prepare a worker environment only when there will be a UID drop.
// WO-224: perform NSS lookup, environment reads and allocation before the gate starts.
fn prepare_worker(
    creds: Option<gate::WorkerCreds>,
    explicit: &WorkerEnvArgs,
    remote_run_dir: Option<&Path>,
) -> Result<Option<Worker>> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // WO-224@v1: a launch without a drop keeps exec's inherited environment.
        // WO-224: skip NSS and environment preparation when credentials are unchanged.
        let Some(creds) = creds else {
            return Ok(None);
        };
        // WO-224@v1: reuse the dispatch directory for SSH and the working directory locally.
        // WO-224: choose an anonymous home from the run context without inheriting HOME.
        let env = build_worker_environment(
            creds.uid,
            std::env::vars_os(),
            explicit,
            passwd_worker_identity,
            || match remote_run_dir {
                Some(dir) => Ok(dir.to_path_buf()),
                None => std::env::current_dir().context("cannot resolve anonymous worker HOME"),
            },
        )?;
        // WO-224@v1: encode each final environment assignment before fork.
        // WO-224: keep arbitrary OS-string bytes in the exec environment.
        let entries = env
            .into_iter()
            .map(|(mut name, value)| {
                name.push("=");
                name.push(value);
                CString::new(name.as_encoded_bytes())
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        // WO-224@v1: terminate envp as required by the exec ABI.
        // WO-224: store pointers only after all environment strings are built.
        let envp = entries
            .iter()
            .map(|entry| entry.as_ptr().cast_mut())
            .chain(std::iter::once(std::ptr::null_mut()))
            .collect();
        Ok(Some(Worker {
            creds,
            _entries: entries,
            envp,
        }))
    }
    // WO-224@v1: the unsupported gate never uses a prepared environment.
    // WO-224: let the stub keep its original credential argument.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (&explicit.overrides, remote_run_dir);
        Ok(creds)
    }
}

/// SAFETY: call only in a forked child or the single-threaded Landlock launcher.
/// `argv` must contain a null-terminated array of pointers to live C strings.
// WO-224@v1: install the child-only environment without allocating after fork.
// WO-224: preserve execvp's PATH lookup and restore environ if exec fails.
unsafe fn exec_worker(prog: &CStr, argv: &[*const libc::c_char], worker: Option<&Worker>) {
    // WO-224@v1: the Linux libc environ slot holds the execvp environment.
    // WO-224: use the process's environment slot so execvp keeps its usual lookup.
    #[cfg(target_os = "linux")]
    extern "C" {
        // WO-224@v1: bind the libc slot for the null-terminated environment array.
        // WO-224: replace the array only across exec in the single-threaded process.
        static mut environ: *mut *mut libc::c_char;
    }
    // WO-224@v1: replace environ only after a credential drop.
    // WO-224: leave the process environment untouched when there is no worker.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(worker) = worker {
        // WO-224@v1: use the libc environment slot directly on Linux.
        // WO-224: avoid forming a Rust reference to the mutable libc static.
        #[cfg(target_os = "linux")]
        let slot = std::ptr::addr_of_mut!(environ);
        // WO-224@v1: macOS exposes its environment slot through a libc accessor.
        // WO-224: target the same slot macOS execvp reads.
        #[cfg(target_os = "macos")]
        let slot = libc::_NSGetEnviron();
        // WO-224@v1: the prepared strings outlive execvp and any failure return.
        // WO-224: restore the previous slot on failure before the worker storage drops.
        let previous = slot.replace(worker.envp.as_ptr().cast_mut());
        libc::execvp(prog.as_ptr(), argv.as_ptr());
        slot.write(previous);
        return;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = worker;
    libc::execvp(prog.as_ptr(), argv.as_ptr());
}

/// Build the gate mode + mark paths for a `run` and dispatch.
/// Refuse operator `--hardened --allow` grants that Landlock cannot enforce
/// faithfully. Hardened mode maps each grant to a `path_beneath` rule keyed on
/// the glob's concrete directory prefix; a glob with a non-trailing or
/// single-segment wildcard silently widens to that whole subtree (a `*.log`
/// grant becomes the whole directory; `**/*.log` becomes `/`). Rather than grant
/// a broad read floor by surprise, require the operator to state it explicitly
/// as a concrete path or a trailing `/**` subtree. The runtime base set is not
/// operator input and is not refused here; WO-142@v1: it is checked where the
/// rule is added (`hardened::apply_read_floor`), which skips any base glob
/// that would widen instead of flooring the whole prefix.
fn reject_widening_hardened_grants(grants: &[String]) -> Result<()> {
    for g in grants {
        // A hardened grant must be ABSOLUTE. A relative grant (e.g. `tmp/**`) is
        // resolved against the process's working directory when the Landlock rule
        // is applied — so `tmp/**` launched from `/` floors all of `/tmp`, wider
        // than the operator could see from the grant string. The lexical
        // faithfulness check below cannot catch this (the string looks scoped), so
        // require an absolute path up front.
        if !std::path::Path::new(g).is_absolute() {
            anyhow::bail!(
                "--hardened --allow {g:?} must be an absolute path: a relative grant is \
                 resolved against the working directory when the Landlock floor is applied, \
                 so it can silently widen to a different directory than it names. Re-grant \
                 with a leading '/'."
            );
        }
        if !glob::is_landlock_faithful(g) {
            let prefix = glob::landlock_prefix(g);
            anyhow::bail!(
                "--hardened --allow {g:?} cannot be enforced faithfully: Landlock is \
                 path-based and would grant the entire subtree {prefix:?} — broader than \
                 the pattern. Re-grant explicitly as a concrete path or a trailing '/**' \
                 subtree (e.g. '{prefix}/**' to accept the whole subtree, or name the exact \
                 file/dir)."
            );
        }
        // The faithfulness check above is purely lexical on the glob string.
        // hardened mode then applies the Landlock rule via `open(O_PATH)`, which
        // FOLLOWS symlinks — so an operator grant whose concrete prefix is a
        // symlink to a broader directory (e.g. `/home/agent/logs` -> `/`) would
        // silently floor the symlink TARGET, wider than named and invisible in the
        // grant string. Reject any operator grant whose concrete prefix resolves
        // through a symlink to a different path; the operator must name the real
        // target. Base-set system aliases like `/lib -> /usr/lib` are not operator
        // input and never reach this check.
        let prefix = glob::landlock_prefix(g);
        if let Ok(real) = std::fs::canonicalize(&prefix) {
            let real_s = real.to_string_lossy();
            if real_s != prefix {
                anyhow::bail!(
                    "--hardened --allow {g:?} resolves through a symlink \
                     ({prefix} -> {real_s}): Landlock would floor the wider symlink \
                     target, not the path you named. Re-grant the real path explicitly \
                     (e.g. {real_s:?} or a trailing '/**' under it)."
                );
            }
        }
    }
    Ok(())
}

// WO-73@v1: refuse hardened grants that Landlock would enforce more broadly.
// WO-117@v1: enforce and measure the same file-backed policy snapshot.
// WO-224@v1: prepare the environment once for whichever worker identity will exec.
// WO-224: keep passwd lookup before any gate or Landlock restriction is installed.
// WO-268@v1: privileged runs open receipts using the path validated at startup.
// WO-268: bind the checked receipts path to the run arguments before dispatch.
fn cmd_run(args: RunArgs) -> Result<i32> {
    // WO-258@v1: root must never start the gate from a location a non-root uid
    // can modify — a trojaned binary owns the next root launch. Refuse before any
    // config is read or any gate process starts. The waiver warns once, marks the
    // run summary `engine_unverified`, and skips the refusal (dev/test only).
    // WO-269@v1: a launch carries its completed check into the shared run path.
    // WO-269: use either check result for the same receipt marking below.
    let waived = args
        .engine_check
        .resolve(refuse_root_from_user_writable_path)?;
    receipt::set_engine_unverified(waived);

    // WO-317: classify the resolved directory before choosing exclusive creation or append.
    let ssh_receipts = args
        .receipts
        .is_some_and(|path| receipt_in_reserved_dir(path, Path::new(REMOTE_RECEIPTS_DIR)));
    if ssh_receipts {
        // WO-317: validate and prepare the sink before opening either consent lane.
        let path = args.receipts.expect("SSH receipts path present");
        (|| {
            // WO-317: reserve this directory for privileged SSH consent-run files.
            anyhow::ensure!(
                may_write_ssh_receipts(
                    matches!(args.consent, ConsentMode::Remote),
                    args.deny_all,
                    args.watch,
                    args.hardened,
                    unsafe { libc::geteuid() },
                ),
                "SSH receipts require a privileged remote consent run"
            );
            // WO-317: verify the exact filename shape before creating any directory.
            let run_id = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".jsonl"))
                .context("expected an SSH receipt filename ending in .jsonl")?;
            validate_remote_run_id(run_id)?;
            prepare_default_receipts_dir(Path::new(REMOTE_RECEIPTS_DIR))?;
            receipt::set_ssh_receipt_identity(run_id)
        })()
        .with_context(|| {
            format!(
                "cannot prepare SSH receipts {}; nothing was run",
                path.display()
            )
        })?;
    }

    // WO-268@v1: a directory writer can replace the name of an open receipts file.
    // WO-268: check the file sink before run or launch can start a worker.
    let checked_receipts = if !args.watch && unsafe { libc::geteuid() } == 0 {
        args.receipts.map(check_run_receipts_path).transpose()?
    } else {
        None
    };
    // WO-268: use the validated path so the opener need not follow the original aliases.
    let mut args = RunArgs {
        // WO-268: retain the supplied path for watch and non-root runs.
        receipts: checked_receipts.as_deref().or(args.receipts),
        ..args
    };

    // Hardened mode: enforce the allowlist as a kernel Landlock floor, then
    // exec the agent. Crash-safe — no supervisor, the restriction is in the
    // kernel on the agent process itself. This call does not return on success
    // (it execs into the command).
    if args.hardened {
        if !args.protect.is_empty() {
            anyhow::bail!("--hardened uses --allow grants, not --protect");
        }
        reject_widening_hardened_grants(args.allow)?;
        let mut al = AllowList::new(args.allow.to_vec());
        if args.no_base_set {
            al = al.without_base();
        }
        // WO-144@v1: this branch used to refuse --worker-uid ("no supervised
        // child to drop") and exec in-process at whatever uid launched it, so
        // `sudo bulwark run --hardened` ran the agent as root. Resolve the
        // worker the way the forking paths do and drop in-process instead.
        let worker = hardened_worker_creds(args.worker_uid, args.worker_gid, args.allow_root)?;
        // WO-224@v1: resolve the worker environment while passwd is still readable.
        // WO-224: prepare Landlock exec with the same identity and session rules.
        let worker = prepare_worker(worker, &args.worker_env, None)?;
        return run_hardened(&al.allowed_globs(), args.command, worker);
    }

    // WO-49: resolve the optional worker credentials once, up front, so every
    // forking gate path drops the child the same way. Validation fails the run
    // before any integrity state is written.
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(unused_mut))]
    let mut worker = resolve_worker_creds(args.worker_uid, args.worker_gid)?;

    // Root-agent safety. A supervised agent left at uid 0 can evade the gate,
    // differently per platform but with the same fix (drop it to a non-root uid):
    //   - Linux: a root agent with CAP_SYS_ADMIN can remount cgroupfs and migrate
    //     out of the supervised cgroup scope.
    //   - macOS: a root agent can SIGKILL the Endpoint Security edge; the kernel
    //     then allows opens in the brief window before the supervisor reaps it
    //     (fail-open on edge death). An unprivileged agent cannot kill the root
    //     edge, so it cannot reach that window.
    // If no explicit worker drop was requested and the operator did not pass
    // --allow-root, drop a would-be-root agent to the invoking user where we can.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if worker.is_none() && !args.allow_root {
        // WO-232@v2: keep default UID resolution and let the remote gate diagnose root refusal.
        let validates_lanes = cfg!(target_os = "linux")
            && matches!(args.consent, ConsentMode::Remote)
            && !args.deny_all
            && !args.watch;
        // WO-232@v2: only suppress the fallback warning on the path that checks the lanes.
        worker = root_default_worker(!validates_lanes)?;
    }
    let _ = args.allow_root; // consumed only on unix; keep the field live elsewhere

    // WO-224@v1: an anonymous remote worker keeps its dispatch directory as HOME.
    // WO-224: take the run directory from the remote lane path, not ambient HOME.
    let remote_run_dir = if matches!(args.consent, ConsentMode::Remote) {
        args.prompt_out
            .as_deref()
            .and_then(Path::parent)
            .filter(|dir| dir.is_absolute())
    } else {
        None
    };
    // WO-224@v1: build the environment in the supervisor before starting the gate.
    // WO-224: bind the prepared environment to the credentials used by each backend.
    let prepared_worker = prepare_worker(worker, &args.worker_env, remote_run_dir)?;

    // Allow-list (CI) mode: default-deny, allow only the grants + runtime base.
    // Non-interactive — there is no consent provider. Mark every mounted
    // filesystem so each open the agent makes is seen and judged.
    if args.deny_all {
        if !args.protect.is_empty() {
            anyhow::bail!(
                "--deny-all (allowlist) and --protect (deny-list) are mutually exclusive"
            );
        }
        let mut al = AllowList::new(args.allow.to_vec());
        if args.no_base_set {
            al = al.without_base();
        }
        // Snapshot the inodes reachable under each grant NOW, before the agent
        // runs, so grant decisions can be gated on inode identity rather than the
        // mutable path — defeating a later hardlink/rename of a foreign file into
        // a granted path.
        al.snapshot_grants();
        // Default-deny only holds if EVERY filesystem the agent could read from
        // is marked. A single mark on `/` misses other mounts (tmpfs `/tmp`, a
        // separate `/var` or data volume, network mounts) — opens there would be
        // invisible to the gate and silently allowed. So mark every real mount.
        let mark_paths = real_mount_points();
        let mode = GateMode::AllowList { allow: &al };
        return gate::run(
            mode,
            None,
            Duration::from_secs(args.consent_timeout),
            &mark_paths,
            args.receipts,
            args.command,
            // WO-224@v1: allow-list runs execute with the same prepared environment.
            // WO-224: pass the worker environment through the allow-list entry point.
            prepared_worker,
            // WO-328@v2: the allow-list route has no integrity run record.
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            None,
        )
        .map(|o| o.exit_code);
    }

    // WO-30: non-Linux socket consent is a platform-not-implemented path, not a
    // supervised run. Refuse before the integrity state marks an unclean launch.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    if matches!(args.consent, ConsentMode::Socket) {
        socket::ensure_available()?;
    }

    // WO-117 (R1): the policy file is opened and read exactly once per run, for
    // both parsing and digesting. `launch` already took its snapshot; `run`
    // takes it here from the source the dispatcher resolved.
    let snapshot = match std::mem::replace(&mut args.policy_input, PolicyInput::None) {
        PolicyInput::Ready(snapshot) => Some(*snapshot),
        PolicyInput::Resolve(source) => Some(snapshot_policy(&source)?),
        PolicyInput::None => None,
    };

    let (protected, mark_paths): (ProtectedSet, Vec<PathBuf>) = if !args.protect.is_empty() {
        // Explicit paths: strict resolution (a missing path is an error).
        let set = ProtectedSet::resolve(args.protect)?;
        (set, args.protect.to_vec())
    } else {
        // Policy-driven: explicit --policy, else --profile, else a Bulwark.toml
        // in the cwd, else the built-in default profile.
        // WO-117: a file-backed policy is the snapshot's parsed bytes, the same
        // bytes the integrity record below digests; --profile loads no file.
        let profile_policy;
        let launch_policy;
        let policy: &Policy = if !args.launch_protect.is_empty() {
            // WO-141@v1: a launch profile's protect list is a [protected]
            // section by another name. Wrap it as one so the expansion, the
            // concrete/glob split and the lenient resolution below are the
            // single implementation `run --policy` uses; the snapshot still
            // supplies the integrity record.
            launch_policy = Policy {
                protected: Protected {
                    prompt: args.launch_protect.to_vec(),
                },
                ..Policy::default()
            };
            &launch_policy
        } else {
            match &snapshot {
                Some(s) => &s.policy,
                None => {
                    profile_policy = load_policy(args.profile, args.policy_path)?;
                    &profile_policy
                }
            }
        };
        // WO-145@v2: `~` in a protect entry is not one user's home. Until
        // 0.9.2 it was expanded from $HOME, which under plain sudo on Linux is
        // /root while the agent runs as the invoking user: that user's real
        // ~/.ssh went unprotected, silently. A `~/` entry now means that path
        // under every home on the host; an absolute entry is exact; any other
        // relative entry refuses the run before anything starts.
        let homes = policy::host_homes();
        let has_tilde = policy
            .protected
            .prompt
            .iter()
            .any(|e| e == "~" || e.starts_with("~/"));
        // WO-240@v1: watch enforces nothing, so its line must not claim protection.
        if has_tilde && args.watch {
            eprintln!(
                "[bulwark] watching: `~/` entries are flagged would_deny under every home \
                 directory on this host ({} home(s))",
                homes.len()
            );
        } else if has_tilde {
            eprintln!(
                "[bulwark] protecting: `~/` entries are protected under every home directory \
                 on this host ({} home(s))",
                homes.len()
            );
        }
        // WO-145@v2: when the agent will run as a KNOWN non-root uid, at
        // least one enumerated home must be owned by it, or `~/` entries do not
        // cover that user's own home (LDAP/AD/SSSD accounts and homes outside
        // /home|/Users are not enumerated). An explicit `--worker-uid` with no
        // passwd entry is an anonymous worker that owns no home (exempt).
        #[cfg(unix)]
        let agent_uid = match worker {
            Some(w) => Some(w.uid),
            None => {
                let euid = unsafe { libc::geteuid() };
                if euid != 0 {
                    Some(euid)
                } else {
                    None
                }
            }
        };
        #[cfg(not(unix))]
        let agent_uid: Option<u32> = worker.map(|w| w.uid);
        if has_tilde {
            if let Some(uid) = agent_uid {
                if homes_owned_by_uid(&homes, uid).is_empty() {
                    anyhow::bail!(
                        "the agent will run as uid {uid}, but no home directory on this host \
                         is owned by that uid. Its account may come from LDAP/AD/SSSD, or its \
                         home may be outside /home or /Users, so `~/` protect entries would \
                         not cover that user's own home. Pass absolute --protect paths for \
                         that user's protected files; nothing was run"
                    );
                }
            }
        }
        let concrete = policy.concrete_protected_paths(&homes)?;
        let globs = policy.protected_globs(&homes)?;
        if !globs.is_empty() {
            eprintln!(
                "[bulwark] note: {} wildcard protected pattern(s) are not yet matched at \
                 decision time in the MVP (only concrete paths resolve to inodes): {}",
                globs.len(),
                globs.join(", ")
            );
        }
        // WO-145@v2: stat each expanded protect path once with its origin
        // home, so a non-absent failure names the home (and that it may belong
        // to another user) and points at absolute --protect. Stat only the
        // expanded paths — never readdir inside a home (which could trigger an
        // automount).
        for p in &concrete {
            use std::os::unix::fs::MetadataExt;
            match std::fs::metadata(p) {
                Ok(_) => {}
                Err(e) if protect_stat_is_absent(&e) => {}
                Err(e) => {
                    let origin = origin_home(p, &homes);
                    let other = match (origin, agent_uid) {
                        (Some(h), Some(uid)) => std::fs::metadata(h)
                            .map(|m| m.uid() != uid)
                            .unwrap_or(false),
                        _ => false,
                    };
                    anyhow::bail!(describe_g3_stat_error(p, origin.unwrap_or("?"), other, &e));
                }
            }
        }
        // WO-131@v1: a stat failure that does not prove the path absent (EACCES,
        // EIO, ...) refuses the run here, before any launch or state write,
        // naming the path and the OS error. Only absent paths are skipped.
        let resolved = ProtectedSet::resolve_lenient(&concrete)?;
        if !resolved.skipped.is_empty() {
            let names = resolved
                .skipped
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            eprintln!(
                "[bulwark] note: {} protected path(s) not present on this host, skipped: {names}",
                resolved.skipped.len()
            );
        }
        // WO-131@v1: mark only the paths that resolved. Marking every requested
        // path handed the skipped, absent ones to fanotify_mark too, which failed
        // with ENOENT and aborted the run (seen on the CI runner for ~/.ssh). A
        // path that stats but cannot be marked still refuses the run in the gate;
        // a path that cannot be stat'ed at all was refused above, never skipped.
        let marks = resolved.present.clone();
        (resolved.set, marks)
    };

    // WO-240@v1: watch has the same protect set and privilege drop as run, but it
    // enforces nothing, so it neither consults nor records integrity state.
    if args.watch {
        let _ = mark_paths;
        return cmd_watch(
            &protected,
            args.receipts,
            args.command,
            // WO-224@v1: watched workers use the prepared environment at exec.
            // WO-224: apply the same worker identity under record-only enforcement.
            prepared_worker,
            args.watch_json,
        );
    }

    // Integrity circuit-breaker (WO-13): evaluate whether this run is tainted by
    // an unclean prior restart or object-identity drift, record this run's
    // context, and (if tainted) bypass the allow-session cache so every protected
    // open is freshly decided until an operator runs `bulwark reset`.
    let state_path = args
        .state
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(integrity::DEFAULT_STATE_PATH));
    let objects = protected_object_ids(&mark_paths);
    // WO-117: the one place the policy digest is computed (run, launch and ssh
    // all arrive here). A Bulwark.toml an in-tree agent rewrote is caught on the
    // next launch as PolicyChanged. `bulwark allow`, `bulwark deny` and
    // deny-forever persistence deliberately do NOT refresh this record: an
    // in-tree agent can invoke them too, so the next run taints once and the
    // operator acknowledges the edit with `bulwark reset`.
    let policy = snapshot.as_ref().map(|s| s.record.clone());
    let run_ctx = integrity::RunContext { policy, objects };
    // WO-328@v2: register a live run while retaining the existing taint banner and receipt.
    let (run, verdict) = integrity::Run::start(&state_path, &run_ctx, |verdict| {
        // WO-328@v2: only tainted verdicts emit the existing warning and receipt.
        let integrity::Integrity::Tainted(reason) = verdict else {
            return Ok(());
        };
        // WO-328@v2: render the same detected reason in the warning and audit receipt.
        let desc = reason.describe();
        eprintln!("[bulwark] INTEGRITY TAINTED: {desc} — protected reads require fresh consent; clear with `bulwark reset`");
        // One audit receipt for the taint, so the decision is on the record.
        // WO-317: keep the human integrity line outside the per-open SSH file.
        // WO-328@v2: keep the receipt open before registration so a receipt error leaves no run record.
        let mut log = ReceiptLog::new(if ssh_receipts { None } else { args.receipts })?;
        log.record(&Receipt {
            pid: std::process::id() as i32,
            dev: 0,
            ino: 0,
            decision: Decision::Deny,
            path: "",
            ancestry: "",
            reason: &format!("integrity tainted: {desc}"),
            // WO-316@v2: name the declared source.
            source: receipt::ReceiptSource::Integrity,
            would_deny: false, // WO-240@v1: only watch receipts carry the flag.
        });
        Ok(())
    })?;
    let tainted = verdict.is_tainted();

    // Build the consent provider for protected opens. `static` denies by
    // default (no prompt); `socket` asks the operator off-band. The socket
    // provider is bound BEFORE the gate forks the agent, and its root pid is
    // the supervisor itself so the agent tree is refused as an answerer.
    let timeout = Duration::from_secs(args.consent_timeout);
    let supervisor_pid = std::process::id() as i32;
    let code = match args.consent {
        ConsentMode::Static => {
            let mut decider = CachingProvider::new(StaticDeny);
            if tainted {
                decider = decider.tainted();
            }
            let mode = GateMode::DenyList {
                protected: &protected,
            };
            gate::run(
                mode,
                Some(Box::new(decider)),
                Duration::from_secs(args.consent_timeout),
                &mark_paths,
                args.receipts,
                args.command,
                // WO-224@v1: use the prepared environment with static consent.
                // WO-224: keep the static gate's worker on the shared exec path.
                prepared_worker,
                // WO-328@v2: the state lock is already released; forked children only inherit this run lock.
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                Some(run.record_fd()),
            )
            .map(|o| o.exit_code)
        }
        ConsentMode::Socket => {
            let sock =
                socket::absolutize(&args.consent_socket.unwrap_or_else(default_consent_socket));
            let provider = SocketProvider::bind(&sock, supervisor_pid, timeout)?;
            // WO-147@v1: bind() places the node inside a sibling 0700 directory
            // (`bound_path`); print the real path so the operator can `ls` it.
            // The `--socket` value stays the requested path, which both sides
            // resolve the same way.
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let shown = socket::bound_path(&sock);
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let shown = sock.clone();
            eprintln!(
                "[bulwark] consent socket ready — answer with: bulwark consent --socket {} (node at {})",
                sock.display(),
                shown.display()
            );
            let mut decider = CachingProvider::new(provider);
            if tainted {
                decider = decider.tainted();
            }
            let out = {
                let mode = GateMode::DenyList {
                    protected: &protected,
                };
                gate::run(
                    mode,
                    Some(Box::new(decider)),
                    timeout,
                    &mark_paths,
                    args.receipts,
                    args.command,
                    // WO-224@v1: use the prepared worker after binding the consent socket.
                    // WO-224: keep the consent provider and the child's environment independent.
                    prepared_worker,
                    // WO-328@v2: keep the run lock in the supervisor only.
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    Some(run.record_fd()),
                )?
            };
            // Persist any deny-forever decisions as protected globs so they
            // hold across sessions (path, not inode — inodes are reused).
            persist_deny_forever(&out.deny_forever_paths, args.policy_path);
            Ok(out.exit_code)
        }
        // WO-224@v1: pass the prepared worker through remote consent setup.
        // WO-224: preserve the dispatch-directory fallback at remote worker exec.
        // WO-328@v2: keep remote setup refusals on the normal cleanup path.
        ConsentMode::Remote => {
            cmd_run_remote(&protected, &mark_paths, &args, prepared_worker, &run)
        }
    };

    // WO-328@v2: end only paths that reach normal cleanup and keep newer state from other runs.
    if let Err(e) = run.finish() {
        eprintln!("[bulwark] warn: could not record clean shutdown: {e:#}");
    }
    // WO-317: the gate has dropped its log, so this states what an SSH run failed to persist.
    receipt::report_ssh_record_loss();
    code
}

// WO-240@v1: study evidence lives where the watched (non-root) uid cannot edit it.
// WO-325: audited root launches share the existing Linux watch receipts directory.
// WO-315: use the same engine state hierarchy for root SSH dispatch receipts.
#[cfg(not(target_os = "macos"))]
const WATCH_RECEIPTS_DIR: &str = "/var/lib/bulwark/watch";

// WO-315: use the real macOS state path under the root-owned /private/var hierarchy.
#[cfg(target_os = "macos")]
const WATCH_RECEIPTS_DIR: &str = "/private/var/lib/bulwark/watch";

// WO-240@v1: refuse a receipts directory the watched agent could write: write
// access to the directory is enough to unlink the root-owned receipts file, and
// the report would then have no evidence to read.
/// Require `dir` to be a real (non-symlink) root-owned directory that group and
/// others cannot write.
// WO-268: share the final-directory check with the existing watch validation.
// WO-325: build the shared directory validator on both launch platforms.
fn check_watch_receipts_dir(dir: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(dir)
        .with_context(|| format!("cannot stat {}; nothing was run", dir.display()))?;
    // WO-268@v1: share watch's directory rule with enforced runs.
    // WO-268: keep the sticky-ancestor exception disabled for watch.
    check_receipts_dir(dir, &meta, false)
}

// WO-268@v1: apply the WO-240 rule to each directory a privileged run traverses.
// WO-268: require directory metadata as well as a trusted owner and mode.
fn check_receipts_dir(dir: &Path, meta: &std::fs::Metadata, is_ancestor: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // WO-268@v1: reject non-directories and modes that allow an unsafe component.
    // WO-268: keep the existing diagnostic for directories that fail the mode check.
    if !meta.is_dir() || !receipts_dir_is_trusted(meta.uid(), meta.mode(), is_ancestor) {
        anyhow::bail!(
            "{} must be a root-owned directory not writable by group or others; nothing was run",
            dir.display()
        );
    }
    Ok(())
}

// WO-268@v1: a root-owned sticky ancestor protects the next root-owned entry from replacement.
// WO-268: allow S_ISVTX only for ancestors whose next entry is checked by the walk.
fn receipts_dir_is_trusted(uid: u32, mode: u32, is_ancestor: bool) -> bool {
    uid == 0 && (mode & 0o022 == 0 || (is_ancestor && mode & 0o1000 != 0))
}

// WO-268@v1: a writable ancestor can move the whole receipts directory.
// WO-268: resolve the receipt parent before the gate opens the file.
fn check_run_receipts_path(path: &Path) -> Result<PathBuf> {
    // WO-268: attach the configured path and placement advice to resolution failures.
    let checked = || -> Result<PathBuf> {
        // WO-268: leave the final filename for the receipts opener's file checks.
        let filename = path.file_name().context("receipts path must name a file")?;
        // WO-268: a bare filename uses the working directory.
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        // WO-268: begin the walk at the filesystem root even for relative paths.
        let cwd = (!parent.is_absolute())
            .then(std::env::current_dir)
            .transpose()
            .context("cannot resolve the current directory for receipts")?;
        // WO-268: include the cwd's own ancestors in relative path validation.
        let absolute = cwd
            .as_ref()
            .map_or_else(|| parent.to_path_buf(), |cwd| cwd.join(parent));
        // WO-268: bound link resolution even when the configured path contains a cycle.
        let mut links_left = 40;
        // WO-268: require a final directory with no group or other write bits.
        let checked_dir = check_receipts_ancestors(&absolute, &mut links_left, false)?;
        // WO-268@v1: a cwd rename during validation must not select a different directory.
        // WO-268: verify the checked absolute prefix still represents the real cwd.
        if cwd
            .as_deref()
            .is_some_and(|cwd| !same_file(Path::new("."), cwd))
        {
            anyhow::bail!("the current directory changed while checking the receipts path");
        }
        Ok(checked_dir.join(filename))
    };
    checked().with_context(|| {
        format!(
            "refusing --receipts {} before starting the agent. Put receipts under a root-owned \
             directory with root-owned ancestors and no group or other write access",
            path.display()
        )
    })
}

// WO-317: an allow-list run also accepts --consent remote, so deny_all must be refused by name.
fn may_write_ssh_receipts(
    consent_remote: bool,
    deny_all: bool,
    watch: bool,
    hardened: bool,
    euid: u32,
) -> bool {
    consent_remote && !deny_all && !watch && !hardened && euid == 0
}

// WO-317: classify aliases by their resolved parent, including the first run before mkdir.
fn receipt_in_reserved_dir(path: &Path, reserved: &Path) -> bool {
    // WO-317: resolve every existing component before appending a missing directory suffix.
    fn resolve_dir(dir: &Path) -> Option<PathBuf> {
        // WO-317: include the current directory for relative receipt arguments.
        let absolute = if dir.is_absolute() {
            dir.to_path_buf()
        } else {
            std::env::current_dir().ok()?.join(dir)
        };
        // WO-317: find a prefix the filesystem can resolve without creating directories.
        for prefix in absolute.ancestors() {
            match prefix.canonicalize() {
                Ok(mut resolved) => {
                    // WO-317: do not turn a traversal through a nonexistent directory into a valid path.
                    let suffix = absolute.strip_prefix(prefix).ok()?;
                    if suffix
                        .components()
                        .all(|part| matches!(part, std::path::Component::Normal(_)))
                    {
                        resolved.push(suffix);
                        return Some(resolved);
                    }
                    return None;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
        }
        None
    }

    path.parent()
        .and_then(|parent| {
            resolve_dir(if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            })
        })
        .zip(resolve_dir(reserved))
        .is_some_and(|(parent, reserved)| parent == reserved || same_file(&parent, &reserved))
}

// WO-268@v1: trusted system links such as macOS /var still need their targets checked.
// WO-268: walk from the root so a writable component cannot hide behind a link or `..`.
fn check_receipts_ancestors(
    dir: &Path,
    links_left: &mut u32,
    followed_by_component: bool,
) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;

    // WO-268: extend only the prefix whose directories have already passed the check.
    let mut checked = PathBuf::new();
    // WO-268@v1: distinguish the final receipt directory from its ancestors.
    // WO-268: look ahead without skipping any component the path traverses.
    let mut components = dir.components().peekable();
    // WO-268: check each entry in order so the sticky exception includes its next entry.
    while let Some(component) = components.next() {
        checked.push(component);
        // WO-268: inspect the component itself before following a symlink.
        let meta = checked
            .symlink_metadata()
            .with_context(|| format!("cannot stat receipts directory {}", checked.display()))?;
        // WO-268: a link target can also be followed by components in the original path.
        let is_ancestor = followed_by_component || components.peek().is_some();
        // WO-268@v1: a sticky directory is safe only if the next entry is also trusted.
        // WO-268: apply the mode exception before checking the next entry's ownership.
        if !meta.is_symlink() {
            check_receipts_dir(&checked, &meta, is_ancestor)?;
            continue;
        }
        // WO-268@v1: a root-owned link is protected even inside a root-owned sticky directory.
        // WO-268: require a trusted link entry before recursing into its target.
        if meta.uid() != 0 || *links_left == 0 {
            anyhow::bail!(
                "cannot follow receipts directory symlink {}",
                checked.display()
            );
        }
        // WO-268: spend one entry from the shared link-resolution budget.
        *links_left -= 1;
        // WO-268: validate every directory reached via the link, including intermediate links.
        let target = checked.read_link().with_context(|| {
            format!(
                "cannot read receipts directory symlink {}",
                checked.display()
            )
        })?;
        // WO-268: resolve relative link targets from their containing directory.
        checked.pop();
        checked.push(target);
        // WO-268: keep the final-directory rule when a path ends at a link target.
        checked = check_receipts_ancestors(&checked, links_left, is_ancestor)?;
    }
    Ok(checked)
}

// WO-240@v1: the default receipts directory passes the same check as a supplied one.
// WO-325: share directory creation and validation while giving each command its own file prefix.
// WO-315: validate the ancestors of the shared root state directory before creating descendants.
// WO-317: share the same checked directory provisioning with remote decision receipts.
/// Default path for `watch`, root `launch`, or root `ssh`: a fresh file in [`WATCH_RECEIPTS_DIR`],
/// which must be a root-owned directory writable by nobody else.
fn default_state_receipts(prefix: &str) -> Result<PathBuf> {
    // WO-317: keep the existing filename format on the shared checked directory.
    // WO-315: start from the fixed system state path on each platform.
    let checked = prepare_default_receipts_dir(Path::new(WATCH_RECEIPTS_DIR))?;
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    // WO-325: retain watch's timestamp and PID naming and distinguish launch sessions.
    // WO-315: open the receipt using the validated directory chain.
    Ok(checked.join(format!("{prefix}-{ms}-{}.jsonl", std::process::id())))
}

// WO-317: provision watch, launch, dispatch and remote decision directories with the same checked walk.
fn prepare_default_receipts_dir(dir: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    // WO-315: find the existing prefix without treating permission errors as missing directories.
    let existing = dir
        .ancestors()
        .find(|ancestor| {
            !matches!(ancestor.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        })
        .context("cannot locate an existing state receipts directory ancestor")?;
    // WO-315: validate the existing prefix, including targets of any trusted links.
    let mut checked = check_receipts_ancestors(existing, &mut 40, existing != dir)?;
    for component in dir.strip_prefix(existing)?.components() {
        checked.push(component);
        // WO-315: check each new directory before creating anything beneath it.
        match std::fs::DirBuilder::new().mode(0o755).create(&checked) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("cannot create {}; nothing was run", checked.display())
                });
            }
        }
        check_watch_receipts_dir(&checked)?;
    }
    // WO-315: retain the existing rule that the final state directory cannot be a symlink.
    check_watch_receipts_dir(dir)?;
    // WO-317: use the checked path so callers need not follow directory aliases again.
    Ok(checked)
}

// WO-240@v1: run the tree under the record-only gate, then print the report.
// WO-224@v1: watch forwards the prepared environment whenever it drops a worker.
// WO-224: keep watched and enforced launches on the same exec path.
/// `bulwark watch`: every open by the tree is allowed and recorded on every real
/// mount; protected inodes are flagged `would_deny`. The report goes to stdout
/// after the agent exits; the agent's exit code is returned unchanged.
#[cfg(target_os = "linux")]
fn cmd_watch(
    protected: &ProtectedSet,
    receipts: Option<&Path>,
    command: &[String],
    // WO-224@v1: pass worker credentials and the prepared environment together.
    // WO-224: reuse the enforcing gate's child exec for watched workers.
    worker: Option<Worker>,
    json: bool,
) -> Result<i32> {
    // WO-240@v1: a supplied --receipts path gets the default directory's check on
    // its parent, so the watched uid cannot delete the evidence before the report.
    let path = match receipts {
        Some(p) => {
            let parent = match p.parent() {
                Some(d) if !d.as_os_str().is_empty() => d,
                _ => Path::new("."),
            };
            check_watch_receipts_dir(parent)?;
            p.to_path_buf()
        }
        // WO-325: retain the watch filename prefix through the shared default setup.
        None => default_state_receipts("watch")?,
    };
    eprintln!(
        "[bulwark] watch: RECORDING ONLY — NOTHING ENFORCED. Needs the same privilege as \
         `run`; every open by the tree is allowed and recorded to {}",
        path.display()
    );
    let marks = real_mount_points();
    let out = gate::run(
        GateMode::Watch { protected },
        None,
        Duration::from_secs(DEFAULT_CONSENT_TIMEOUT_SECS),
        &marks,
        Some(&path),
        command,
        worker,
        // WO-328@v2: record-only watch has no integrity run record.
        None,
    )?;
    eprintln!("[bulwark] watch report from {}:", path.display());
    audit::report(&path, json)?;
    Ok(out.exit_code)
}

// WO-240@v1: macOS needs an Endpoint Security edge change first; refuse before any spawn.
// WO-224@v1: match the watch dispatcher that now carries prepared workers.
// WO-224: keep the unsupported watch route refusing execution.
#[cfg(not(target_os = "linux"))]
fn cmd_watch(
    _protected: &ProtectedSet,
    _receipts: Option<&Path>,
    _command: &[String],
    // WO-224@v1: share the worker input type with the Linux watch path.
    // WO-224: the unsupported route uses neither credentials nor environment.
    _worker: Option<Worker>,
    _json: bool,
) -> Result<i32> {
    anyhow::bail!(
        "bulwark watch is Linux-only for now: macOS needs an Endpoint Security edge \
         change that is not built yet; nothing was run"
    )
}

// WO-13@v1: record protected object identities for persistent integrity checks.
/// Resolve each marked protected path to its current `(dev, ino)` for the
/// integrity record. Paths that cannot be stat'd (absent on this host) are
/// skipped — they contribute no identity to drift-check.
fn protected_object_ids(mark_paths: &[PathBuf]) -> Vec<integrity::ObjId> {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    for p in mark_paths {
        if let Ok(m) = std::fs::metadata(p) {
            // WO-130@v1: the inode generation, so a delete-and-recreate that
            // reuses the inode number still reads as drift. Linux asks the
            // filesystem; macOS reports st_gen to root only and 0 otherwise,
            // which is "unknown" here.
            #[cfg(target_os = "linux")]
            let generation = integrity::generation_of(p);
            #[cfg(target_os = "macos")]
            let generation = {
                use std::os::macos::fs::MetadataExt as MacMetadataExt;
                Some(u64::from(m.st_gen())).filter(|g| *g != 0)
            };
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let generation = None;
            out.push(integrity::ObjId {
                path: p.to_string_lossy().into_owned(),
                dev: m.dev(),
                ino: m.ino(),
                generation,
            });
        }
    }
    out
}

// WO-13@v1: clear persistent integrity taint only through the explicit command.
/// `bulwark reset`: clear the integrity taint marker after operator review.
// WO-341@v1: the remembered file list goes too, so say that when there was no taint.
fn cmd_reset(state: Option<&Path>) -> Result<()> {
    let state_path = state
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(integrity::DEFAULT_STATE_PATH));
    // WO-328@v2: acknowledge under the state lock and keep the records of live runs.
    match integrity::reset(&state_path)? {
        Some(reason) => {
            println!("[bulwark] integrity taint cleared (was: {reason})");
        }
        None => {
            // WO-341@v1: the list was still cleared, so "nothing to clear" would be false.
            println!("[bulwark] no integrity taint set; cleared the remembered protected files");
        }
    }
    Ok(())
}

// WO-182@v1: accept only a FIFO owned by the pinned run directory's owner.
#[cfg(any(target_os = "linux", test))]
fn validate_remote_lane_metadata(
    mode: libc::mode_t,
    owner_uid: libc::uid_t,
    expected_uid: libc::uid_t,
    label: &str,
) -> Result<()> {
    if mode & libc::S_IFMT != libc::S_IFIFO {
        anyhow::bail!("{label} lane is not a FIFO");
    }
    if owner_uid != expected_uid {
        anyhow::bail!(
            "{label} lane owner uid {owner_uid} does not match {expected_uid} from the run directory"
        );
    }
    Ok(())
}

// WO-232@v2: require owner-only permissions and separate the worker from the lane owner.
#[cfg(any(target_os = "linux", test))]
fn validate_remote_lane_access(
    mode: libc::mode_t,
    owner_uid: libc::uid_t,
    worker_uid: Option<libc::uid_t>,
    allow_root: bool,
) -> Result<()> {
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "has group or other permission bits (mode {:04o})",
            mode & 0o7777
        );
    }
    if !allow_root {
        match worker_uid {
            None | Some(0) => anyhow::bail!(
                "requires a non-root worker; pass --worker-uid <uid> or explicitly opt out with --allow-root"
            ),
            Some(uid) if uid == owner_uid => {
                anyhow::bail!("is owned by the resolved worker uid {uid}")
            }
            Some(_) => {}
        }
    }
    Ok(())
}

// WO-182@v1: open one lane beneath a pinned dirfd without following or creating it.
// WO-232@v2: pass the final worker UID and opt-out to the descriptor check.
#[cfg(target_os = "linux")]
fn open_remote_lane_at(
    run_dir: &std::fs::File,
    name: &std::ffi::OsStr,
    expected_uid: libc::uid_t,
    label: &str,
    // WO-232@v2: compare against the actual worker rather than the CLI flag alone.
    worker_uid: Option<libc::uid_t>,
    // WO-232@v2: apply the same explicit owner opt-out to each lane.
    allow_root: bool,
) -> Result<std::fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let name = std::ffi::CString::new(name.as_bytes())
        .with_context(|| format!("{label} lane name contains a nul byte"))?;
    let fd = unsafe {
        libc::openat(
            run_dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("cannot open existing {label} FIFO without following links"));
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("cannot inspect {label} lane"));
    }
    validate_remote_lane_metadata(stat.st_mode, stat.st_uid, expected_uid, label)?;
    // WO-232@v2: use the existing fstat snapshot of the FIFO the gate will keep open.
    validate_remote_lane_access(stat.st_mode, stat.st_uid, worker_uid, allow_root)
        .with_context(|| format!("{label} lane refused"))?;

    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) } != 0
    {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("cannot set blocking I/O on {label} lane"));
    }
    Ok(file)
}

// WO-182@v1: pin one run directory and validate both control lanes beneath it.
// WO-232@v2: enforce the same access policy on both lane descriptors.
#[cfg(target_os = "linux")]
fn open_remote_control_lanes(
    prompt_path: &Path,
    verdict_path: &Path,
    // WO-232@v2: supply the final identity to both descriptor checks.
    worker_uid: Option<libc::uid_t>,
    // WO-232@v2: propagate the operator's explicit opt-out.
    allow_root: bool,
) -> Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let run_dir_path = prompt_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("prompt lane has no run directory"))?;
    if verdict_path.parent() != Some(run_dir_path) {
        anyhow::bail!("remote prompt and verdict lanes must share one run directory");
    }
    let prompt_name = prompt_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("prompt lane has no file name"))?;
    let verdict_name = verdict_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("verdict lane has no file name"))?;
    let run_dir_name = std::ffi::CString::new(run_dir_path.as_os_str().as_bytes())
        .context("remote run directory contains a nul byte")?;
    let run_dir_fd = unsafe {
        libc::open(
            run_dir_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if run_dir_fd < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "cannot open remote run directory {} without following links",
                run_dir_path.display()
            )
        });
    }
    let run_dir = unsafe { std::fs::File::from_raw_fd(run_dir_fd) };
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(run_dir.as_raw_fd(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error()).context("cannot inspect remote run directory");
    }

    // WO-232@v2: validate the operator's reply lane before accepting its input.
    let verdict = open_remote_lane_at(
        &run_dir,
        verdict_name,
        stat.st_uid,
        "verdict",
        worker_uid,
        allow_root,
    )?;
    // WO-232@v2: validate the prompt lane before exposing protected-read prompts.
    let prompt = open_remote_lane_at(
        &run_dir,
        prompt_name,
        stat.st_uid,
        "prompt",
        worker_uid,
        allow_root,
    )?;
    Ok((verdict, prompt))
}

// WO-209@v1: constructed only by the Linux remote gate (and unit tests).
// WO-209: retain the issue time of the newest echoed probe. An old reply queued
// in SSH or the FIFO can confirm only the time when the gate sent that probe.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct RemoteHeartbeat {
    // WO-209: use one time origin for issue timestamps and watchdog comparisons.
    start: Instant,
    // WO-209: accept echoes only up to the last issue time.
    issued: AtomicU64,
    // WO-209: replies advance this timestamp monotonically and never renew on replay.
    confirmed: AtomicU64,
}

// WO-209: wrap the existing verdict parser without changing its consent semantics.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct VerdictActivityReader<R> {
    // WO-209: pass all verdict and comment lines through to the verdict parser.
    inner: R,
    // WO-209: direct remote runs can use the verdict lane without liveness probes.
    heartbeat: Option<Arc<RemoteHeartbeat>>,
}

// WO-209: watch the verdict lane's reads for echoed liveness probes.
impl<R: std::io::BufRead> std::io::BufRead for VerdictActivityReader<R> {
    // WO-209: buffered bytes come straight from the wrapped reader.
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        self.inner.fill_buf()
    }

    // WO-209: only complete echoed probes advance the deadline.
    fn consume(&mut self, n: usize) {
        self.inner.consume(n);
    }

    // WO-209: observe the same full lines that intake_verdicts will parse.
    fn read_line(&mut self, line: &mut String) -> std::io::Result<usize> {
        // WO-209: track only the bytes appended by this read.
        let offset = line.len();
        // WO-209: preserve the wrapped reader's return value and errors.
        let count = self.inner.read_line(line)?;
        // WO-209: heartbeat syntax has no effect on ordinary verdicts.
        let stamp = line[offset..]
            .strip_prefix(REMOTE_KEEPALIVE_LINE)
            .and_then(|tail| tail.strip_prefix(' '))
            .and_then(|token| token.strip_suffix('\n'))
            .and_then(|token| token.parse::<u64>().ok());
        if let Some((heartbeat, stamp)) = self
            .heartbeat
            .as_ref()
            .zip(stamp)
            .filter(|(heartbeat, stamp)| *stamp <= heartbeat.issued.load(Ordering::SeqCst))
        {
            heartbeat.confirmed.fetch_max(stamp, Ordering::SeqCst);
        }
        Ok(count)
    }
}

// WO-209: keep the wrapper usable as a plain reader.
impl<R: std::io::Read> std::io::Read for VerdictActivityReader<R> {
    // WO-209: unbuffered reads pass through unchanged.
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

// WO-209: the prompt FIFO sink driven by the bounded queue's writer thread. A
// probe parked by a full queue goes out at the next record boundary, ahead of that
// record, so it can never split a consent line written in several partial writes.
#[cfg(any(test, target_os = "linux"))]
struct ProbeFirstSink<W> {
    // WO-209: the verified prompt FIFO (a test sink in unit tests).
    inner: W,
    // WO-209: shared with SharedRemotePromptWriter, which parks refused probes here.
    parked: Arc<AtomicU64>,
    // WO-209: true when the next byte starts a record; every record ends in '\n'.
    at_record_start: bool,
}

// WO-209: put a parked probe ahead of the next record.
#[cfg(any(test, target_os = "linux"))]
impl<W: std::io::Write> std::io::Write for ProbeFirstSink<W> {
    // WO-209: write a parked probe only between records, then pass the record on.
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.at_record_start {
            let stamp = self.parked.swap(NO_PARKED_PROBE, Ordering::SeqCst);
            if stamp != NO_PARKED_PROBE {
                self.inner.write_all(remote_probe_line(stamp).as_bytes())?;
            }
        }
        let written = self.inner.write(buf)?;
        if written > 0 {
            self.at_record_start = buf[written - 1] == b'\n';
        }
        Ok(written)
    }

    // WO-209: the FIFO flush is the wrapped sink's own.
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

// WO-209: consent and watchdog probes share one bounded, asynchronous FIFO writer.
// A consent flood that fills the queue parks the probe instead of losing it, so
// the agent cannot starve its own liveness echo and drain a live dispatch.
#[cfg(any(test, target_os = "linux"))]
#[derive(Clone)]
struct SharedRemotePromptWriter {
    // WO-209: serialize enqueues; PromptQueueWriter::write only try_sends locally.
    queue: Arc<Mutex<remote::PromptQueueWriter>>,
    // WO-209: the queue's own drop counter, read under the queue lock.
    stats: remote::PromptQueueStats,
    // WO-209: the newest refused probe, written ahead of the next queued record.
    parked: Arc<AtomicU64>,
    // WO-209: refused probes, kept out of the consent-prompt loss report.
    probe_drops: Arc<AtomicU64>,
}

// WO-209: offer consent lines and probes to the one bounded queue.
#[cfg(any(test, target_os = "linux"))]
impl SharedRemotePromptWriter {
    // WO-209: start the bounded queue over a probe-aware sink for the prompt FIFO.
    fn spawn<W: std::io::Write + Send + 'static>(sink: W) -> std::io::Result<Self> {
        let parked = Arc::new(AtomicU64::new(NO_PARKED_PROBE));
        let (queue, stats) = remote::PromptQueueWriter::spawn(ProbeFirstSink {
            inner: sink,
            parked: Arc::clone(&parked),
            at_record_start: true,
        })?;
        Ok(Self {
            queue: Arc::new(Mutex::new(queue)),
            stats,
            parked,
            probe_drops: Arc::new(AtomicU64::new(0)),
        })
    }

    // WO-209: enqueue a probe, or park it when the queue refuses it. Under the
    // queue lock only this enqueue can raise the drop counter: the writer thread
    // counts write errors only, and a blocking O_RDWR FIFO write never fails.
    fn submit_probe(&self, stamp: u64) {
        use std::io::Write;
        let mut queue = self.queue.lock().expect("remote prompt queue lock");
        let before = self.stats.dropped();
        let _ = queue.write_all(remote_probe_line(stamp).as_bytes());
        if self.stats.dropped() != before {
            self.probe_drops.fetch_add(1, Ordering::SeqCst);
            self.parked.store(stamp, Ordering::SeqCst);
        }
    }

    // WO-209: report consent prompt loss only, as before probes shared the queue.
    fn consent_lines_dropped(&self) -> u64 {
        self.stats
            .dropped()
            .saturating_sub(self.probe_drops.load(Ordering::SeqCst))
    }
}

// WO-209: serialize enqueues without doing any SSH or FIFO I/O under the lock.
#[cfg(any(test, target_os = "linux"))]
impl std::io::Write for SharedRemotePromptWriter {
    // WO-209: PromptQueueWriter::write only enqueues locally with try_send.
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        std::io::Write::write(
            &mut *self.queue.lock().expect("remote prompt queue lock"),
            line,
        )
    }

    // WO-209: the queue worker flushes the underlying FIFO.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Remote gate side (driven by `bulwark ssh`): a protected open is denied
/// immediately and a prompt is appended to the prompt lane; a background thread
/// reads operator allow-session replies from the verdict lane and updates the
/// cache so the next open passes. The kernel deadline is always met.
// WO-154@v1: keep remote consent decisions off the fanotify event loop.
// WO-224@v1: pass through the environment prepared for the remote worker's UID.
// WO-224: use the dispatch directory for a passwd-less remote worker.
fn cmd_run_remote(
    protected: &ProtectedSet,
    mark_paths: &[PathBuf],
    args: &RunArgs,
    // WO-224@v1: share the worker exec environment with local supervised runs.
    // WO-224: keep the prepared values through remote consent setup.
    worker: Option<Worker>,
    // WO-328@v2: pass the run lock to the Linux watcher for immediate close after fork.
    run: &integrity::Run,
) -> Result<i32> {
    #[cfg(not(target_os = "linux"))]
    {
        // WO-328@v2: the unsupported platform never forks a supervised process.
        let _ = (protected, mark_paths, args, worker, run);
        anyhow::bail!(
            "remote consent is not implemented on this platform yet — \
             bulwark refuses to run a remote-gated agent without the Linux fanotify verdict lane"
        );
    }

    #[cfg(target_os = "linux")]
    {
        use std::io::BufReader;
        let prompt_path = args
            .prompt_out
            .clone()
            .ok_or_else(|| anyhow::anyhow!("--consent remote requires --prompt-out <FILE>"))?;
        let verdict_path = args
            .verdict_in
            .clone()
            .ok_or_else(|| anyhow::anyhow!("--consent remote requires --verdict-in <FILE>"))?;

        let cache = remote::RemoteCache::new();
        // Session id: this run is one session. Use the start time in millis so a new
        // run is a new session and old grants do not carry over.
        let session_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1);
        let policy_epoch: u64 = 1;

        // Verdict lane: a background thread reads operator allow-session replies and
        // populates the (shared) cache. Open O_RDWR so that, when the lane is a
        // FIFO, the open does NOT block waiting for a writer (a read-only FIFO open
        // blocks until a writer connects — which would deadlock startup) and the
        // reader never sees EOF when a transient writer disconnects.
        // WO-182@v1: pin the run directory and validate both existing lane FIFOs.
        // WO-232@v2: include resolved sudo defaults and the inherited UID when there is no drop.
        let worker_uid = worker
            .as_ref()
            .map(|w| w.creds.uid)
            .or_else(|| Some(unsafe { libc::geteuid() }).filter(|uid| *uid != 0));
        // WO-232@v2: refuse unsafe lanes before starting the relay or worker.
        let (verdict_file, prompt_file) =
            open_remote_control_lanes(&prompt_path, &verdict_path, worker_uid, args.allow_root)?;
        // WO-232@v2: report the consent risk once per opted-out run, after both lanes pass.
        if args.allow_root {
            eprintln!(
                "[bulwark] WARNING: --allow-root bypasses remote lane owner isolation. \
                 A root agent can approve its own requests."
            );
        }
        let intake_cache = cache.clone();
        // WO-209@v1: the ssh dispatcher arms a liveness drain through this env var
        // (inside the sudo env prefix). Absent — direct runs, old dispatchers — the
        // gate behaves exactly as before. Present but malformed: refuse to run
        // rather than silently drop the stop bound.
        let keepalive_timeout = match std::env::var(VERDICT_KEEPALIVE_ENV) {
            Ok(value) => {
                let secs = value
                    .parse::<u64>()
                    .ok()
                    .filter(|secs| *secs > 0)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "invalid {VERDICT_KEEPALIVE_ENV}={value:?}: \
                             expected a positive whole number of seconds"
                        )
                    })?;
                Some(Duration::from_secs(secs))
            }
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => anyhow::bail!("cannot read {VERDICT_KEEPALIVE_ENV}: {error}"),
        };
        // WO-209: the gate sends consent prompts and liveness probes through one FIFO.
        // WO-182@v1: the verified FIFO above is never created by the root gate.
        // WO-181@v1: keep a stalled prompt lane off the remote decision path.
        // WO-209: the same queue serializes consent prompts and watchdog probes; a
        // flood that fills it parks the probe for the next record instead of losing it.
        let prompt_writer = SharedRemotePromptWriter::spawn(prompt_file)
            .context("cannot start remote prompt writer")?;
        // WO-209: keep a handle for the consent-loss report after the decider takes its own.
        let prompt_loss = prompt_writer.clone();
        // WO-209: start the clock before the first probe or worker launch.
        let heartbeat = keepalive_timeout.map(|_| {
            Arc::new(RemoteHeartbeat {
                start: Instant::now(),
                issued: AtomicU64::new(0),
                confirmed: AtomicU64::new(0),
            })
        });
        // WO-209: pass both replies and ordinary verdicts to the unchanged parser.
        let reader = VerdictActivityReader {
            inner: BufReader::new(verdict_file),
            heartbeat: heartbeat.clone(),
        };
        std::thread::spawn(move || {
            remote::intake_verdicts(reader, intake_cache);
        });
        // WO-209@v1: verdict-lane silence beyond the bound means the local
        // dispatcher died or the connection went silent. Request the SAME
        // fail-closed drain a trapped signal uses — deny pending consents,
        // SIGTERM grace, cgroup kill — never a separate kill path.
        // WO-209: stop scheduling probes as soon as the supervised run ends.
        let keepalive_stop = Arc::new(AtomicBool::new(false));
        if let Some((heartbeat, timeout)) = heartbeat.zip(keepalive_timeout) {
            // WO-209: hand the watchdog a bounded prompt enqueue handle.
            let probes = prompt_writer.clone();
            // WO-209: take a stop flag reference for the watchdog thread.
            let stop = Arc::clone(&keepalive_stop);
            std::thread::spawn(move || {
                // WO-209: send the first probe immediately, including for a quiet agent.
                let mut next_probe = Duration::ZERO;
                while !stop.load(Ordering::SeqCst) && !gate::shutdown_requested() {
                    // WO-209: measure expiry from when the acknowledged probe was sent.
                    let confirmed =
                        Duration::from_millis(heartbeat.confirmed.load(Ordering::SeqCst));
                    // WO-209: sample the shared clock after loading the concurrent stamp.
                    let elapsed = heartbeat.start.elapsed();
                    match liveness_step(elapsed, confirmed, next_probe, timeout) {
                        LivenessStep::Expire => {
                            // WO-209: request drain without writing to possibly blocked SSH stderr.
                            gate::request_shutdown();
                            break;
                        }
                        LivenessStep::Probe { stamp, next } => {
                            // WO-209: publish the issue time before the probe can be echoed.
                            heartbeat.issued.store(stamp, Ordering::SeqCst);
                            // WO-209: a full queue parks the probe rather than dropping it.
                            probes.submit_probe(stamp);
                            next_probe = next;
                        }
                        LivenessStep::Wait => {}
                    }
                    std::thread::sleep(REMOTE_KEEPALIVE_WATCHDOG_POLL);
                }
            });
        }

        let decider = remote::AsyncRemoteProvider::new(
            cache,
            prompt_writer,
            args.host_label.clone(),
            session_id,
            policy_epoch,
        );
        eprintln!(
            "[bulwark] remote gate: prompts -> {}, verdicts <- {}",
            prompt_path.display(),
            verdict_path.display()
        );
        let mode = GateMode::DenyList { protected };
        // WO-181@v1: report prompt loss after teardown without delaying a deny.
        let outcome = gate::run(
            mode,
            Some(Box::new(decider)),
            Duration::from_secs(args.consent_timeout),
            mark_paths,
            args.receipts,
            args.command,
            worker,
            // WO-328@v2: the remote crash watcher must close the inherited record too.
            Some(run.record_fd()),
        );
        // WO-209@v1: the run is over; the liveness watchdog must not outlive it.
        keepalive_stop.store(true, Ordering::SeqCst);
        // WO-209: count consent prompts only; a parked probe is not a lost prompt.
        let dropped = prompt_loss.consent_lines_dropped();
        if dropped != 0 {
            eprintln!("[bulwark] remote gate: {dropped} prompt line(s) dropped");
        }
        outcome.map(|o| o.exit_code)
    }
}

/// Append deny-forever paths to the policy file as protected entries. Best
/// effort: a persistence failure must not change the exit code of the run.
// WO-117: this rewrite is not reflected into the integrity record on purpose;
// the next run taints once as PolicyChanged and the operator runs `bulwark reset`.
fn persist_deny_forever(paths: &[String], policy_path: Option<&Path>) {
    if paths.is_empty() {
        return;
    }
    let target: PathBuf = match policy_path {
        Some(p) => p.to_path_buf(),
        None => find_policy_file().unwrap_or_else(|| PathBuf::from(POLICY_FILE)),
    };
    let mut policy = if target.exists() {
        match Policy::load(&target) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[bulwark] could not load policy to persist deny-forever: {e}");
                return;
            }
        }
    } else {
        Policy::default_profile()
    };
    let mut added = 0;
    for p in paths {
        if policy.add_protected(p) {
            added += 1;
        }
    }
    if added > 0 {
        if let Err(e) = policy.save(&target) {
            eprintln!(
                "[bulwark] could not persist deny-forever to {}: {e}",
                target.display()
            );
        } else {
            eprintln!(
                "[bulwark] persisted {added} deny-forever path(s) to {}",
                target.display()
            );
        }
    }
}

/// `bulwark check <path>` — print the policy decision for a path. In the Linux
/// MVP a `Protected` match and an `Outside(prompt)` both resolve to a denied
/// read at the gate (no interactive prompt yet); this is stated in the output.
// WO-145@v2: evaluate checks with the same host-home expansion used by runs.
fn cmd_check(
    path: &str,
    profile: Option<&str>,
    policy_path: Option<&Path>,
    format: OutputFormat,
) -> Result<()> {
    use policy::{OutsideWorkspace, PolicyDecision};
    // WO-145@v2: a `~/` allow entry is not expanded across homes and grants
    // nothing; say so once so the operator reaches for an absolute path.
    let homes = policy::host_homes();
    let policy = load_policy(profile, policy_path)?;
    if policy
        .workspace
        .allow
        .iter()
        .any(|e| e == "~" || e.starts_with("~/"))
    {
        eprintln!(
            "[bulwark] note: a `~/` workspace allow entry is not expanded across homes and \
             grants nothing; pass an absolute --allow path instead"
        );
    }
    // WO-198@v1: decide through the shared rule contract the gates will use.
    let checked = policy.decide_rules(path, &homes)?;
    let decision = checked.decision;
    // `decided` is a stable machine token; `label`/`effect` are human strings.
    let (decided, label, effect) = match decision {
        PolicyDecision::AllowWorkspace => ("allow_workspace", "allow (workspace)", "read allowed"),
        PolicyDecision::Protected => ("protected", "protected", "read DENIED"),
        PolicyDecision::Outside(OutsideWorkspace::Allow) => {
            ("outside_allow", "outside → allow", "read allowed")
        }
        PolicyDecision::Outside(OutsideWorkspace::Deny) => {
            ("outside_deny", "outside → deny", "read DENIED")
        }
        PolicyDecision::Outside(OutsideWorkspace::Prompt) => {
            ("outside_prompt", "outside → prompt", "read DENIED")
        }
    };
    match format {
        OutputFormat::Json => {
            let rule = checked
                .rule
                .as_deref()
                .map(|r| format!(r#","rule":"{}","step":{}"#, json_escape(r), checked.step))
                .unwrap_or_default();
            println!(
                r#"{{"path":"{}","decision":"{}","effect":"{}"{}}}"#,
                json_escape(path),
                decided,
                effect,
                rule
            );
        }
        OutputFormat::Human => {
            println!("{path}\n  policy:     {label}\n  effect:     {effect}");
            if let Some(rule) = &checked.rule {
                println!("  rule:       {rule} (step {})", checked.step);
            }
        }
    }
    Ok(())
}

// WO-20@v1: create an editable starter policy through the agent-facing CLI.
/// `bulwark init` — write a default policy file so the operator can edit what is
/// protected. Refuses to clobber an existing file without `--force`.
fn cmd_init(policy_path: Option<&Path>, profile: Option<&str>, force: bool) -> Result<()> {
    let target: PathBuf = match policy_path {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(POLICY_FILE),
    };
    if target.exists() && !force {
        anyhow::bail!(
            "{} already exists — use --force to overwrite",
            target.display()
        );
    }
    let policy = match profile {
        Some(name) => Policy::named(name)
            .with_context(|| format!("unknown profile '{name}' (try 'default' or 'dev')"))?,
        None => Policy::default_profile(),
    };
    policy.save(&target)?;
    println!(
        "wrote {} (edit it to choose what is protected)",
        target.display()
    );
    Ok(())
}

/// One preflight check result.
// WO-164@v2: each check is named and marked required or informational; only required ones gate the exit.
struct DoctorCheck {
    name: &'static str,
    ok: bool,
    /// `required` checks gate the exit code; advisory ones only inform.
    required: bool,
    detail: String,
}

/// `bulwark doctor` — report whether this host can enforce. Returns the process
/// exit code: 0 when every REQUIRED check passes, 1 otherwise.
// WO-164@v2: exit 0 only when every required check passes; render for humans or as JSON for agents.
fn cmd_doctor(format: OutputFormat) -> i32 {
    let checks = run_doctor_checks();
    let failed_required = checks.iter().any(|c| c.required && !c.ok);

    match format {
        OutputFormat::Json => {
            // Field shape follows the ANCC doctor convention so any orchestrator
            // can parse it uniformly: top-level `status` + `version`, and each
            // check carries a `status` (pass/fail/warn) alongside the booleans.
            let items: Vec<String> = checks
                .iter()
                .map(|c| {
                    let status = if c.ok {
                        "pass"
                    } else if c.required {
                        "fail"
                    } else {
                        "warn"
                    };
                    format!(
                        r#"{{"name":"{}","status":"{}","ok":{},"required":{},"detail":"{}"}}"#,
                        c.name,
                        status,
                        c.ok,
                        c.required,
                        json_escape(&c.detail)
                    )
                })
                .collect();
            println!(
                r#"{{"status":"{}","ok":{},"version":"{}","source":{{"repo":"obstalabs/bulwark"}},"checks":[{}]}}"#,
                if failed_required {
                    "unhealthy"
                } else {
                    "healthy"
                },
                !failed_required,
                env!("CARGO_PKG_VERSION"),
                items.join(",")
            );
        }
        OutputFormat::Human => {
            for c in &checks {
                let mark = if c.ok {
                    "ok  "
                } else if c.required {
                    "FAIL"
                } else {
                    "warn"
                };
                println!("[{mark}] {:<22} {}", c.name, c.detail);
            }
            println!(
                "\n{}",
                if failed_required {
                    "doctor: this host is MISSING a required capability (see FAIL above)"
                } else {
                    "doctor: this host can enforce"
                }
            );
        }
    }
    if failed_required {
        1
    } else {
        0
    }
}

/// Collect the preflight checks. Kept separate from rendering so it is testable.
// WO-164@v2: one collection point per platform, separate from rendering so the split is testable.
fn run_doctor_checks() -> Vec<DoctorCheck> {
    #[cfg(target_os = "macos")]
    {
        let mut out = Vec::new();
        collect_macos_doctor_checks(&mut out);
        out
    }

    #[cfg(not(target_os = "macos"))]
    {
        let mut out = Vec::new();
        collect_linux_doctor_checks(&mut out);
        out
    }
}

// WO-164@v2: Linux enforcement needs the OS and root or CAP_SYS_ADMIN; kernel and Landlock inform.
// WO-173@v2: Linux-only: collect fanotify and Landlock readiness checks.
// WO-334@v1: report whether the required kernel operations actually work.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn collect_linux_doctor_checks(out: &mut Vec<DoctorCheck>) {
    // Linux is required — the gate is fanotify/Landlock.
    let is_linux = cfg!(target_os = "linux");
    out.push(DoctorCheck {
        name: "os-linux",
        ok: is_linux,
        required: true,
        detail: if is_linux {
            "Linux".to_string()
        } else {
            "not Linux — bulwark enforces via fanotify/Landlock (Linux only)".to_string()
        },
    });

    // WO-334@v1: keep the existing check name while replacing the UID predicate.
    #[cfg(target_os = "linux")]
    {
        out.push(doctor_fanotify_check());
        out.push(doctor_cgroup_check());
        // WO-334@v1: require the gate's OOM adjustment alongside fanotify and cgroup v2.
        out.push(doctor_oom_check(cgroup::probe_oom_protection()));
    }
    // WO-334: keep the unsupported-platform check without using Linux APIs there.
    #[cfg(not(target_os = "linux"))]
    out.push(DoctorCheck {
        name: "root-or-cap",
        ok: false,
        required: true,
        detail: "fanotify is unavailable; run on Linux".to_string(),
    });

    // Kernel version — advisory: report what we can read.
    let kver = kernel_release();
    out.push(DoctorCheck {
        name: "kernel",
        ok: !kver.is_empty(),
        required: false,
        detail: if kver.is_empty() {
            "could not read kernel release".to_string()
        } else {
            kver
        },
    });

    // Landlock — advisory (only needed for --hardened). Probe the ABI.
    let landlock = landlock_available();
    out.push(DoctorCheck {
        name: "landlock",
        ok: landlock,
        required: false,
        detail: if landlock {
            "Landlock available (--hardened supported)".to_string()
        } else {
            "Landlock not available — --hardened will not work (needs Linux 5.13+)".to_string()
        },
    });
}

#[cfg(target_os = "linux")]
// WO-334@v1: report the actual fanotify error under the established check name.
fn doctor_fanotify_check() -> DoctorCheck {
    // WO-334: report the failing syscall or file setup with its kernel error.
    let probe = open_doctor_fanotify_probe(&std::env::temp_dir()).map(drop);
    DoctorCheck {
        name: "root-or-cap",
        ok: probe.is_ok(),
        required: true,
        detail: match probe {
            Ok(()) => "fanotify probe passed (permission mark installed and released)".to_string(),
            Err(error) => {
                // WO-334: use UID only to select actionable privilege advice.
                let uid = unsafe { libc::geteuid() };
                // WO-334: container policies can deny fanotify even to root.
                let hint = if uid == 0 {
                    "For permission errors, a container may lack CAP_SYS_ADMIN or block fanotify. \
                     Grant CAP_SYS_ADMIN and allow fanotify, or run on the Linux host."
                } else {
                    "For permission errors, run with sudo on a host that grants CAP_SYS_ADMIN."
                };
                format!("fanotify probe failed (euid={uid}): {error:#}. {hint}")
            }
        },
    }
}

#[cfg(target_os = "linux")]
// WO-334@v1: exercise the gate's permission API with no mark on shared files.
fn open_doctor_fanotify_probe(temp_dir: &Path) -> Result<(std::os::fd::OwnedFd, std::fs::File)> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::OpenOptionsExt;

    // WO-334: mirror FanFd::init in gate.rs, including its privileged queue flag.
    let fd = unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_UNLIMITED_QUEUE,
            (libc::O_RDONLY | libc::O_LARGEFILE) as u32,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context(
            "fanotify_init with the gate's permission flags (requires kernel fanotify permission support)",
        );
    }
    // WO-334: own the group immediately so file setup failures close it too.
    let fan = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    // WO-334: create an anonymous inode that cannot be linked into the filesystem.
    let file = std::fs::OpenOptions::new()
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_TMPFILE | libc::O_EXCL)
        .open(temp_dir)
        .with_context(|| {
            format!(
                "cannot create an anonymous probe file in {}; set TMPDIR to a writable local filesystem that supports O_TMPFILE",
                temp_dir.display()
            )
        })?;
    // WO-334: a null path targets only this inode; a filesystem mark could hold unrelated opens.
    let rc = unsafe {
        libc::fanotify_mark(
            fan.as_raw_fd(),
            libc::FAN_MARK_ADD,
            libc::FAN_OPEN_PERM,
            file.as_raw_fd(),
            std::ptr::null(),
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error())
            .context("fanotify_mark could not add an open-permission mark; use a Linux kernel and local TMPDIR filesystem that support fanotify permission marks");
    }
    // WO-334: normal doctor immediately drops the group and its mark, then the inode.
    Ok((fan, file))
}

#[cfg(target_os = "linux")]
// WO-334@v1: try the same empty scope that the default gate needs for attribution.
fn doctor_cgroup_check() -> DoctorCheck {
    // WO-334: use the gate's creation, cleanup and reaping checks.
    // WO-334@v1: keep the probe scope alive until the watcher's required files are opened.
    let scope = cgroup::CgroupScope::create(std::process::id() as i32);
    // WO-334@v1: preserve the creation and reaping failure details.
    let reapable = scope.as_ref().map(cgroup::CgroupScope::can_reap);
    // WO-334@v1: use the watcher's read-only opens on the same disposable scope.
    let readers = scope
        .as_ref()
        .filter(|_| reapable == Some(true))
        .map(gate::open_watcher_scope_readers)
        .transpose();
    // WO-334@v1: keep the scope required while selecting advice by effective UID.
    DoctorCheck {
        name: "cgroup-v2",
        // WO-334@v1: fail when the watcher could not read scope membership or status.
        ok: reapable == Some(true) && readers.is_ok(),
        required: true,
        // WO-334@v1: tell the operator which control file could not be opened.
        detail: match readers {
            Ok(_) => doctor_cgroup_detail(unsafe { libc::geteuid() }, reapable),
            Err(err) => doctor_cgroup_readers_failure(&err),
        },
    }
}

#[cfg(target_os = "linux")]
// WO-334@v1: explain how to make the required cgroup control files readable.
fn doctor_cgroup_readers_failure(err: &anyhow::Error) -> String {
    format!(
        "Cgroup v2 watcher cannot verify tree cleanup: {err:#}. Use a cgroup v2 hierarchy \
         that exposes readable cgroup.procs and cgroup.events, or use --hardened for \
         per-process Landlock enforcement. Default run refuses to start."
    )
}

#[cfg(target_os = "linux")]
// WO-334@v1: report how OOM protection was checked and how to remedy a failure.
fn doctor_oom_check(probe: anyhow::Result<&'static str>) -> DoctorCheck {
    // WO-334@v1: expose the OOM result as a required check with the existing JSON fields.
    DoctorCheck {
        name: "oom-protection",
        ok: probe.is_ok(),
        required: true,
        detail: match probe {
            Ok(method) => format!("/proc/self/oom_score_adj: {method}"),
            Err(err) => format!(
                "OOM protection probe for /proc/self/oom_score_adj failed: {err:#}. \
                 Run with CAP_SYS_RESOURCE and writable /proc/self/oom_score_adj, or use \
                 --hardened for per-process Landlock enforcement. Default run refuses to start."
            ),
        },
    }
}

#[cfg(target_os = "linux")]
// WO-334@v1: choose cgroup failure advice by effective UID without changing the gate probe.
fn doctor_cgroup_detail(uid: libc::uid_t, reapable: Option<bool>) -> String {
    // WO-334@v1: preserve the distinct causes exposed by the scope API.
    let (failure, root_hint) = match reapable {
        // WO-334@v1: report the readable watcher files along with the existing scope probe.
        Some(true) => return "cgroup v2 scope can be created and reaped, and cgroup.procs and cgroup.events can be opened; run attributes processes by cgroup membership".to_string(),
        Some(false) => ("Cgroup v2 has neither cgroup.kill nor cgroup.freeze", "Use a newer Linux kernel."),
        None => ("Cannot create a scope under /sys/fs/cgroup", "Use a writable cgroup v2 hierarchy (containers may have a read-only mount)."),
    };
    // WO-334@v1: lead with sudo for unprivileged failures and reserve host advice for root.
    let hint = if uid == 0 {
        root_hint
    } else {
        "Run with sudo."
    };
    format!("{hint} {failure}; default run refuses to start. Use --hardened for per-process Landlock enforcement.")
}

// WO-164@v2: report the Linux kernel version as an informational doctor check.
// WO-173@v2: Linux-only: read the kernel version for Linux doctor output.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Read the kernel release string via uname(2). Empty on failure or non-Linux.
fn kernel_release() -> String {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut uts: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut uts) != 0 {
            return String::new();
        }
        // uts.release is c_char, which is u8 on some targets and i8 on others.
        // Reinterpret the array as bytes to read the NUL-terminated string
        // portably without a per-target cast.
        let raw = std::slice::from_raw_parts(uts.release.as_ptr().cast::<u8>(), uts.release.len());
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    }
    #[cfg(not(target_os = "linux"))]
    String::new()
}

// WO-164@v2: report whether this host can support hardened Landlock runs.
// WO-173@v2: Linux-only: probe Landlock for Linux doctor output.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Probe Landlock support by asking the kernel for the current ABI version.
/// Returns true when ABI >= 1. Non-Linux always false.
fn landlock_available() -> bool {
    #[cfg(target_os = "linux")]
    unsafe {
        // landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION) returns
        // the ABI version (>=1) when supported, or -1/errno otherwise.
        const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
        const LANDLOCK_CREATE_RULESET_VERSION: libc::c_ulong = 1 << 0;
        let abi = libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        );
        abi >= 1
    }
    #[cfg(not(target_os = "linux"))]
    false
}

/// WO-24: macOS preflight checks for the root-launched Endpoint Security edge.
// WO-164@v2: macOS enforcement needs the OS, root, the ES edge and its entitlement; FDA informs.
#[cfg(target_os = "macos")]
fn collect_macos_doctor_checks(out: &mut Vec<DoctorCheck>) {
    let version = macos_product_version();
    let version_ok = macos_version_supported(&version);
    out.push(DoctorCheck {
        name: "os-macos",
        ok: version_ok,
        required: true,
        detail: if version_ok {
            format!("macOS {version}")
        } else {
            format!("macOS {version}; requires macOS {MACOS_MIN_VERSION}+")
        },
    });

    let uid = unsafe { libc::geteuid() };
    out.push(DoctorCheck {
        name: "root",
        ok: uid == 0,
        required: true,
        detail: if uid == 0 {
            "running as root (Endpoint Security clients must be privileged)".to_string()
        } else {
            format!("euid={uid}, not root — run the gate with sudo")
        },
    });

    // WO-163@v2: report where the gate was found, mirroring the gate's own resolution.
    // Resolve the edge the same way the gate does: env override, then auto-discovery
    // relative to the CLI (so a packaged install reports green with no env var set).
    let env_set = std::env::var_os(MACOS_ES_GATE_ENV).is_some();
    let edge = gate::resolve_edge_path();
    out.push(DoctorCheck {
        name: "es-edge",
        ok: edge.is_some(),
        required: true,
        detail: match (&edge, env_set) {
            (Some(path), true) => format!("{MACOS_ES_GATE_ENV}={}", path.display()),
            (Some(path), false) => format!("found beside CLI: {}", path.display()),
            (None, _) => format!(
                "no ES edge found (not beside the CLI; set {MACOS_ES_GATE_ENV} to override)"
            ),
        },
    });

    let executable_ok = edge.as_deref().is_some_and(is_executable_file);
    out.push(DoctorCheck {
        name: "es-edge-executable",
        ok: executable_ok,
        required: true,
        detail: match &edge {
            Some(path) if executable_ok => format!("{} is executable", path.display()),
            Some(path) => format!("{} is not an executable file", path.display()),
            None => "skipped: set BULWARK_MACOS_ES_GATE first".to_string(),
        },
    });

    let entitlement_ok = edge
        .as_deref()
        .and_then(codesign_entitlements)
        .is_some_and(|raw| raw.contains("com.apple.developer.endpoint-security.client"));
    out.push(DoctorCheck {
        name: "es-edge-entitlement",
        ok: entitlement_ok,
        required: true,
        detail: match &edge {
            Some(path) if entitlement_ok => {
                format!(
                    "{} carries the Endpoint Security client entitlement",
                    path.display()
                )
            }
            Some(path) => format!(
                "{} is missing com.apple.developer.endpoint-security.client or codesign failed",
                path.display()
            ),
            None => "skipped: set BULWARK_MACOS_ES_GATE first".to_string(),
        },
    });

    out.push(DoctorCheck {
        name: "full-disk-access",
        ok: true,
        required: false,
        detail: "advisory: if es_new_client reports ERR_NOT_PERMITTED, grant Full Disk Access to the launching terminal".to_string(),
    });
}

// WO-24@v1: read the host version used by the macOS enforcement preflight.
#[cfg(target_os = "macos")]
fn macos_product_version() -> String {
    command_output("/usr/bin/sw_vers", &["-productVersion"])
        .unwrap_or_else(|| "unknown".to_string())
}

// WO-24@v1: enforce the minimum macOS version supported by the ES edge.
#[cfg(target_os = "macos")]
fn macos_version_supported(version: &str) -> bool {
    let Some(major) = version
        .split('.')
        .next()
        .and_then(|part| part.parse::<u64>().ok())
    else {
        return false;
    };
    major >= MACOS_MIN_MAJOR
}

// WO-24@v1: the es-edge-executable check requires a regular file with an execute bit.
#[cfg(target_os = "macos")]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

// WO-24@v1: inspect the ES edge entitlement before declaring enforcement ready.
#[cfg(target_os = "macos")]
fn codesign_entitlements(path: &Path) -> Option<String> {
    let out = std::process::Command::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", "-"])
        .arg(path)
        .output()
        .ok()?;
    let mut raw = String::from_utf8_lossy(&out.stdout).into_owned();
    raw.push_str(&String::from_utf8_lossy(&out.stderr));
    if raw.is_empty() {
        None
    } else {
        Some(raw)
    }
}

// WO-24@v1: capture host-tool output for deterministic macOS preflight checks.
#[cfg(target_os = "macos")]
fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

// WO-5@v1: load explicit, named, discovered, or built-in policy in precedence order.
/// Load the policy for a `run`: `--policy` file wins, then a named `--profile`,
/// then `./Bulwark.toml` if present, else the built-in default profile.
fn load_policy(profile: Option<&str>, policy_path: Option<&Path>) -> Result<Policy> {
    if let Some(p) = policy_path {
        return Policy::load(p);
    }
    if let Some(name) = profile {
        return Policy::named(name)
            .with_context(|| format!("unknown profile '{name}' (try 'default' or 'dev')"));
    }
    if let Some(found) = find_policy_file() {
        return Policy::load(&found);
    }
    Ok(Policy::default_profile())
}

// WO-117 (R1): a policy and the integrity record that describes it, taken from
// ONE open handle: identity from the handle's metadata, bytes read from that
// handle, then parse and sha256 of those same bytes. No second open or read can
// observe a different file than the one enforced.
// WO-117@v1: bind parsed policy content and integrity identity to one open handle.
struct PolicySnapshot {
    policy: Policy,
    record: integrity::PolicyRecord,
}

// WO-117: how `cmd_run` obtains the policy it digests: nothing (--protect or
// --profile load no file an in-tree agent could rewrite), a source to snapshot
// once, or the snapshot `launch` already took from the same file its plan used.
enum PolicyInput {
    None,
    Resolve(integrity::PolicySource),
    Ready(Box<PolicySnapshot>),
}

// WO-117 (R1): the single read path for a file-backed policy. Error texts match
// Policy::load so operators see the same diagnostics as before.
// WO-117@v1: parse and digest file-backed policy bytes from one read.
fn snapshot_policy(source: &integrity::PolicySource) -> Result<PolicySnapshot> {
    use std::io::Read;
    let Some(path) = source.path() else {
        // WO-117 (R3): nothing on disk; the built-in profile lives in the binary.
        return Ok(PolicySnapshot {
            policy: Policy::default_profile(),
            record: integrity::PolicyRecord::builtin(source)?,
        });
    };
    let unreadable = || format!("cannot read policy {}", path.display());
    let mut file = std::fs::File::open(path).with_context(unreadable)?;
    let meta = file.metadata().with_context(unreadable)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).with_context(unreadable)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(anyhow::Error::from)
        .with_context(unreadable)?;
    let policy: Policy =
        toml::from_str(text).with_context(|| format!("invalid policy {}", path.display()))?;
    let record = integrity::PolicyRecord::from_file(source, &meta, &bytes)?;
    Ok(PolicySnapshot { policy, record })
}

// WO-5@v1: select whether a policy mutation adds an allow or deny rule.
enum Mutate {
    Allow,
    Deny,
}

/// `bulwark allow|deny <glob>` — mutate the policy file, creating it from the
/// default profile if it does not exist.
// WO-117: deliberately does not update the integrity policy digest. An in-tree
// agent can run this command too, so a self-updating digest would launder its
// edit; instead the next run taints once and the operator acknowledges it with
// `bulwark reset` after reviewing the change.
fn cmd_mutate(glob: &str, policy_path: Option<&Path>, which: Mutate) -> Result<()> {
    // Explicit --policy wins; otherwise mutate an existing Bulwark.toml/
    // bulwark.toml in the cwd, or create the canonical Bulwark.toml.
    let path: PathBuf = match policy_path {
        Some(p) => p.to_path_buf(),
        None => find_policy_file().unwrap_or_else(|| PathBuf::from(POLICY_FILE)),
    };
    let mut policy = if path.exists() {
        Policy::load(&path)?
    } else {
        Policy::default_profile()
    };
    let (changed, verb) = match which {
        Mutate::Allow => (policy.add_allow(glob), "allowed"),
        Mutate::Deny => (policy.add_protected(glob), "protected"),
    };
    if changed {
        policy.save(&path)?;
        println!("{verb} {glob} (written to {})", path.display());
    } else {
        println!("{glob} already {verb} in {}", path.display());
    }
    Ok(())
}

// WO-132@v1: test scratch directories were named by pid alone, so a leftover
// directory of the same name owned by another user (a root CI step, say)
// survived the ignored cleanup and the next test's write failed with EACCES.
// Name each one by pid, nanos and a per-process counter, and refuse to adopt an
// existing directory, so setup fails loudly instead of the test body.
#[cfg(test)]
pub(crate) fn test_scratch_dir(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("bulwark-{tag}-{pid}-{nanos}-{n}"));
    std::fs::create_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot create fresh test dir {}: {e}", dir.display()));
    dir
}

// WO-20@v1: verify command output and policy dispatch at the CLI boundary.
#[cfg(test)]
mod tests {
    use super::*;

    // WO-325: exercise receipt precedence, fallback, and privileged selection without root or state writes.
    #[test]
    fn launch_receipts_default_depends_on_audit_and_effective_uid() {
        // WO-325: detect any state directory access when the privileged default should be bypassed.
        let unexpected = || panic!("the state receipts directory must not be used");
        // WO-325: unaudited and explicit root launches still bypass automatic state setup.
        assert_eq!(
            launch_default_receipts(false, None, 0, unexpected).unwrap(),
            None
        );
        assert_eq!(
            launch_default_receipts(true, Some(Path::new("explicit.jsonl")), 0, unexpected)
                .unwrap(),
            None
        );
        // WO-325: an unprivileged launch keeps the relative path on every platform.
        assert_eq!(
            launch_default_receipts(true, None, 1000, unexpected).unwrap(),
            Some(PathBuf::from("bulwark-audit.jsonl"))
        );
    }

    // WO-325: run the privileged decision on both supported gate platforms without root access.
    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn audited_root_launch_defaults_to_the_state_receipts_path() {
        // WO-325: stand in for directory setup using the platform's real state directory.
        let state_file = Path::new(WATCH_RECEIPTS_DIR).join("launch-123-456.jsonl");
        assert_eq!(
            launch_default_receipts(true, None, 0, || Ok(state_file.clone())).unwrap(),
            Some(state_file)
        );
    }

    // WO-269@v1: exercise launch's completed check in a non-root unit test.
    // WO-269: reuse the stored result for both clean and waived engines.
    #[test]
    fn launch_reuses_the_engine_check_result() {
        // WO-269: a clean engine's false result also counts as a completed check.
        for waived in [false, true] {
            assert_eq!(
                EngineCheck::Checked(waived)
                    .resolve(|_| panic!("launch already checked the engine"))
                    .unwrap(),
                waived
            );
        }
    }

    // WO-268@v1: exercise sticky and non-sticky directory modes without root.
    // WO-268: model each parent and child as a pair of uid and mode values.
    #[test]
    fn run_receipts_directory_modes_require_trusted_entries() {
        // WO-268: cover protected sticky paths, unsafe ancestors and an unsafe final directory.
        let cases = [
            ([(0, 0o1777), (0, 0o700)], true),
            ([(0, 0o1777), (1000, 0o700)], false),
            ([(0, 0o1777), (0, 0o1777)], false),
            ([(0, 0o0775), (0, 0o700)], false),
            ([(1000, 0o1777), (0, 0o700)], false),
            ([(0, 0o1770), (0, 0o700)], true),
        ];
        // WO-268: apply the ownership check to both entries in each pair.
        for ([(parent_uid, parent_mode), (uid, mode)], accepted) in cases {
            assert_eq!(
                receipts_dir_is_trusted(parent_uid, parent_mode, true)
                    && receipts_dir_is_trusted(uid, mode, false),
                accepted,
                "parent ({parent_uid}, {parent_mode:o}), child ({uid}, {mode:o})",
            );
        }
    }

    // WO-268@v1: exercise the directory decision without a privileged gate.
    // WO-268: cover both a trusted directory and a path through a writable one.
    #[test]
    fn run_receipts_check_the_directory_chain() {
        use std::os::unix::fs::PermissionsExt;

        // WO-268: a file in a trusted system directory can be opened after validation.
        assert_eq!(
            check_run_receipts_path(Path::new("/usr/bin/wo268-receipts.jsonl")).unwrap(),
            Path::new("/usr/bin/wo268-receipts.jsonl")
        );

        // WO-268: keep the fixture writable by non-root users even if the test is run as root.
        let dir = test_scratch_dir("wo268");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        // WO-268: use a file that has yet to be created, like a fresh run's receipts.
        let receipts = dir.join("r.jsonl");
        // WO-268: the error names the configured path and tells the operator where to put it.
        let error = format!("{:#}", check_run_receipts_path(&receipts).unwrap_err());
        // WO-268: retain the requested receipts path in the refusal.
        assert!(
            error.contains(receipts.to_string_lossy().as_ref()),
            "{error}"
        );
        assert!(
            error.contains("Put receipts under a root-owned directory"),
            "{error}"
        );

        // WO-268: returning to the root through `..` still traverses the writable fixture.
        let absolute = dir.canonicalize().unwrap();
        // WO-268: the resolved parent is trusted, but a directory on the way to it is writable.
        let through_writable = absolute
            .join("../".repeat(absolute.components().count() - 1))
            .join("r.jsonl");
        assert!(check_run_receipts_path(&through_writable).is_err());
        std::fs::remove_dir(&dir).unwrap();
    }

    // WO-277@v1: exercise the in-place reinstall decision without running as root.
    // WO-277: inode identity distinguishes an alias from a copy with the same bytes.
    #[test]
    fn install_root_detects_same_engine_file() {
        // WO-277: create all file identities on one filesystem.
        let dir = test_scratch_dir("wo277-engine");
        // WO-277: this fixture stands in for the running executable.
        let exe = dir.join("bulwark");
        std::fs::write(&exe, b"engine").unwrap();
        assert!(same_file(&exe, &exe));

        // WO-277: a fresh or separately copied destination needs the ordinary copy path.
        let other = dir.join("other");
        assert!(!same_file(&exe, &other));
        std::fs::copy(&exe, &other).unwrap();
        assert!(!same_file(&exe, &other));

        // WO-277: a hard link must trigger the in-place path even with a different name.
        let link = dir.join("link");
        std::fs::hard_link(&exe, &link).unwrap();
        assert!(same_file(&exe, &link));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // WO-258@v1: a copy of the binary placed under a user-owned temp hierarchy is
    // flagged, and the flagged path sits under that hierarchy (the ancestor chain
    // a non-root uid controls). Mirrors acceptance 4's "user-owned temp hierarchy"
    // — the refusal itself only fires at uid 0, which a non-root test cannot reach,
    // so this exercises the load-bearing predicate and the message path.
    #[test]
    fn refusal_flags_a_user_writable_component() {
        let dir = test_scratch_dir("wo258");
        let nested = dir.join("cellar").join("bulwark").join("bin");
        std::fs::create_dir_all(&nested).unwrap();
        let bin = nested.join("bulwark");
        std::fs::copy(std::env::current_exe().unwrap(), &bin).unwrap();

        let (offender, clause) =
            first_user_writable_component(&bin).expect("a user-owned path must be flagged");
        let dir_canon = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        assert!(
            offender.starts_with(&dir_canon),
            "offender {} should sit under the user-owned temp hierarchy {}",
            offender.display(),
            dir_canon.display()
        );
        assert!(
            clause.contains("is writable by uid") || clause.contains("has mode"),
            "the writable clause must name why ({clause})"
        );

        // The message the refusal emits names the offending path and the fix.
        let msg = refusal_message(&offender);
        assert!(msg.contains("writable by a non-root uid"));
        assert!(msg.contains("install-root"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // WO-270@v1: a symlink in a user-owned directory pointing at a root-owned binary
    // passes the canonical-path check (that is the 0.11.0 hole) but is caught by the
    // raw-path symlink check, which names the RAW link, not its target.
    #[test]
    fn user_owned_symlink_to_a_root_owned_target_is_flagged_by_its_raw_path() {
        let target = Path::new("/usr/bin/true");
        assert!(
            first_user_writable_component(target).is_none(),
            "precondition: {} must be root-owned and not group/other-writable",
            target.display()
        );
        let dir = test_scratch_dir("wo270-link");
        let link = dir.join("edge");
        std::os::unix::fs::symlink(target, &link).unwrap();

        // The canonical check alone sees only the root-owned target.
        assert!(first_user_writable_component(&link).is_none());

        let (offender, clause) =
            first_user_writable_symlink(&link).expect("a retargetable link must be flagged");
        assert_eq!(offender, link, "the RAW symlink must be named");
        assert!(clause.contains("is a symlink in"), "{clause}");
        assert!(first_user_writable_symlink(target).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // WO-271@v1: the installed-bundle verification fails on any entry a non-root
    // uid can write, naming that entry (a non-root test's files are all such).
    #[test]
    fn bundle_verification_names_a_non_root_entry() {
        let dir = test_scratch_dir("wo271-bundle");
        let exe = dir
            .join("x.app")
            .join("Contents")
            .join("MacOS")
            .join("edge");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"x").unwrap();
        let err = verify_tree_root_owned(&dir.join("x.app"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("installed gate bundle entry"), "{err}");
        assert!(err.contains("x.app"), "{err}");
        // A fully root-owned system file verifies clean.
        // WO-278@v1: on ubuntu-26.04 /usr/bin/true is a symlink.
        // WO-276: resolve the path here to test verification of the actual system file.
        let system_file = std::fs::canonicalize("/usr/bin/true").unwrap();
        verify_tree_root_owned(&system_file).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    // WO-276@v1: exercise real Darwin ACLs without requiring a root-owned fixture.
    // WO-276: verify clean files, root-only grants, and named non-root grants.
    #[test]
    fn macos_acl_names_a_non_root_write_grant() {
        // WO-276: use the effective UID so chmod adds a real non-root grant.
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return;
        }
        // WO-276: isolate the ACL from existing files and ancestor permissions.
        let dir = test_scratch_dir("wo276-acl");
        // WO-276: exercise both kinds of ENOENT using the same path.
        let file = dir.join("file");
        assert!(macos_acl::writable_clause(&file)
            .unwrap()
            .contains("acl_get_link_np"));
        std::fs::write(&file, b"test").unwrap();
        assert!(macos_acl::writable_clause(&file).is_none());

        // WO-276: a write grant limited to uid 0 is safe.
        assert!(std::process::Command::new("/bin/chmod")
            .args(["+a", "root allow write"])
            .arg(&file)
            .status()
            .unwrap()
            .success());
        assert!(macos_acl::writable_clause(&file).is_none());

        // WO-276: build the grant from the effective user's login name.
        let mut grant = passwd_worker_identity(uid).unwrap().unwrap().name;
        grant.push(" allow write");
        assert!(std::process::Command::new("/bin/chmod")
            .arg("+a")
            .arg(grant)
            .arg(&file)
            .status()
            .unwrap()
            .success());
        // WO-276: the diagnostic identifies the user named by the write grant.
        let clause = macos_acl::writable_clause(&file).expect("non-root ACL write grant");
        assert!(
            clause.starts_with("has an ACL entry allowing write to user:"),
            "{clause}"
        );

        // WO-276: a grant on the target is not a grant on the symlink.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(macos_acl::writable_clause(&link).is_none());
        assert_eq!(
            writable_clause(&link, &link.symlink_metadata().unwrap()),
            Some(format!("is writable by uid {uid}"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    // WO-276@v1: test a root-owned link's mode decision without creating one as root.
    // WO-276: the same group/other bits still make a regular entry writable.
    #[test]
    fn root_owned_symlink_mode_does_not_grant_write() {
        assert!(writable_mode_clause(0, 0o755, true).is_none());
        assert!(writable_mode_clause(0, 0o777, true).is_none());
        assert!(writable_mode_clause(0, 0o777, false).is_some());
    }

    #[cfg(target_os = "macos")]
    // WO-275@v1: exercise strict signature verification without root privileges.
    // WO-275: an unsigned gate executable must be rejected with its bundle named.
    // WO-284@v1: reuse the unsigned fixture for the verifier now called at launch.
    #[test]
    fn gate_signature_verification_names_an_unsigned_bundle() {
        use std::os::unix::fs::PermissionsExt;

        // WO-275: isolate the unsigned fixture from any installed gate.
        let dir = test_scratch_dir("wo275-unsigned");
        // WO-275: use the same bundle layout as the released ES gate.
        let bundle = dir.join("bulwark_es_gate.app");
        // WO-275: put the unsigned script at the declared gate executable path.
        let executable = bundle.join("Contents/MacOS/bulwark_es_gate");
        std::fs::create_dir_all(executable.parent().unwrap()).unwrap();
        std::fs::write(&executable, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        // WO-275: use the shipped metadata so the fixture is recognized as a bundle.
        std::fs::write(
            bundle.join("Contents/Info.plist"),
            include_bytes!("../macos-es-proof/GateInfo.plist"),
        )
        .unwrap();

        // WO-275: check that the verifier's rejection names the exact bundle.
        // WO-284: exercise the verifier shared by install-root and launch.
        let error = gate::verify_gate_bundle_signature(&bundle)
            .expect_err("unsigned gate bundle must fail signature verification")
            .to_string();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(error.contains("codesign verification failed"), "{error}");
        assert!(error.contains(bundle.to_string_lossy().as_ref()), "{error}");
    }

    // WO-117 (R1): one open, one read: the parsed policy and the recorded digest
    // come from the same bytes, and the identity from the same handle.
    #[test]
    fn policy_snapshot_digests_the_parsed_bytes() {
        // WO-132@v1: collision-free scratch dir instead of the pid-only name.
        let dir = test_scratch_dir("snap");
        let file = dir.join("Bulwark.toml");
        let mut policy = Policy::default_profile();
        assert!(policy.add_protected("/wo117/guarded"));
        let text = policy.to_toml().unwrap();
        std::fs::write(&file, &text).unwrap();

        let snapshot = snapshot_policy(&integrity::PolicySource::Explicit(file.clone())).unwrap();
        assert_eq!(
            snapshot.record.digest,
            integrity::sha256_hex(text.as_bytes())
        );
        assert!(snapshot
            .policy
            .protected
            .prompt
            .iter()
            .any(|p| p == "/wo117/guarded"));
        assert_eq!(
            snapshot.record.key,
            std::fs::canonicalize(&file).unwrap().display().to_string()
        );
        assert_ne!(snapshot.record.ino, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // WO-117 (R1): the snapshot keeps Policy::load's error texts.
    #[test]
    fn policy_snapshot_errors_match_policy_load() {
        // WO-132@v1: collision-free scratch dir instead of the pid-only name.
        let dir = test_scratch_dir("snaperr");
        let missing = dir.join("missing.toml");
        let err = snapshot_policy(&integrity::PolicySource::Explicit(missing.clone()))
            .err()
            .expect("a missing policy file must fail")
            .to_string();
        assert_eq!(err, format!("cannot read policy {}", missing.display()));
        let broken = dir.join("broken.toml");
        std::fs::write(&broken, b"this = [is not toml\n").unwrap();
        let err = snapshot_policy(&integrity::PolicySource::Explicit(broken.clone()))
            .err()
            .expect("an unparsable policy file must fail")
            .to_string();
        assert_eq!(err, format!("invalid policy {}", broken.display()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // WO-20@v1: preserve valid JSON escaping for machine-readable output.
    #[test]
    fn json_escape_handles_quotes_and_controls() {
        assert_eq!(json_escape(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(json_escape("line\nbreak"), "line\\nbreak");
        assert_eq!(json_escape("tab\tend"), "tab\\tend");
    }

    // WO-29@v1: keep hivebus handoff outside the gate bootstrap connection.
    // WO-85@v1: pin deployment prelude placement in the remote gate script.
    // WO-87@v1: pin teardown of the remote run and deployment directories.
    // WO-192@v1: pin release of blocked control opens before lane removal.
    #[test]
    fn gate_script_keeps_lanes_out_of_hivebus_and_cleans_up() {
        // WO-29 acceptance: with no hivebus flags, `bulwark ssh` must behave
        // exactly as before. The hivebus handoff is a SEPARATE ssh session, so the
        // gate script is independent of it — this pins the exact bytes so any
        // accidental weaving of key material into the gate script is caught.
        let script = build_gate_script(
            "/tmp/bulwark-remote-42",
            "/tmp/bulwark-remote-42/prompts",
            "/tmp/bulwark-remote-42/verdicts",
            "sudo /usr/local/bin/bulwark",
            None,
            None,
            "nullbot@host",
            "--protect '/etc/shadow'",
            None,
            None,
            "'claude' '-p' 'fix it'",
            false,
            // WO-317: keep this fixture focused on the existing script behavior.
            None,
        );
        // WO-348@v1: pin the check here in full; it comes first and the cleanup asks it again.
        let expected = "login_uid=$(id -u)\n\
private_dir() {\n  \
dir_entry=$(stat -c '%A uid %u' \"$1\" 2>/dev/null || stat -f '%Sp uid %u' \"$1\" 2>/dev/null) || dir_entry=missing\n  \
case \"$dir_entry\" in\n    \
\"drwx------ uid $2\"|\"drwx--S--- uid $2\") return 0 ;;\n  \
esac\n  \
return 1\n\
}\n\
if ! private_dir /tmp/bulwark-remote-42 \"$login_uid\"; then\n  \
echo \"[bulwark] run directory refused: /tmp/bulwark-remote-42 is not a directory of the login user with mode 0700 (found: $dir_entry)\" >&2\n  \
exit 73\n\
fi\n\
set -e\n\
remove_private_dirs() {\n  \
for dir in /tmp/bulwark-remote-42; do\n    \
if private_dir \"$dir\" \"$login_uid\"; then\n      \
sudo -n rm -rf \"$dir\" 2>/dev/null || rm -rf \"$dir\" 2>/dev/null || true\n    \
elif [ \"$dir_entry\" != missing ]; then\n      \
echo \"[bulwark] cleanup skipped: $dir is not a directory of the login user with mode 0700 (found: $dir_entry)\" >&2 || true\n    \
fi\n  \
done\n\
}\n\
cleanup() {\n  \
rc=$?\n  \
trap - EXIT INT TERM HUP\n  \
# WO-192@v2: confine fatal dash opens; macOS sh hangs on command exec in EXIT traps.\n  \
# WO-348@v1: check the run directory again before anything in it is opened or removed.\n  \
( if private_dir /tmp/bulwark-remote-42 \"$login_uid\"; then\n      \
if [ -p /tmp/bulwark-remote-42/prompts ] && [ ! -h /tmp/bulwark-remote-42/prompts ]; then\n        \
exec 8<>/tmp/bulwark-remote-42/prompts\n      \
fi\n      \
if [ -p /tmp/bulwark-remote-42/verdicts ] && [ ! -h /tmp/bulwark-remote-42/verdicts ]; then\n        \
exec 9<>/tmp/bulwark-remote-42/verdicts\n      \
fi\n    \
fi\n    \
remove_private_dirs\n  \
) 2>/dev/null || true\n  \
# WO-348@v1: a second pass, for the case that a failed open has ended the first one.\n  \
remove_private_dirs\n  \
exit \"$rc\"\n\
}\n\
trap cleanup EXIT INT TERM HUP\n\
# WO-348@v1: refuse a taken lane only now, so that the cleanup removes our directories.\n\
for lane in /tmp/bulwark-remote-42/prompts /tmp/bulwark-remote-42/verdicts; do\n  \
if [ -e \"$lane\" ] || [ -h \"$lane\" ]; then\n    \
echo \"[bulwark] run directory refused: $lane already exists\" >&2\n    \
exit 73\n  \
fi\n\
done\n\
mkfifo -m 600 /tmp/bulwark-remote-42/prompts /tmp/bulwark-remote-42/verdicts\n\
sudo /usr/local/bin/bulwark run --consent remote --host-label 'nullbot@host' \\\n  \
--prompt-out /tmp/bulwark-remote-42/prompts --verdict-in /tmp/bulwark-remote-42/verdicts \\\n  \
--protect '/etc/shadow' -- 'claude' '-p' 'fix it'\n\
";
        assert_eq!(
            script, expected,
            "gate script must not drift from the baseline"
        );
        // The script must NEVER mention hivebus — the handoff is out-of-band.
        assert!(
            !script.contains("hivebus"),
            "gate script must not carry key material"
        );
    }

    // WO-317: require the consent invocation to carry the persistent receipt path.
    #[test]
    fn gate_script_passes_remote_receipts_path() {
        // WO-317: use a valid token to exercise the same path builder as the client.
        let path = remote_receipts_path("0123456789abcdef0123456789abcdef").unwrap();
        // WO-317: verify the path is an engine argument for a normal worker dispatch.
        let script = build_gate_script(
            "/tmp/bulwark-remote-test",
            "/tmp/bulwark-remote-test/prompts",
            "/tmp/bulwark-remote-test/verdicts",
            "sudo -n /usr/local/bin/bulwark",
            None,
            None,
            "nullbot@host",
            "--protect '/etc/shadow'",
            None,
            Some(60000),
            "'agent'",
            false,
            Some(&path),
        );
        assert!(script.contains(
            "--receipts '/var/lib/bulwark/ssh/0123456789abcdef0123456789abcdef.jsonl' --protect"
        ));
        // WO-317: reject traversal, incorrect width, and characters outside the token alphabet.
        for invalid in ["../etc/shadow", "00", "0123456789abcdef0123456789abcdeF"] {
            assert!(remote_receipts_path(invalid).is_err(), "{invalid}");
        }
    }

    // WO-317: recognize equivalent path spellings and directory links before any append.
    #[test]
    fn reserved_receipts_directory_uses_filesystem_identity() {
        // WO-317: exercise resolution without creating privileged system directories.
        let scratch = test_scratch_dir("wo317-receipts-dir");
        // WO-317: check the first-run path before the directory exists.
        let reserved = scratch.join("ssh");
        assert!(receipt_in_reserved_dir(
            &reserved.join("run.jsonl"),
            &reserved
        ));
        std::fs::create_dir(&reserved).unwrap();
        std::os::unix::fs::symlink(&reserved, scratch.join("alias")).unwrap();
        for spelling in ["ssh/./run.jsonl", "ssh/../ssh/run.jsonl", "alias/run.jsonl"] {
            assert!(
                receipt_in_reserved_dir(&scratch.join(spelling), &reserved),
                "{spelling}"
            );
        }
        assert!(!receipt_in_reserved_dir(
            &scratch.join("run.jsonl"),
            &reserved
        ));
        std::fs::remove_dir_all(scratch).unwrap();
    }

    // WO-317: only an ordinary exit status may leave out the incomplete-record warning.
    #[test]
    fn remote_end_is_normal_only_for_an_ordinary_exit() {
        for code in [0, 1, 127, 128] {
            assert!(remote_ended_normally(Some(code), 0), "{code}");
        }
        // WO-317: remote signal statuses and a lost link.
        for code in [129, 137, 143, 255] {
            assert!(!remote_ended_normally(Some(code), 0), "{code}");
        }
        // WO-317: local ssh killed by a signal, then an operator stop that raced a clean exit.
        assert!(!remote_ended_normally(None, 0));
        assert!(!remote_ended_normally(Some(0), libc::SIGINT));
    }

    // WO-317: each disqualifying run shape is refused on its own.
    #[test]
    fn only_a_privileged_remote_consent_run_may_write_ssh_receipts() {
        assert!(may_write_ssh_receipts(true, false, false, false, 0));
        assert!(!may_write_ssh_receipts(false, false, false, false, 0));
        assert!(!may_write_ssh_receipts(true, true, false, false, 0));
        assert!(!may_write_ssh_receipts(true, false, true, false, 0));
        assert!(!may_write_ssh_receipts(true, false, false, true, 0));
        assert!(!may_write_ssh_receipts(true, false, false, false, 1000));
    }

    // WO-153@v1: the launch script must consume, not recreate, the run directory.
    #[test]
    fn gate_script_requires_exclusively_precreated_run_dir() {
        let scratch = test_scratch_dir("wo153-run-dir");
        let remote_dir = scratch.join("missing");
        let marker = scratch.join("remote-invocation-ran");
        let remote_dir = remote_dir.to_str().unwrap();
        let prompt_lane = format!("{remote_dir}/prompts");
        let verdict_lane = format!("{remote_dir}/verdicts");
        let script = build_gate_script(
            remote_dir,
            &prompt_lane,
            &verdict_lane,
            &format!("touch {};", shell_quote(marker.to_str().unwrap())),
            None,
            None,
            "nullbot@host",
            "--protect '/etc/shadow'",
            None,
            None,
            "'agent'",
            false,
            // WO-317: keep this fixture focused on the existing script behavior.
            None,
        );
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&script)
            .status()
            .unwrap();
        assert!(
            !script.contains(&format!("\nmkdir {remote_dir}\n")),
            "the launch script must not recreate the precreated run directory:\n{script}"
        );
        // WO-348@v1: the check is the first thing the script does, so nothing can come before it.
        let check = format!(
            "{}\nif ! private_dir {remote_dir} \"$login_uid\"; then\n",
            deploy::PRIVATE_DIR
        );
        assert!(
            script.starts_with(&check),
            "the launch script must reject a missing or foreign-owned run directory:\n{script}"
        );
        assert_eq!(
            status.code(),
            Some(73),
            "unexpected script status: {status}"
        );
        assert!(
            !marker.exists(),
            "the remote invocation ran despite the invalid run directory"
        );
        let _ = std::fs::remove_dir_all(scratch);
    }

    // WO-153@v1: one dispatch owns both exclusive directory creations.
    #[test]
    fn hivebus_setup_creates_each_directory_once_without_mkdir_p() {
        let remote_dir = "/tmp/bulwark-remote-42";
        let run_dir = build_remote_run_dir_command(remote_dir);
        // WO-348@v1: the command names the hivebus directory itself, inside the one it checks.
        let hivebus_dir = build_hivebus_dir_command(remote_dir, Some(1000));
        let script = build_gate_script(
            remote_dir,
            "/tmp/bulwark-remote-42/prompts",
            "/tmp/bulwark-remote-42/verdicts",
            "sudo /usr/local/bin/bulwark",
            None,
            None,
            "nullbot@host",
            "--protect '/etc/shadow'",
            None,
            Some(1000),
            "'agent'",
            false,
            // WO-317: keep this fixture focused on the existing script behavior.
            None,
        );
        let sequence = format!("{run_dir}\n{hivebus_dir}\n{script}");

        assert_eq!(run_dir, "mkdir -m 700 /tmp/bulwark-remote-42");
        assert_eq!(
            sequence.matches(&run_dir).count(),
            1,
            "the run directory must be created exactly once:\n{sequence}"
        );
        // WO-348@v1: the check of the run directory comes before the first command with sudo.
        assert_eq!(
            hivebus_dir,
            format!(
                "{}\n\
if ! private_dir /tmp/bulwark-remote-42 \"$login_uid\"; then\n  \
echo \"[bulwark] run directory refused: /tmp/bulwark-remote-42 is not a directory of the login user with mode 0700 (found: $dir_entry)\" >&2\n  \
exit 73\n\
fi\n\
if ! sudo mkdir /tmp/bulwark-remote-42/hivebus; then\n  \
echo \"[bulwark] could not exclusively create remote dir /tmp/bulwark-remote-42/hivebus\" >&2\n  \
exit 73\n\
fi\n\
sudo chmod 0700 /tmp/bulwark-remote-42/hivebus && sudo chown 1000 /tmp/bulwark-remote-42/hivebus",
                deploy::PRIVATE_DIR
            )
        );
        assert!(
            !hivebus_dir.contains("mkdir -p"),
            "the HiveBus directory must reject an existing path: {hivebus_dir}"
        );
    }

    // WO-29@v1: prove key handoff remains inert with no dispatch option.
    #[test]
    fn hivebus_dispatch_default_is_inert() {
        let h = HivebusDispatch::default();
        assert!(h.is_inert(), "no flags set => fully inert, no key handoff");
    }

    // WO-315: cover explicit precedence and each per-user fallback without real uid or environment changes.
    #[test]
    fn ssh_dispatch_receipt_path_selection() {
        // WO-315: explicit relative paths keep their original bytes at either uid.
        let explicit = Path::new("custom.jsonl");
        // WO-315: model an XDG override independent of the home directory.
        let xdg = Path::new("/xdg");
        // WO-315: model the caller's user-owned home without accessing it.
        let home = Path::new("/home/operator");
        for euid in [0, 1000] {
            assert_eq!(
                ssh_receipts_path(euid, Some(explicit), Some(xdg), Some(home)).unwrap(),
                SshReceiptsPath::Explicit(explicit.to_path_buf())
            );
        }
        assert_eq!(
            ssh_receipts_path(1000, None, Some(xdg), Some(home)).unwrap(),
            SshReceiptsPath::UserDefault(xdg.join("bulwark/ssh-receipts.jsonl"))
        );
        for xdg in [None, Some(Path::new(""))] {
            assert_eq!(
                ssh_receipts_path(1000, None, xdg, Some(home)).unwrap(),
                SshReceiptsPath::UserDefault(home.join(".local/state/bulwark/ssh-receipts.jsonl"))
            );
            for home in [None, Some(Path::new(""))] {
                assert!(ssh_receipts_path(1000, None, xdg, home).is_err());
            }
        }
    }

    // WO-315: root ignores both a user-owned HOME and an explicitly set XDG_STATE_HOME.
    #[test]
    fn ssh_root_dispatch_receipt_path_selection() {
        // WO-315: a preserved user HOME must never select the root receipt destination.
        let home = Path::new("/home/operator");
        for xdg in [None, Some(Path::new("/home/operator/state"))] {
            assert_eq!(
                ssh_receipts_path(0, None, xdg, Some(home)).unwrap(),
                SshReceiptsPath::RootDefault
            );
        }
        assert_eq!(
            ssh_receipts_path(0, None, None, None).unwrap(),
            SshReceiptsPath::RootDefault
        );
    }

    // WO-29@v1: prove either key option activates dispatch-time handoff.
    #[test]
    fn hivebus_dispatch_not_inert_when_either_flag_set() {
        let p = std::path::Path::new("/x.pub");
        assert!(!HivebusDispatch {
            architect_pub: Some(p),
            worker_seed_generate: false,
        }
        .is_inert());
        assert!(!HivebusDispatch {
            architect_pub: None,
            worker_seed_generate: true,
        }
        .is_inert());
    }

    #[test]
    fn gate_script_emits_worker_uid_when_set() {
        // WO-49: with --worker-uid, the remote sudo line carries it; absent, the
        // script is byte-identical to today (covered by the baseline test above).
        let with = build_gate_script(
            "/tmp/d",
            "/tmp/d/p",
            "/tmp/d/v",
            "sudo /usr/local/bin/bulwark",
            None,
            None,
            "nullbot@host",
            "--protect '/etc/shadow'",
            None,
            Some(1000),
            "'claude'",
            false,
            // WO-317: keep this fixture focused on the existing script behavior.
            None,
        );
        assert!(
            with.contains("--worker-uid 1000 --protect '/etc/shadow'"),
            "worker uid must precede the protect args on the sudo line:\n{with}"
        );
        // WO-50: a worker uid also carries an env identity for getpwuid mitigation.
        assert!(
            with.contains("sudo env HOME=/tmp/d USER=bulwark-worker LOGNAME=bulwark-worker "),
            "worker uid must carry HOME/USER/LOGNAME env identity:\n{with}"
        );
        let without = build_gate_script(
            "/tmp/d",
            "/tmp/d/p",
            "/tmp/d/v",
            "sudo /usr/local/bin/bulwark",
            None,
            None,
            "nullbot@host",
            "--protect '/etc/shadow'",
            None,
            None,
            "'claude'",
            false,
            // WO-317: keep this fixture focused on the existing script behavior.
            None,
        );
        assert!(
            !without.contains("--worker-uid"),
            "no worker uid => no flag in the script"
        );
        // No worker uid => no env prefix (byte-identical to the pre-WO-50 form).
        assert!(
            !without.contains("env HOME="),
            "no worker uid => no env identity prefix"
        );
    }

    #[test]
    fn gate_script_auto_worker_sends_numeric_uid_and_no_hidden_flag() {
        // WO-145@v2: the hidden `run --auto-worker-uid` argument and its
        // serialization were removed. An anonymous worker dispatch resolves the
        // uid ssh-side and emits ONLY the numeric `--worker-uid <n>` — never
        // `--auto-worker-uid` nor any other argument v0.9.2's `run` does not
        // accept. The v0.9.2 run argument list is pinned here so this test turns
        // red the moment a new flag is threaded into the remote line.
        let script = build_gate_script(
            "/tmp/d",
            "/tmp/d/p",
            "/tmp/d/v",
            "sudo /usr/local/bin/bulwark",
            None,
            None,
            "nullbot@host",
            "--protect '/etc/shadow'",
            None,
            Some(60000),
            "'agent'",
            false,
            // WO-317: keep this fixture focused on the existing script behavior.
            None,
        );
        assert!(
            script.contains("--worker-uid 60000"),
            "the resolved anonymous uid must be sent as a numeric --worker-uid:\n{script}"
        );
        assert!(
            !script.contains("--auto-worker-uid"),
            "the hidden --auto-worker-uid flag must not appear on the remote line:\n{script}"
        );
        // Only arguments v0.9.2's `run` subcommand accepts may appear on the gate
        // line. v0.9.2 run signature: run --consent <MODE> --host-label <NAME>
        // --prompt-out <FILE> --verdict-in <FILE> --worker-uid <UID> --protect <PATH>
        // ... -- <COMMAND>. Assert every `--long` token in the emitted script is
        // one of these (the bare `--` separator and any non-flag token are skipped).
        let allowed = [
            "--consent",
            "--host-label",
            "--prompt-out",
            "--verdict-in",
            "--worker-uid",
            "--protect",
        ];
        for tok in script.split_whitespace() {
            if let Some(rest) = tok.strip_prefix("--") {
                if rest.is_empty() {
                    continue;
                }
                let name = rest.split(['=', '/']).next().unwrap();
                assert!(
                    allowed.iter().any(|a| *a == format!("--{name}")),
                    "script uses argument --{name} absent from v0.9.2's run:\n{script}"
                );
            }
        }
    }

    // WO-149@v1: the SSH command accepts a hidden per-dispatch integrity state path.
    #[test]
    fn ssh_state_flag_parses_for_remote_forwarding() {
        let parsed = Cli::try_parse_from([
            "bulwark",
            "ssh",
            "nullbot@host",
            "--protect",
            "/tmp/secret",
            "--state",
            "/tmp/isolated state.toml",
            "--",
            "true",
        ]);
        assert!(parsed.is_ok(), "ssh --state must parse");
        let Cmd::Ssh { state, .. } = parsed.unwrap().cmd else {
            panic!("expected ssh command");
        };
        assert_eq!(state, Some(PathBuf::from("/tmp/isolated state.toml")));
    }

    // WO-191@v1: keep run and launch on the same operator consent window.
    #[test]
    fn run_and_launch_share_the_consent_timeout_default() {
        // WO-191@v1: pin the human-scale default independently of the parser's constant.
        assert_eq!(DEFAULT_CONSENT_TIMEOUT_SECS, 90);
        let run = Cli::try_parse_from(["bulwark", "run", "--", "true"]).unwrap();
        let Cmd::Run {
            consent_timeout, ..
        } = run.cmd
        else {
            panic!("expected run command");
        };
        // WO-191@v1: a changed shared constant must not silently change direct runs.
        assert_eq!(consent_timeout, 90);

        let launch = Cli::try_parse_from(["bulwark", "launch", "agent"]).unwrap();
        let Cmd::Launch {
            consent_timeout, ..
        } = launch.cmd
        else {
            panic!("expected launch command");
        };
        // WO-191@v1: profile launches must retain the same explicit 90-second window.
        assert_eq!(consent_timeout, 90);
    }

    // WO-240@v1: watch takes run's selection flags and a report format; report reads a file.
    #[test]
    fn watch_and_report_parse() {
        let w = Cli::try_parse_from([
            "bulwark",
            "watch",
            "--protect",
            "/x",
            "--format",
            "json",
            "--",
            "sh",
            "-c",
            "true",
        ])
        .unwrap();
        let Cmd::Watch {
            protect,
            format,
            receipts,
            command,
            ..
        } = w.cmd
        else {
            panic!("expected watch command");
        };
        assert_eq!(protect, vec![PathBuf::from("/x")]);
        assert!(matches!(format, OutputFormat::Json));
        assert_eq!(receipts, None);
        assert_eq!(command, vec!["sh", "-c", "true"]);
        // A command is mandatory: watch never starts a gate around nothing.
        assert!(Cli::try_parse_from(["bulwark", "watch"]).is_err());

        let r = Cli::try_parse_from(["bulwark", "report", "/r.jsonl"]).unwrap();
        let Cmd::Report { receipts, format } = r.cmd else {
            panic!("expected report command");
        };
        assert_eq!(receipts, PathBuf::from("/r.jsonl"));
        assert!(matches!(format, OutputFormat::Human));
    }

    // WO-149@v1: forward the isolated path to every remote run mode with shell quoting.
    #[test]
    fn ssh_state_is_shell_quoted_in_remote_run_scripts() {
        let state = Path::new("/tmp/isolated state.toml");
        let consent = build_gate_script(
            "/tmp/d",
            "/tmp/d/p",
            "/tmp/d/v",
            "sudo /usr/local/bin/bulwark",
            None,
            None,
            "nullbot@host",
            "--protect '/etc/shadow'",
            Some(state),
            Some(60000),
            "'agent'",
            false,
            // WO-317: keep this fixture focused on the existing script behavior.
            None,
        );
        assert!(
            consent.contains("--state '/tmp/isolated state.toml' --worker-uid 60000"),
            "consent run must receive the quoted state path:\n{consent}"
        );

        let hardened = build_hardened_gate_script(
            "/tmp/d",
            "sudo /usr/local/bin/bulwark",
            None,
            &hardened_remote_args("--allow '/x'", Some(state), false),
            "'agent'",
            false,
        );
        assert!(
            hardened.contains("run --hardened --state '/tmp/isolated state.toml' --allow '/x'"),
            "hardened run must receive the quoted state path:\n{hardened}"
        );
    }

    #[test]
    fn remote_uid_pick_snippet_uses_getent_and_bounded_probe() {
        // WO-50: the uid picker must seed from the run id, probe with getent only
        // (no useradd — nothing is created), and bound the range with a clear exit.
        let snip = remote_uid_pick_snippet(12345);
        assert!(
            snip.contains(&format!("n={}", 60000 + (12345 % 4000))),
            "candidate must seed from the run id:\n{snip}"
        );
        assert!(snip.contains("getent passwd"), "must probe with getent");
        assert!(!snip.contains("useradd"), "must NOT create an account");
        assert!(snip.contains("exit 73"), "must bail on range exhaustion");
    }

    // WO-222@v2: pin exclusive reservation before hardened cleanup.
    #[test]
    fn hardened_gate_script_has_no_consent_machinery() {
        // WO-25: the hardened remote script must NOT carry FIFOs, --consent remote,
        // or prompt/verdict lanes — hardened is non-interactive + crash-safe.
        let script = build_hardened_gate_script(
            "/tmp/bulwark-remote-7",
            "sudo /usr/local/bin/bulwark",
            None,
            &hardened_remote_args("--allow '/var/log/**'", None, false),
            "'claude'",
            false,
        );
        // WO-222@v2: the private exclusive mkdir must precede the cleanup trap.
        let create = deploy::remote_dir_create("/tmp/bulwark-remote-7");
        // WO-348@v1: the consent test pins both of these texts in full; here their place counts.
        let private_dir = deploy::PRIVATE_DIR;
        let remove = deploy::private_dir_removal("/tmp/bulwark-remote-7");
        let expected = format!(
            "set -e\n{private_dir}\n{create}\n{remove}\n\
cleanup() {{\n  \
rc=$?\n  \
trap - EXIT INT TERM HUP\n  \
remove_private_dirs\n  \
exit \"$rc\"\n\
}}\n\
trap cleanup EXIT INT TERM HUP\n\
sudo /usr/local/bin/bulwark run --hardened --allow '/var/log/**' -- 'claude'\n\
"
        );
        assert_eq!(script, expected, "hardened script bytes must not drift");
        assert!(!script.contains("mkfifo"), "hardened: no FIFOs");
        assert!(!script.contains("--consent"), "hardened: no consent mode");
        assert!(!script.contains("--prompt-out"), "hardened: no prompt lane");
    }

    // WO-87@v1: prove failed hardened preflight removes its streamed deployment.
    // WO-222@v2: model the ownership flag set by successful staging.
    #[test]
    fn hardened_preflight_cleans_deploy_dir_only_on_failure() {
        let script = build_hardened_preflight_script(
            "/dev/shm/bulwark-deploy-x/bulwark-loader __memfd-exec bulwark",
            // WO-348@v1: only a gate from an earlier connection outlives a passed preflight.
            Some(deploy::Staging {
                dir: "/dev/shm/bulwark-deploy-x",
                prelude: "mkdir -m 700 /dev/shm/bulwark-deploy-x\ndeploy_owned=1\ncat > /dev/shm/bulwark-deploy-x/bulwark-loader\nchmod 700 /dev/shm/bulwark-deploy-x/bulwark-loader",
                earlier: true,
            }),
        );
        // WO-348@v1: a failure is one condition, a created or checked directory is the other.
        assert!(script.contains("cleanup()"));
        assert!(script.contains("if [ \"$rc\" -ne 0 ] && [ -n \"$deploy_owned\" ]; then"));
        // WO-348@v1: the removal takes the directory from this list and checks it once more.
        assert!(script.contains("for dir in /dev/shm/bulwark-deploy-x; do"));
        assert!(script.contains("landlock-check"));
        assert!(
            script.find("trap cleanup EXIT INT TERM HUP").unwrap()
                < script.find("landlock-check").unwrap(),
            "preflight cleanup trap must exist before landlock-check:\n{script}"
        );
    }

    // WO-348@v1: the launch needs only a gate that an earlier connection staged and that passed.
    #[test]
    fn hardened_preflight_keeps_only_an_earlier_gate_that_passed() {
        let scratch = test_scratch_dir("wo348-preflight");
        let dir = scratch.join("stage");
        for (earlier, code, kept) in [
            (true, 0, true),
            (true, 3, false),
            (false, 0, false),
            (false, 3, false),
        ] {
            // WO-348@v1: an earlier gate's directory is there first, any other the script makes.
            let _ = std::fs::remove_dir_all(&dir);
            let create = format!("mkdir -m 700 {}", dir.display());
            let (before, staging) = if earlier {
                (create.as_str(), ":")
            } else {
                (":", create.as_str())
            };
            // WO-348@v1: stand in for the staging or the check, and for the kernel's answer.
            let prelude = format!("{staging}\ndeploy_owned=1\ngate() {{ return {code}; }}");
            let script = build_hardened_preflight_script(
                "gate",
                Some(deploy::Staging {
                    dir: dir.to_str().unwrap(),
                    prelude: &prelude,
                    earlier,
                }),
            );
            // WO-348@v1: what the earlier connection did comes before the script.
            let status = std::process::Command::new("/bin/sh")
                .args(["-c", &format!("{before}\n{script}")])
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(code), "earlier={earlier}:\n{script}");
            assert_eq!(dir.exists(), kept, "earlier={earlier}:\n{script}");
        }
        std::fs::remove_dir_all(scratch).unwrap();
    }

    // WO-348@v1: each script that uses an scp or dist gate refuses it once it has changed.
    #[test]
    fn remote_scripts_refuse_a_staged_gate_that_changed() {
        use std::os::unix::fs::PermissionsExt;

        // WO-348@v1: a unit test has no sudo, so run what the script hands to it.
        const SUDO: &str = r#"sudo() { [ "$1" != -n ] || shift; "$@"; }"#;
        // WO-348@v1: only root can give a directory away, so report another owner instead.
        // WO-348@v1: and only for this one, since the run directory passes the same test.
        const OTHER_OWNER: &str = r#"stat() {
  case "$2 $3" in "%A uid %u $stage") echo "drwx------ uid 4242" ;; *) command stat "$@" ;; esac
}"#;
        // WO-348@v1: nothing changes on disk here; the loop below answers the program's owner test.
        const OTHER_PROGRAM_OWNER: &str = ": the program belongs to someone else";
        // WO-348@v1: refuse the GNU options, so that every platform reads the BSD spelling.
        const BSD_STAT: &str = r#"stat() {
  case "$1" in -f) echo "drwx------ uid $(id -u)" ;; -Lf) echo 1777 ;; *) return 1 ;; esac
}"#;
        // WO-348@v1: what changed, what the refusal says, and whether the directory is left alone.
        let cases = [
            (":", None, false),
            (BSD_STAT, None, false),
            ("chmod 2700 $stage", None, false),
            (
                "mv $stage $stage.moved; ln -s $stage.moved $stage",
                Some("(found: l"),
                true,
            ),
            ("chmod 755 $stage", Some("(found: drwxr-xr-x uid "), true),
            (OTHER_OWNER, Some("(found: drwx------ uid 4242)"), true),
            ("rm -r $stage", Some("(found: missing)"), false),
            ("rm $program", Some("is not a regular file"), false),
            (
                "mv $program $stage/moved; ln -s $stage/moved $program",
                Some("is not a regular file"),
                false,
            ),
            // WO-348@v1: the directory passes, so the owner test alone has to refuse the program.
            (
                OTHER_PROGRAM_OWNER,
                Some("is not a regular file of the login user"),
                false,
            ),
        ];

        let scratch = test_scratch_dir("wo348-staged-gate");
        // WO-348@v1: the run directory's parent has to pass its check under any umask.
        std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = scratch.display();
        let run = format!("{root}/run");
        let stage = format!("{root}/stage");
        let marker = scratch.join("marker");
        let sh = |script: &str| {
            std::process::Command::new("/bin/sh")
                .args(["-c", script])
                .output()
                .unwrap()
        };
        for (source, file) in [
            (deploy::DeploySource::Scp, "bulwark"),
            (deploy::DeploySource::Dist, "unpacked/bulwark"),
        ] {
            // WO-348@v1: take the check from the plan that the launcher uses.
            let program = format!("{stage}/{file}");
            let plan = deploy::path_remote(source, program.clone(), Some(stage.clone()));
            let scripts = [
                (
                    "consent",
                    build_gate_script(
                        &run,
                        &format!("{run}/prompts"),
                        &format!("{run}/verdicts"),
                        plan.gate_invocation(),
                        plan.prelude(),
                        plan.cleanup_dir(),
                        "fixture.invalid",
                        "--protect '/x'",
                        None,
                        None,
                        "'agent'",
                        false,
                        None,
                    ),
                ),
                (
                    "hardened",
                    build_hardened_gate_script(
                        &run,
                        plan.gate_invocation(),
                        plan.staging(),
                        "--allow '/x'",
                        "'agent'",
                        false,
                    ),
                ),
                (
                    "preflight",
                    build_hardened_preflight_script(plan.plain_invocation(), plan.staging()),
                ),
            ];
            for (mode, script) in &scripts {
                for (change, refusal, left) in cases {
                    // WO-348@v1: stage in another process, as the earlier connection does.
                    let staged = sh(&format!(
                        r#"set -e
rm -rf {run} {stage} {stage}.moved {marker}
[ {mode} != consent ] || mkdir -m 700 {run}
mkdir -m 700 {stage}
mkdir {stage}/unpacked
printf '#!/bin/sh\necho ran > {marker}\n' > {program}
chmod 755 {program}"#,
                        marker = marker.display()
                    ));
                    assert!(staged.status.success(), "{staged:?}");
                    // WO-348@v1: a script without that owner test stays as is and starts it.
                    let script = if change == OTHER_PROGRAM_OWNER {
                        script.replace(&format!("[ ! -O {program} ]"), "true")
                    } else {
                        script.clone()
                    };
                    let output = sh(&format!(
                        "stage={stage}\nprogram={program}\n{SUDO}\n{change}\n{script}"
                    ));

                    // WO-348@v1: a refusal has its own exit code, and the program never starts.
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    let case = format!("{mode} {file} after `{change}`: {stderr}");
                    let expected = if refusal.is_some() { 73 } else { 0 };
                    assert_eq!(output.status.code(), Some(expected), "{case}");
                    assert_eq!(marker.exists(), refusal.is_none(), "{case}");
                    // WO-348@v1: the refusal names the path and what it found there.
                    let named = stderr.contains(&format!("staged gate refused: {stage}"));
                    assert_eq!(named, refusal.is_some(), "{case}");
                    assert!(stderr.contains(refusal.unwrap_or_default()), "{case}");
                    // WO-348@v1: remove only a directory that passed, and keep it for the launch.
                    let kept = left || (refusal.is_none() && *mode == "preflight");
                    let present = Path::new(&stage).symlink_metadata().is_ok();
                    assert_eq!(present, kept, "{case}");
                    assert!(!Path::new(&run).exists(), "{case}");
                }
            }
        }
        std::fs::remove_dir_all(scratch).unwrap();
    }

    // WO-348@v1: a taken run name must not make the launch remove what it has not checked.
    #[test]
    fn hardened_run_refusal_removes_only_an_unchanged_staged_gate() {
        use std::os::unix::fs::PermissionsExt;

        for (stage_mode, left) in [(0o700, false), (0o755, true)] {
            let scratch = test_scratch_dir("wo348-run-taken");
            let (run, stage) = (scratch.join("run"), scratch.join("stage"));
            // WO-348@v1: set each mode explicitly, so the umask of the test run cannot decide.
            for (dir, mode) in [(&scratch, 0o755), (&run, 0o700), (&stage, stage_mode)] {
                std::fs::create_dir_all(dir).unwrap();
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            let program = stage.join("bulwark");
            std::fs::write(&program, "").unwrap();
            // WO-348@v1: without sudo a failing guard could only run the empty program.
            let plan = deploy::path_remote(
                deploy::DeploySource::Scp,
                program.display().to_string(),
                Some(stage.display().to_string()),
            );
            let script = build_hardened_gate_script(
                run.to_str().unwrap(),
                plan.plain_invocation(),
                plan.staging(),
                "--allow '/x'",
                "'agent'",
                false,
            );
            let status = std::process::Command::new("/bin/sh")
                .args(["-c", &script])
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(73), "mode {stage_mode:o}:\n{script}");
            assert!(run.is_dir(), "the taken run directory was removed");
            assert_eq!(stage.exists(), left, "mode {stage_mode:o}:\n{script}");
            std::fs::remove_dir_all(scratch).unwrap();
        }
    }

    /// Run a remote script on this machine with `input` as its stdin. An entry
    /// named `X.foreign` makes X a directory of uid 4242 for the script.
    // WO-348@v1: a unit test has no sudo and cannot give a directory away, so doubles do both.
    fn run_remote_script(script: &str, input: &str) -> std::process::Output {
        use std::io::Write;
        use std::os::unix::process::CommandExt;

        // WO-348@v1: a script that waits on a lane has to fail its test instead of holding it.
        const SCRIPT_BOUND: Duration = Duration::from_secs(10);
        // WO-348@v1: like a sudo that logs its input, read it before every command but tee.
        const DOUBLES: &str = r#"sudo() {
  [ "$1" != -n ] || shift
  [ "$1" = tee ] || cat > /dev/null
  "$@"
}
stat() {
  if [ -e "$3.foreign" ]; then echo "drwx------ uid 4242"; else command stat "$@"; fi
}"#;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("{DOUBLES}\n{script}")])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            // WO-348@v1: the bound ends the whole group, so no command of the script stays behind.
            .process_group(0)
            .spawn()
            .unwrap();
        // WO-348@v1: a script that refuses may end before it reads, and that is no failure here.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        // WO-348@v1: kill only before the script is reaped, while the group still is its own.
        let deadline = std::time::Instant::now() + SCRIPT_BOUND;
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        child.wait_with_output().unwrap()
    }

    // WO-348@v1: two equal listings prove that a script wrote, changed and removed nothing.
    fn tree_listing(dir: &Path) -> Vec<String> {
        use std::os::unix::fs::MetadataExt;

        let mut lines = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = path.symlink_metadata().unwrap();
            let content = if meta.is_symlink() {
                std::fs::read_link(&path).unwrap().display().to_string()
            } else if meta.is_file() {
                std::fs::read_to_string(&path).unwrap()
            } else {
                String::new()
            };
            lines.push(format!(
                "{} inode {} mode {:o} uid {} {content:?}",
                path.display(),
                meta.ino(),
                meta.mode(),
                meta.uid()
            ));
            if meta.is_dir() {
                lines.extend(tree_listing(&path));
            }
        }
        lines.sort();
        lines
    }

    // WO-348@v1: each script that uses the run directory goes on only with an unchanged one.
    #[test]
    fn remote_scripts_refuse_a_run_directory_that_changed() {
        // WO-348@v1: the only uid that a test without root can hand a directory to is its own.
        let uid = unsafe { libc::geteuid() };
        let scratch = test_scratch_dir("wo348-run-dir");
        let root = scratch.display().to_string();
        let run = format!("{root}/run");
        let hivebus = format!("{run}/hivebus");

        // WO-348@v1: what happens to a directory, and how the refusal names it.
        let changed = |name: &str, dir: &str, owner: &str| {
            [
                (
                    format!("mv {dir} {dir}.moved; ln -s {dir}.moved {dir}"),
                    "l",
                ),
                (format!("chmod 755 {dir}"), "drwxr-xr-x uid "),
                (format!("touch {dir}.foreign"), "drwx------ uid 4242)"),
                (format!("mv {dir} {dir}.moved"), "missing)"),
            ]
            .map(|(change, found)| {
                let refusal = format!(
                    "[bulwark] {name} refused: {dir} is not a directory of {owner} with mode 0700 (found: {found}"
                );
                (change, refusal)
            })
            .to_vec()
        };
        // WO-348@v1: a file, a link to a file and a link to nothing all count as a taken name.
        let taken = |path: &str, refusal: String| {
            [
                format!("echo old > {path}"),
                format!("echo old > {root}/other; ln -s {root}/other {path}"),
                format!("ln -s {root}/other {path}"),
            ]
            .map(|change| (change, refusal.clone()))
            .to_vec()
        };

        let run_changed = changed("run directory", &run, "the login user");
        let hivebus_changed = changed("hivebus directory", &hivebus, &format!("uid {uid}"));
        let key_file = |name: &str, mode: &str, owner: Option<u32>| {
            let path = format!("{hivebus}/{name}");
            let refusal = format!("[bulwark] hivebus file refused: {path} already exists");
            let mut cases = run_changed.clone();
            cases.extend(hivebus_changed.clone());
            cases.extend(taken(&path, refusal));
            (
                build_hivebus_file_command(&run, Some(uid), name, mode, owner),
                format!("mkdir -m 700 {hivebus}"),
                cases,
            )
        };
        let mut directory_cases = run_changed.clone();
        directory_cases.extend(taken(
            &hivebus,
            format!("[bulwark] could not exclusively create remote dir {hivebus}"),
        ));
        // WO-348@v1: each script, what an earlier connection added for it, and its cases.
        let scripts = [
            (
                build_hivebus_dir_command(&run, Some(uid)),
                ":".to_string(),
                directory_cases,
            ),
            key_file("architect.pub", "0644", None),
            key_file("worker.seed", "0600", Some(uid)),
            (
                build_gate_script(
                    &run,
                    &format!("{run}/prompts"),
                    &format!("{run}/verdicts"),
                    &format!("touch {root}/ran; :"),
                    None,
                    None,
                    "fixture.invalid",
                    "--protect '/x'",
                    None,
                    None,
                    "'agent'",
                    false,
                    None,
                ),
                ":".to_string(),
                // WO-348@v1: a taken lane is a test of its own, since that refusal cleans up.
                run_changed.clone(),
            ),
        ];
        for (script, earlier, cases) in &scripts {
            // WO-348@v1: the same script passes without a change, so its case causes a refusal.
            let unchanged = (":".to_string(), String::new());
            for (change, refusal) in cases.iter().chain([&unchanged]) {
                let setup = run_remote_script(
                    &format!(
                        "set -e\nrm -rf {run} {run}.moved {run}.foreign {root}/other {root}/ran\n\
                         mkdir -m 700 {run}\n{earlier}\n{change}"
                    ),
                    "",
                );
                assert!(setup.status.success(), "{setup:?}");
                let before = tree_listing(&scratch);
                let output = run_remote_script(script, "key\n");

                let stderr = String::from_utf8_lossy(&output.stderr);
                let case = format!("after `{change}`: {stderr}\n{script}");
                if refusal.is_empty() {
                    assert_eq!(output.status.code(), Some(0), "{case}");
                    assert_ne!(tree_listing(&scratch), before, "{case}");
                } else {
                    assert_eq!(output.status.code(), Some(73), "{case}");
                    assert!(stderr.contains(refusal), "{refusal} {case}");
                    assert_eq!(tree_listing(&scratch), before, "{case}");
                }
            }
        }
        std::fs::remove_dir_all(scratch).unwrap();
    }

    // WO-348@v1: the checks change neither the files nor their modes, owners and contents.
    #[test]
    fn hivebus_scripts_place_both_keys_in_an_unchanged_run_directory() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let uid = unsafe { libc::geteuid() };
        for setgid in [false, true] {
            let scratch = test_scratch_dir("wo348-hivebus-keys");
            let run = scratch.join("run");
            let run_dir = run.to_str().unwrap();
            let created = run_remote_script(&build_remote_run_dir_command(run_dir), "");
            assert!(created.status.success(), "{created:?}");
            if setgid {
                // WO-348@v1: a parent hands this bit down; not every system lets a user set it.
                let _ = std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o2700));
            }
            let key_file = |name: &str, mode: &str, owner: Option<u32>| {
                build_hivebus_file_command(run_dir, Some(uid), name, mode, owner)
            };
            for (script, input) in [
                (build_hivebus_dir_command(run_dir, Some(uid)), ""),
                (key_file("architect.pub", "0644", None), "architect\n"),
                (key_file("worker.seed", "0600", Some(uid)), "worker\n"),
            ] {
                let output = run_remote_script(&script, input);
                assert!(output.status.success(), "{output:?}\n{script}");
            }
            let hivebus = run.join("hivebus");
            let hivebus_mode = hivebus.symlink_metadata().unwrap().mode() & 0o777;
            assert_eq!(hivebus_mode, 0o700, "setgid {setgid}");
            for (name, mode, content) in [
                ("architect.pub", 0o644, "architect\n"),
                ("worker.seed", 0o600, "worker\n"),
            ] {
                let path = hivebus.join(name);
                let meta = path.symlink_metadata().unwrap();
                assert_eq!(meta.mode() & 0o777, mode, "{name}");
                assert_eq!(meta.uid(), uid, "{name}");
                assert_eq!(std::fs::read_to_string(path).unwrap(), content, "{name}");
            }
            std::fs::remove_dir_all(scratch).unwrap();
        }
        // WO-348@v1: without a worker uid root keeps the directory, and only root's is accepted.
        let script = build_hivebus_file_command("/tmp/d", None, "worker.seed", "0600", None);
        assert!(
            script.contains("\nif ! private_dir /tmp/d/hivebus 0; then\n"),
            "{script}"
        );
        assert!(!script.contains("chown"), "{script}");
    }

    // WO-348@v1: a directory that changed while the gate ran stays, and the other one still goes.
    #[test]
    fn remote_cleanup_removes_only_directories_that_still_pass() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = test_scratch_dir("wo348-cleanup");
        // WO-348@v1: the run directory's parent has to pass its check under any umask.
        std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = scratch.display();
        let run = format!("{root}/run");
        let stage = format!("{root}/stage");
        let program = format!("{stage}/bulwark");
        let plan = deploy::path_remote(
            deploy::DeploySource::Scp,
            program.clone(),
            Some(stage.clone()),
        );
        let consent = build_gate_script(
            &run,
            &format!("{run}/prompts"),
            &format!("{run}/verdicts"),
            plan.gate_invocation(),
            plan.prelude(),
            plan.cleanup_dir(),
            "fixture.invalid",
            "--protect '/x'",
            None,
            None,
            "'agent'",
            false,
            None,
        );
        let hardened = build_hardened_gate_script(
            &run,
            plan.gate_invocation(),
            plan.staging(),
            "--allow '/x'",
            "'agent'",
            false,
        );
        // WO-348@v1: the hardened launch makes its run directory itself.
        for (script, create) in [
            (consent, format!("mkdir -m 700 {run}")),
            (hardened, ":".to_string()),
        ] {
            for (dir, other) in [(&run, &stage), (&stage, &run)] {
                for change in [
                    format!("mv {dir} {dir}.moved; ln -s {dir}.moved {dir}"),
                    format!("chmod 755 {dir}"),
                    format!("touch {dir}.foreign"),
                ] {
                    // WO-348@v1: the staged program makes the change, after every check before it.
                    let setup = run_remote_script(
                        &format!(
                            "set -e\n\
                             rm -rf {run} {run}.moved {run}.foreign {stage} {stage}.moved {stage}.foreign\n\
                             {create}\nmkdir -m 700 {stage}\n\
                             printf '#!/bin/sh\\n%s\\n' '{change}' > {program}\n\
                             chmod 755 {program}"
                        ),
                        "",
                    );
                    assert!(setup.status.success(), "{setup:?}");
                    let output = run_remote_script(&script, "");
                    let case = format!("after `{change}`: {output:?}\n{script}");
                    assert_eq!(output.status.code(), Some(0), "{case}");
                    assert!(Path::new(dir).symlink_metadata().is_ok(), "{case}");
                    assert!(!Path::new(other).exists(), "{case}");
                }
            }
        }
        std::fs::remove_dir_all(scratch).unwrap();
    }

    /// Open a FIFO for reading without waiting for a writer. `was_opened` then tells
    /// whether a writer has come, even one that wrote nothing and has left again.
    // WO-348@v1: a script that only holds a lane open leaves no other trace.
    #[cfg(target_os = "linux")]
    fn watch_fifo(path: &str) -> std::fs::File {
        use std::os::unix::fs::OpenOptionsExt;

        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .unwrap()
    }

    // WO-348@v1: the kernel reports a hang-up only once a writer has opened the FIFO.
    #[cfg(target_os = "linux")]
    fn was_opened(fifo: &std::fs::File) -> bool {
        use std::os::unix::io::AsRawFd;

        let mut poll = libc::pollfd {
            fd: fifo.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut poll, 1, 0) != 0 }
    }

    // WO-348@v1: neither lane is opened, made or changed in a directory that does not pass.
    #[cfg(target_os = "linux")]
    #[test]
    fn remote_lanes_open_nothing_in_a_run_directory_that_changed() {
        use std::io::{Read, Write};
        use std::os::unix::fs::OpenOptionsExt;

        // WO-348@v1: more than one, so that the test sees whether and how often a lane waits.
        const ATTEMPTS: u16 = 3;

        let scratch = test_scratch_dir("wo348-lanes");
        let run = scratch.join("run").display().to_string();
        let prompts = format!("{run}/prompts");
        let verdicts = format!("{run}/verdicts");
        let refused = |found: &str| {
            format!(
                "[bulwark] run directory refused: {run} is not a directory of the login user with mode 0700 (found: {found}"
            )
        };
        // WO-348@v1: what happens to the directory, the exit code, the message and the waits.
        let cases = [
            (
                format!("mv {run} {run}.moved; ln -s {run}.moved {run}"),
                73,
                refused("l"),
                0,
            ),
            (format!("chmod 755 {run}"), 73, refused("drwxr-xr-x"), 0),
            (
                format!("touch {run}.foreign"),
                73,
                refused("drwx------ uid 4242)"),
                0,
            ),
            (format!("rm -r {run}"), 73, refused("missing)"), ATTEMPTS),
            // WO-348@v1: here the directory passes, so a missing lane keeps its own exit code.
            (
                format!("rm {prompts} {verdicts}"),
                74,
                "[bulwark] remote FIFO did not appear: ".to_string(),
                ATTEMPTS,
            ),
        ];
        for script in [
            build_remote_prompt_reader(&prompts, ATTEMPTS, "0"),
            build_remote_verdict_writer(&verdicts, ATTEMPTS, "0"),
        ] {
            for (change, code, message, waits) in &cases {
                let setup = run_remote_script(
                    &format!(
                        "set -e\nrm -rf {run} {run}.moved {run}.foreign\nmkdir -m 700 {run}\n\
                         mkfifo -m 600 {prompts} {verdicts}"
                    ),
                    "",
                );
                assert!(setup.status.success(), "{setup:?}");
                // WO-348@v1: a reader of this lane would take the line, a writer leaves a hang-up.
                let mut prompt_lane = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&prompts)
                    .unwrap();
                prompt_lane.write_all(b"waiting\n").unwrap();
                let verdict_lane = watch_fifo(&verdicts);
                let changed = run_remote_script(change, "");
                assert!(changed.status.success(), "{changed:?}");
                let before = tree_listing(&scratch);
                // WO-348@v1: count the waits on stderr, where they add no file.
                let output = run_remote_script(
                    &format!("sleep() {{ echo waited >&2; }}\n{script}"),
                    "verdict\n",
                );

                let stderr = String::from_utf8_lossy(&output.stderr);
                let case = format!("after `{change}`: {stderr}\n{script}");
                assert_eq!(output.status.code(), Some(*code), "{case}");
                assert!(stderr.contains(message.as_str()), "{case}");
                let waited = stderr.matches("waited").count();
                assert_eq!(waited, usize::from(*waits), "{case}");
                assert!(output.stdout.is_empty(), "{case}");
                assert_eq!(tree_listing(&scratch), before, "{case}");
                let mut line = [0; 16];
                let length = prompt_lane.read(&mut line).unwrap();
                assert_eq!(&line[..length], b"waiting\n", "{case}");
                assert!(!was_opened(&verdict_lane), "{case}");
            }
        }
        std::fs::remove_dir_all(scratch).unwrap();
    }

    // WO-348@v1: a cleanup opens and removes nothing in a directory that took the place of ours.
    #[cfg(target_os = "linux")]
    #[test]
    fn remote_cleanup_leaves_a_replaced_directory_alone() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = test_scratch_dir("wo348-replaced");
        // WO-348@v1: the hardened launch checks the parent, which has to pass under any umask.
        std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = scratch.display();
        let dir = format!("{root}/dir");
        let other = format!("{root}/other");
        let consent = build_gate_script(
            &dir,
            &format!("{dir}/prompts"),
            &format!("{dir}/verdicts"),
            "gate",
            None,
            None,
            "fixture.invalid",
            "--protect '/x'",
            None,
            None,
            "'agent'",
            false,
            None,
        );
        let hardened =
            build_hardened_gate_script(&dir, "gate", None, "--allow '/x'", "'agent'", false);
        let preflight = |prelude: &str, earlier: bool| {
            build_hardened_preflight_script(
                "gate",
                Some(deploy::Staging {
                    dir: &dir,
                    prelude,
                    earlier,
                }),
            )
        };
        let create = format!("mkdir -m 700 {dir}");
        let staged = preflight("deploy_owned=1", true);
        let streamed = preflight(&format!("{create}\ndeploy_owned=1"), false);
        // WO-348@v1: each script, what an earlier connection did for it, and its gate's exit code.
        let scripts = [
            (&consent, create.as_str(), 7),
            (&hardened, ":", 7),
            (&staged, create.as_str(), 7),
            (&streamed, ":", 7),
            (&streamed, ":", 0),
        ];
        // WO-348@v1: what comes in place of the directory, where that is then, and its description.
        let cases = [
            (format!("mv {other} {dir}"), &dir, Some("drwxr-xr-x uid ")),
            (format!("ln -s {other} {dir}"), &other, Some("l")),
            // WO-348@v1: a directory that is gone needs no word, and nothing else is looked at.
            (":".to_string(), &other, None),
        ];
        for (script, earlier, code) in scripts {
            for (replace, place, found) in &cases {
                let setup = run_remote_script(
                    &format!(
                        "set -e\nrm -rf {dir} {dir}.ours {other}\n{earlier}\n\
                         mkdir {other}\nchmod 755 {other}\necho kept > {other}/file\n\
                         mkfifo -m 600 {other}/prompts {other}/verdicts"
                    ),
                    "",
                );
                assert!(setup.status.success(), "{setup:?}");
                let prompt_lane = watch_fifo(&format!("{other}/prompts"));
                let verdict_lane = watch_fifo(&format!("{other}/verdicts"));
                let before = tree_listing(Path::new(&other))
                    .join("\n")
                    .replace(&other, place);
                // WO-348@v1: the gate makes the change, after every check that comes before it.
                let output = run_remote_script(
                    &format!(
                        "gate() {{ mv {dir} {dir}.ours; {replace}; return {code}; }}\n{script}"
                    ),
                    "",
                );

                let stderr = String::from_utf8_lossy(&output.stderr);
                let case = format!("{code} after `{replace}`: {stderr}\n{script}");
                assert_eq!(output.status.code(), Some(code), "{case}");
                assert!(!was_opened(&prompt_lane), "{case}");
                assert!(!was_opened(&verdict_lane), "{case}");
                let after = tree_listing(Path::new(place)).join("\n");
                assert_eq!(after, before, "{case}");
                // WO-348@v1: what stays has one line on stderr, which names it and what was found.
                let stays = Path::new(&dir).symlink_metadata().is_ok();
                assert_eq!(stays, found.is_some(), "{case}");
                assert_eq!(stderr.lines().count(), usize::from(stays), "{case}");
                let named = format!(
                    "[bulwark] cleanup skipped: {dir} is not a directory of the login user with mode 0700 (found: {}",
                    found.unwrap_or_default()
                );
                assert_eq!(stderr.starts_with(&named), stays, "{case}");
            }
        }
        std::fs::remove_dir_all(scratch).unwrap();
    }

    // WO-348@v1: a taken lane is refused inside directories that are our own, so both go.
    #[test]
    fn remote_refusal_of_a_taken_lane_removes_our_directories() {
        let scratch = test_scratch_dir("wo348-lane-taken");
        let root = scratch.display();
        let run = format!("{root}/run");
        let stage = format!("{root}/stage");
        let program = format!("{stage}/bulwark");
        let plan = deploy::path_remote(
            deploy::DeploySource::Scp,
            program.clone(),
            Some(stage.clone()),
        );
        let script = build_gate_script(
            &run,
            &format!("{run}/prompts"),
            &format!("{run}/verdicts"),
            plan.gate_invocation(),
            plan.prelude(),
            plan.cleanup_dir(),
            "fixture.invalid",
            "--protect '/x'",
            None,
            None,
            "'agent'",
            false,
            None,
        );
        for lane in ["prompts", "verdicts"] {
            let lane = format!("{run}/{lane}");
            for take in [
                format!("echo old > {lane}"),
                format!("mkfifo {lane}"),
                format!("ln -s {root}/other {lane}"),
                format!("rm {root}/other; ln -s {root}/other {lane}"),
            ] {
                let setup = run_remote_script(
                    &format!(
                        "set -e\nmkdir -m 700 {run} {stage}\necho old > {root}/other\n\
                         printf '#!/bin/sh\\ntouch {root}/ran\\n' > {program}\n\
                         chmod 755 {program}\n{take}"
                    ),
                    "",
                );
                assert!(setup.status.success(), "{setup:?}");
                // WO-348@v1: only our directories go, neither the target of a link nor its content.
                let mut left = tree_listing(&scratch);
                left.retain(|line| !line.starts_with(&run) && !line.starts_with(&stage));
                let output = run_remote_script(&script, "");

                let stderr = String::from_utf8_lossy(&output.stderr);
                let case = format!("after `{take}`: {stderr}\n{script}");
                assert_eq!(output.status.code(), Some(73), "{case}");
                let refusal = format!("[bulwark] run directory refused: {lane} already exists\n");
                assert_eq!(stderr, refusal, "{case}");
                assert_eq!(tree_listing(&scratch), left, "{case}");
            }
        }
        std::fs::remove_dir_all(scratch).unwrap();
    }

    // WO-348@v1: a wrong program is refused inside our own directories, so what is ours goes.
    #[test]
    fn remote_refusal_of_a_staged_program_removes_our_directories() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = test_scratch_dir("wo348-wrong-program");
        // WO-348@v1: the hardened launch checks the parent, which has to pass under any umask.
        std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = scratch.display();
        let run = format!("{root}/run");
        let stage = format!("{root}/stage");
        let program = format!("{stage}/bulwark");
        let plan = deploy::path_remote(
            deploy::DeploySource::Scp,
            program.clone(),
            Some(stage.clone()),
        );
        let consent = build_gate_script(
            &run,
            &format!("{run}/prompts"),
            &format!("{run}/verdicts"),
            plan.gate_invocation(),
            plan.prelude(),
            plan.cleanup_dir(),
            "fixture.invalid",
            "--protect '/x'",
            None,
            None,
            "'agent'",
            false,
            None,
        );
        let hardened = build_hardened_gate_script(
            &run,
            plan.gate_invocation(),
            plan.staging(),
            "--allow '/x'",
            "'agent'",
            false,
        );
        let preflight = build_hardened_preflight_script(plan.plain_invocation(), plan.staging());
        // WO-348@v1: each script, whether the run directory is there before, and whether it stays.
        for (script, exists, stays) in [
            (&consent, true, false),
            (&hardened, false, false),
            // WO-348@v1: a taken name is not our run directory, and the staged gate still goes.
            (&hardened, true, true),
            (&preflight, false, false),
        ] {
            for wrong in [
                format!("rm {program}"),
                format!("mv {program} {stage}/moved; ln -s {stage}/moved {program}"),
            ] {
                let create = if exists { run.as_str() } else { "" };
                let setup = run_remote_script(
                    &format!(
                        "set -e\nrm -rf {run} {stage}\nmkdir -m 700 {stage} {create}\n\
                         printf '#!/bin/sh\\ntouch {root}/ran\\n' > {program}\n\
                         chmod 755 {program}\n{wrong}"
                    ),
                    "",
                );
                assert!(setup.status.success(), "{setup:?}");
                let output = run_remote_script(script, "");

                let case = format!("after `{wrong}`: {output:?}\n{script}");
                assert_eq!(output.status.code(), Some(73), "{case}");
                assert!(!Path::new(&stage).exists(), "{case}");
                assert_eq!(Path::new(&run).exists(), stays, "{case}");
                assert!(!scratch.join("ran").exists(), "{case}");
            }
        }
        std::fs::remove_dir_all(scratch).unwrap();
    }

    // WO-25@v1: prove hardened remote bootstrap preserves the base-set toggle.
    #[test]
    fn hardened_gate_script_no_base_set_toggles() {
        let with = build_hardened_gate_script(
            "/tmp/d",
            "sudo /b",
            None,
            &hardened_remote_args("--allow '/x'", None, true),
            "'a'",
            false,
        );
        assert!(
            with.contains("run --hardened --no-base-set --allow '/x'"),
            "no-base-set must precede --allow:\n{with}"
        );
        let without = build_hardened_gate_script(
            "/tmp/d",
            "sudo /b",
            None,
            &hardened_remote_args("--allow '/x'", None, false),
            "'a'",
            false,
        );
        assert!(!without.contains("--no-base-set"), "off => flag absent");
    }

    // WO-258@v1: the remote engine waiver is opt-in and absent by default; when
    // set, each builder emits the token exactly once.
    #[test]
    fn remote_scripts_emit_the_waiver_only_when_requested() {
        let consent = build_gate_script(
            "/tmp/d",
            "/tmp/d/p",
            "/tmp/d/v",
            "sudo /usr/local/bin/bulwark",
            None,
            None,
            "nullbot@host",
            "--protect '/etc/shadow'",
            None,
            None,
            "'agent'",
            true,
            // WO-317: keep this fixture focused on the existing script behavior.
            None,
        );
        assert_eq!(
            consent.matches("--allow-user-writable-engine").count(),
            1,
            "waived consent script must carry the token once:\n{consent}"
        );
        let hardened = build_hardened_gate_script(
            "/tmp/d",
            "sudo /b",
            None,
            &hardened_remote_args("--allow '/var/log/**'", None, false),
            "'claude'",
            true,
        );
        assert_eq!(
            hardened.matches("--allow-user-writable-engine").count(),
            1,
            "waived hardened script must carry the token once:\n{hardened}"
        );
    }

    // WO-141@v1: a launch profile's protect entries must come out of the plan
    // as written and resolve through the policy section's own methods, so
    // `~` expands and the wildcard entries are split off instead of being
    // stat'ed literally. The starter profile is the shipped front door.
    #[test]
    fn launch_plan_protect_resolves_like_a_policy_protected_section() {
        let policy = Policy::default_profile();
        let plan = resolve_launch_plan("agent", &policy).unwrap();
        assert_eq!(
            plan.protect, policy.agents["agent"].protect,
            "the plan must carry the profile's protect entries as written"
        );
        let wrapped = Policy {
            protected: Protected {
                prompt: plan.protect.clone(),
            },
            ..Policy::default()
        };
        // WO-145@v2: over the host home set, each `~/` entry per home.
        let homes = vec!["/home/launcher".to_string(), "/root".to_string()];
        let concrete = wrapped.concrete_protected_paths(&homes).unwrap();
        let globs = wrapped.protected_globs(&homes).unwrap();
        assert_eq!(
            concrete,
            vec![
                "/home/launcher/.ssh".to_string(),
                "/root/.ssh".to_string(),
                "/home/launcher/.aws".to_string(),
                "/root/.aws".to_string(),
                "/home/launcher/.config/gcloud".to_string(),
                "/root/.config/gcloud".to_string(),
            ],
            "concrete entries must be expanded under every home and wildcard-free"
        );
        assert_eq!(
            globs,
            vec![
                "**/.env".to_string(),
                "/home/launcher/dev/**/secrets/**".to_string(),
                "/root/dev/**/secrets/**".to_string(),
            ],
            "wildcard entries must be split off for decision-time matching"
        );
    }

    // WO-49@v1: preserve the absence of a credential drop without worker flags.
    #[test]
    fn resolve_worker_creds_none_is_none() {
        assert!(resolve_worker_creds(None, None).unwrap().is_none());
    }

    // WO-49@v1: refuse an explicit worker identity that remains root.
    #[test]
    fn resolve_worker_creds_rejects_uid_zero() {
        assert!(resolve_worker_creds(Some(0), None).is_err());
    }

    // WO-49@v1: refuse an incomplete worker identity containing only a gid.
    #[test]
    fn resolve_worker_creds_rejects_gid_without_uid() {
        assert!(resolve_worker_creds(None, Some(1000)).is_err());
    }

    // WO-281@v2: keep the worker environment parser limited to valid session assignments.
    #[test]
    fn parse_worker_env_rejects_unsupported_or_malformed_assignments() {
        // WO-281@v2: reject an identity override, an unknown name, and a missing equals sign.
        for assignment in ["HOME=/evil", "UNKNOWN=value", "XDG_RUNTIME_DIR"] {
            assert!(
                parse_worker_env(assignment).is_err(),
                "accepted invalid worker environment assignment {assignment:?}"
            );
        }
    }

    // WO-281@v2: verify watch routes its parsed session assignment to the worker options.
    #[test]
    fn watch_accepts_worker_env() {
        // WO-281@v2: parse a watched command with an explicit runtime directory.
        let cli = Cli::try_parse_from([
            "bulwark",
            "watch",
            "--worker-env",
            "XDG_RUNTIME_DIR=/run/user/1000",
            "--",
            "true",
        ])
        .unwrap();
        // WO-281@v2: check the actual worker options on the Watch variant.
        let Cmd::Watch { worker_env, .. } = cli.cmd else {
            panic!("expected watch command");
        };
        assert_eq!(
            worker_env.overrides,
            [("XDG_RUNTIME_DIR".to_owned(), "/run/user/1000".to_owned())]
        );
    }

    // WO-281@v2: verify named launches accept and preserve a session override.
    #[test]
    fn launch_accepts_worker_env() {
        // WO-281@v2: use a bus address with an equals sign in the value.
        let cli = Cli::try_parse_from([
            "bulwark",
            "launch",
            "agent",
            "--worker-env=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
        ])
        .unwrap();
        // WO-281@v2: check the actual worker options on the Launch variant.
        let Cmd::Launch { worker_env, .. } = cli.cmd else {
            panic!("expected launch command");
        };
        assert_eq!(
            worker_env.overrides,
            [(
                "DBUS_SESSION_BUS_ADDRESS".to_owned(),
                "unix:path=/run/user/1000/bus".to_owned()
            )]
        );
    }

    // WO-224@v1: verify passwd and anonymous worker environments without a UID drop.
    // WO-224: exercise argv overrides and scrub inherited session values without NSS or root.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn worker_environment_uses_passwd_or_anonymous_identity_and_only_explicit_sessions() {
        use std::collections::BTreeMap;

        // WO-224@v1: model a sudo supervisor with root identity and stale session endpoints.
        // WO-224: include PATH so the test checks that unrelated variables survive.
        let inherited = [
            ("HOME", "/root"),
            ("USER", "root"),
            ("LOGNAME", "root"),
            ("XDG_RUNTIME_DIR", "/run/user/0"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/0/bus"),
            ("PATH", "/usr/bin"),
        ]
        .map(|(key, value)| (OsString::from(key), OsString::from(value)));
        // WO-224@v1: a passwd entry takes precedence over the launcher and anonymous home.
        // WO-224: inject a lookup that checks which UID the environment is built for.
        let passwd_env = build_worker_environment(
            1000,
            inherited.clone(),
            &WorkerEnvArgs { overrides: vec![] },
            |uid| {
                assert_eq!(uid, 1000);
                Ok(Some(WorkerIdentity {
                    home: "/home/alice".into(),
                    name: "alice".into(),
                }))
            },
            || panic!("a named worker does not need a run directory"),
        )
        .unwrap();
        assert_eq!(
            passwd_env,
            BTreeMap::from(
                [
                    ("HOME", "/home/alice"),
                    ("USER", "alice"),
                    ("LOGNAME", "alice"),
                    ("PATH", "/usr/bin"),
                ]
                .map(|(key, value)| (key.into(), value.into()))
            )
        );

        // WO-224@v1: verify that explicit values come from the parsed run command.
        // WO-224: include an address containing an equals sign to test its preservation.
        let cli = Cli::try_parse_from([
            "bulwark",
            "run",
            "--worker-env",
            "XDG_RUNTIME_DIR=/run/user/1000",
            "--worker-env=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
            "--",
            "true",
        ])
        .unwrap();
        // WO-224@v1: use the actual CLI output as the environment builder input.
        // WO-224: verify parsing and environment selection together without spawning a gate.
        let Cmd::Run { worker_env, .. } = cli.cmd else {
            panic!("expected run command");
        };
        // WO-224@v1: a missing passwd entry uses the run directory and synthetic name.
        // WO-224: assert explicit session values replace the inherited values.
        let anonymous_env = build_worker_environment(
            60000,
            inherited,
            &worker_env,
            |_| Ok(None),
            || Ok("/tmp/worker-run".into()),
        )
        .unwrap();
        assert_eq!(
            anonymous_env,
            BTreeMap::from(
                [
                    ("HOME", "/tmp/worker-run"),
                    ("USER", "bulwark-worker"),
                    ("LOGNAME", "bulwark-worker"),
                    ("PATH", "/usr/bin"),
                    ("XDG_RUNTIME_DIR", "/run/user/1000"),
                    ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
                ]
                .map(|(key, value)| (key.into(), value.into()))
            )
        );
        assert!(prepare_worker(None, &worker_env, None).unwrap().is_none());
    }

    // WO-281@v2: check which HOME reaches the anonymous worker's prepared exec environment.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn anonymous_remote_worker_home_uses_absolute_prompt_parent_or_cwd() {
        // WO-281@v2: isolate the fallback from tests that change the process working directory.
        if std::env::var_os("BULWARK_TEST_REMOTE_HOME_CHILD").is_none() {
            // WO-281@v2: re-exec only this test with a known working directory.
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::anonymous_remote_worker_home_uses_absolute_prompt_parent_or_cwd",
                ])
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .env("BULWARK_TEST_REMOTE_HOME_CHILD", "1")
                .output()
                .expect("spawn isolated worker HOME test");
            // WO-281@v2: confirm the child ran the requested test and retain its diagnostics.
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed;"),
                "isolated worker HOME test failed ({})\n{stdout}\n{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }

        // WO-281@v2: find a UID without a passwd entry in the remote dispatch range.
        let uid = (60000..65000)
            .find(|&uid| passwd_worker_identity(uid).unwrap().is_none())
            .expect("unused UID in the anonymous worker range");
        // WO-281@v2: use the existing working directory as the expected fallback.
        let cwd = std::env::current_dir().unwrap();
        // WO-281@v2: cover an absolute dispatch directory, a relative one, and an absent lane.
        for (prompt_out, expected_home) in [
            (
                Some("/tmp/bulwark-remote-42/prompts"),
                Path::new("/tmp/bulwark-remote-42"),
            ),
            (Some("bulwark-remote-42/prompts"), cwd.as_path()),
            (None, cwd.as_path()),
        ] {
            // WO-281@v2: model how cmd_run selects an absolute parent for a remote prompt path.
            let remote_run_dir = prompt_out
                .map(Path::new)
                .and_then(Path::parent)
                .filter(|dir| dir.is_absolute());
            // WO-281@v2: prepare the anonymous worker without spawning it or dropping credentials.
            let worker = prepare_worker(
                Some(gate::WorkerCreds { uid, gid: uid }),
                &WorkerEnvArgs { overrides: vec![] },
                remote_run_dir,
            )
            .unwrap()
            .expect("prepared worker");
            // WO-281@v2: read the exact HOME bytes prepared for exec.
            let home = worker
                ._entries
                .iter()
                .find_map(|entry| entry.as_bytes().strip_prefix(b"HOME="));
            assert_eq!(
                home,
                Some(expected_home.as_os_str().as_encoded_bytes()),
                "unexpected HOME for prompt lane {prompt_out:?}"
            );
        }
    }

    // WO-145@v2: the home-ownership predicate drives the refuse/pass call;
    // the anonymous-worker exemption is the passwd lookup.
    // WO-145@v2: prove target-uid ownership controls host-home eligibility.
    #[test]
    fn homes_owned_by_uid_distinguishes_owner() {
        use std::os::unix::fs::MetadataExt;
        let dir = test_scratch_dir("g1-own");
        let owner = std::fs::metadata(&dir).unwrap().uid();
        let other = if owner != 0 { 0 } else { 65534 };
        let homes = vec![dir.to_string_lossy().into_owned()];
        assert!(!homes_owned_by_uid(&homes, owner).is_empty());
        assert!(homes_owned_by_uid(&homes, other).is_empty());
        assert!(homes_owned_by_uid(&[], owner).is_empty());
    }

    // WO-145@v2: prove expanded-home stat failures explain the safe alternative.
    #[test]
    fn g3_message_names_the_home_and_suggests_absolute_protect() {
        let e = std::io::Error::from_raw_os_error(libc::EACCES);
        let msg = describe_g3_stat_error("/home/bob/.ssh", "/home/bob", true, &e);
        assert!(msg.contains("expanded from home /home/bob"), "{msg}");
        assert!(
            msg.contains("that home belongs to a different user"),
            "{msg}"
        );
        assert!(msg.contains("absolute --protect"), "{msg}");
        assert!(msg.contains("nothing was run"), "{msg}");
        let msg2 = describe_g3_stat_error("/home/bob/.ssh", "/home/bob", false, &e);
        assert!(
            !msg2.contains("that home belongs to a different user"),
            "{msg2}"
        );
    }

    // WO-159@v1: keep non-Linux allow-list setup silent about Linux mount sources.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_allowlist_mount_probe_emits_no_proc_warning() {
        const CHILD: &str = "BULWARK_TEST_MOUNT_WARNING_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let _ = real_mount_points();
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("tests::non_linux_allowlist_mount_probe_emits_no_proc_warning")
            .arg("--nocapture")
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "child test failed: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("cannot read /proc/mounts"),
            "non-Linux allow-list setup emitted a Linux-only warning: {stderr}"
        );
    }

    // WO-159@v1: prove non-Linux allow-list setup never invokes the Linux reader.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_mount_plan_does_not_read_linux_source() {
        let plan = mount_mark_plan_with_reader(|| panic!("Linux mount reader was called"));
        assert_eq!(plan.paths, vec![PathBuf::from("/")]);
        assert!(plan.warning.is_none());
    }

    // WO-159@v1: preserve the Linux warning and safe root fallback on read errors.
    #[test]
    fn unreadable_mount_source_warns_and_falls_back_to_root() {
        let plan = mount_mark_plan_from_read(Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "fixture refused",
        )));
        assert_eq!(plan.paths, vec![PathBuf::from("/")]);
        assert!(plan
            .warning
            .as_deref()
            .unwrap()
            .contains("cannot read /proc/mounts"));
    }

    // WO-159@v1: preserve every parsed real mount, including escaped spaces.
    #[test]
    fn parsed_mount_source_yields_every_real_mount() {
        let raw =
            "root / ext4 rw 0 0\ntmp /tmp tmpfs rw 0 0\nshare /mnt/team\\040data nfs rw 0 0\n";
        let plan = mount_mark_plan_from_read(Ok(raw.to_string()));
        assert_eq!(
            plan.paths,
            vec![
                PathBuf::from("/"),
                PathBuf::from("/tmp"),
                PathBuf::from("/mnt/team data"),
            ]
        );
        assert!(plan.warning.is_none());
    }

    // WO-164@v2: doctor marks the checks enforcement depends on as required, on both platforms.
    // WO-24@v1: on macOS the required set includes the ES edge and its entitlement.
    #[test]
    fn doctor_always_reports_the_required_checks() {
        let checks = run_doctor_checks();
        let required: Vec<&str> = checks
            .iter()
            .filter(|c| c.required)
            .map(|c| c.name)
            .collect();
        if cfg!(target_os = "macos") {
            assert!(required.contains(&"os-macos"), "must check the OS");
            assert!(required.contains(&"root"), "must check privilege");
            assert!(required.contains(&"es-edge"), "must check the ES edge path");
            assert!(
                required.contains(&"es-edge-entitlement"),
                "must check the ES entitlement"
            );
            assert!(checks
                .iter()
                .any(|c| c.name == "full-disk-access" && !c.required));
        } else {
            assert!(required.contains(&"os-linux"), "must check the OS");
            assert!(required.contains(&"root-or-cap"), "must check privilege");
            assert!(checks.iter().any(|c| c.name == "kernel" && !c.required));
            assert!(checks.iter().any(|c| c.name == "landlock" && !c.required));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    // WO-334@v1: non-root creation and reaping failures must put sudo before other advice.
    fn doctor_cgroup_failure_without_root_points_to_sudo_first() {
        for result in [None, Some(false)] {
            // WO-334@v1: exercise an unprivileged UID independently of the test runner's UID.
            let detail = doctor_cgroup_detail(1000, result);
            assert!(detail.starts_with("Run with sudo."), "{detail}");
            assert!(!detail.contains("container"), "{detail}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    // WO-334@v1: explain which kernel controls are missing when a root scope cannot be reaped.
    fn doctor_cgroup_not_reapable_explains_kernel_requirement() {
        // WO-334@v1: synthesize a created scope without kill or freeze support.
        let detail = doctor_cgroup_detail(0, Some(false));
        assert!(
            detail.contains("neither cgroup.kill nor cgroup.freeze"),
            "{detail}"
        );
        assert!(detail.contains("default run refuses to start"), "{detail}");
        assert!(detail.contains("newer Linux kernel"), "{detail}");
        assert!(detail.contains("--hardened"), "{detail}");
        assert!(!detail.contains("sudo"), "{detail}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    // WO-334@v1: report the precise watcher open failure and the two required files.
    fn doctor_cgroup_unreadable_files_explain_watcher_requirement() {
        // WO-334@v1: exercise each file's independent open failure.
        for file in ["cgroup.procs", "cgroup.events"] {
            // WO-334@v1: simulate a kernel error while opening either control file.
            let cause = anyhow::anyhow!("cannot open {file} for reading: Permission denied");
            // WO-334@v1: verify the operator sees both the failed file and the remedy.
            let detail = doctor_cgroup_readers_failure(&cause);
            assert!(detail.contains(&format!("cannot open {file}")), "{detail}");
            assert!(detail.contains("Permission denied"), "{detail}");
            assert!(detail.contains("readable cgroup.procs and cgroup.events"));
            assert!(detail.contains("--hardened"));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    // WO-334@v1: require OOM failures to identify the control, capability, and remedy.
    fn doctor_oom_failure_explains_capability_requirement() {
        // WO-334@v1: verify the live write failure reports the operation and its cause.
        let check = doctor_oom_check(Err(anyhow::anyhow!(
            "write the gate adjustment: Permission denied"
        )));
        assert!(check.required);
        assert!(!check.ok);
        assert!(check.detail.contains("/proc/self/oom_score_adj"));
        assert!(check
            .detail
            .contains("write the gate adjustment: Permission denied"));
        assert!(check.detail.contains("Run with CAP_SYS_RESOURCE"));
        assert!(check.detail.contains("--hardened"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux root with fanotify"]
    // WO-334@v1: require another process's read to complete while the permission mark is active.
    fn doctor_active_mark_does_not_hold_parallel_open() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        assert_eq!(unsafe { libc::geteuid() }, 0, "requires root");
        // WO-334: place the probe and the unrelated reader's file on the same filesystem.
        let scratch = test_scratch_dir("doctor-mark");
        // WO-334: give the parallel reader a real file to open while the mark is held.
        let neighbor = scratch.join("neighbor");
        std::fs::write(&neighbor, b"neighbor contents\n").unwrap();
        // WO-334: start the reader before opening the fanotify group so it cannot inherit the fd.
        let mut child = Command::new("/bin/sh")
            .args(["-c", "read -r ready && exec /bin/cat \"$1\"", "reader"])
            .arg(neighbor)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // WO-334: hold the reader at its stdin until the permission mark is active.
        let mut start = child.stdin.take().unwrap();
        // WO-334: deliberately retain the live mark until after the reader's deadline.
        let probe = open_doctor_fanotify_probe(&scratch).unwrap();
        // WO-334: observe completion before releasing the mark.
        let (send, recv) = std::sync::mpsc::channel();
        // WO-334: wait off the test thread so it can always close the mark on timeout.
        let reader = std::thread::spawn(move || send.send(child.wait_with_output()).unwrap());
        start.write_all(b"ready\n").unwrap();
        // WO-334: keep a regression from leaving the reader waiting after the assertion.
        let result = recv.recv_timeout(Duration::from_secs(5));
        drop(probe);
        reader.join().unwrap();
        assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 1);
        std::fs::remove_dir_all(&scratch).unwrap();
        // WO-334: an open stalled by the probe fails here even if it resumes on close.
        let output = result
            .expect("neighbor open stalled while probe mark was active")
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"neighbor contents\n");
    }

    // WO-27@v1: prove named launch profiles resolve their command and policy.
    #[test]
    fn launch_resolves_configured_agent_profile() {
        let policy = Policy::default_profile();
        let plan = resolve_launch_plan("claude", &policy).unwrap();
        assert_eq!(plan.command, vec!["claude".to_string()]);
        assert!(plan.protect.iter().any(|p| p == Path::new("~/.ssh")));
        // WO-198@v1: starter carve-outs name a location (`**/`), not a bare file name.
        assert!(plan.allow.iter().any(|p| p == "**/Cargo.toml"));
        assert!(plan.audit);
        assert!(!plan.deny_all);
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert_eq!(plan.consent, ConsentMode::Socket);
        } else {
            assert_eq!(plan.consent, ConsentMode::Static);
        }
    }

    // WO-27@v1: give unknown launch profiles an initialization path.
    #[test]
    fn launch_refuses_unknown_agent_with_init_hint() {
        let policy = Policy::default_profile();
        let err = resolve_launch_plan("random-agent", &policy).unwrap_err();
        assert!(err.to_string().contains(
            "no agent configured for random-agent; run: bulwark launch --init random-agent"
        ));
    }

    // WO-27@v1: refuse launch profiles that define no enforcement boundary.
    #[test]
    fn launch_refuses_profile_without_policy_boundary() {
        let mut policy = Policy::default_profile();
        let mut empty = policy.agents.get("claude").unwrap().clone();
        empty.protect.clear();
        empty.allow.clear();
        policy.agents.insert("empty".to_string(), empty);
        let err = resolve_launch_plan("empty", &policy).unwrap_err();
        assert!(err
            .to_string()
            .contains("agent empty has neither protect nor allow policy configured"));
    }

    // WO-182@v1: only a FIFO owned by the pinned run directory's owner is valid.
    #[test]
    fn remote_lane_metadata_requires_fifo_owned_by_run_dir() {
        let fifo_mode = libc::S_IFIFO | 0o600;
        validate_remote_lane_metadata(fifo_mode, 1000, 1000, "prompt").unwrap();

        let wrong_type = validate_remote_lane_metadata(libc::S_IFREG | 0o600, 1000, 1000, "prompt")
            .unwrap_err()
            .to_string();
        assert!(wrong_type.contains("prompt lane is not a FIFO"));

        let wrong_owner = validate_remote_lane_metadata(fifo_mode, 1001, 1000, "verdict")
            .unwrap_err()
            .to_string();
        assert!(wrong_owner.contains("verdict lane owner uid 1001 does not match 1000"));
    }

    // WO-232@v2: cover sudo and explicit owners, public lanes, unresolved root, and opt-out.
    #[test]
    fn remote_lane_access_checks_mode_and_worker_identity() {
        // WO-232@v2: keep the two same-owner scenarios explicit even though their final UIDs agree.
        let cases = [
            (
                "sudo default owner",
                0o600,
                Some(1000),
                false,
                Some("resolved worker uid 1000"),
            ),
            (
                "explicit owner",
                0o600,
                Some(1000),
                false,
                Some("resolved worker uid 1000"),
            ),
            (
                "world-accessible",
                0o666,
                Some(1001),
                false,
                Some("group or other"),
            ),
            (
                "allow-root on public lane",
                0o666,
                None,
                true,
                Some("group or other"),
            ),
            ("allow-root on private lane", 0o600, None, true, None),
            (
                "unresolved worker",
                0o600,
                None,
                false,
                Some("requires a non-root worker"),
            ),
            (
                "root UID",
                0o600,
                Some(0),
                false,
                Some("requires a non-root worker"),
            ),
            ("owner opt-out", 0o600, Some(1000), true, None),
            (
                "private lane and distinct worker",
                0o600,
                Some(1001),
                false,
                None,
            ),
        ];
        // WO-232@v2: require the expected reason for every refusal in the matrix.
        for (case, mode, worker_uid, allow_root, reason) in cases {
            // WO-232@v2: feed the policy the full FIFO mode, as fstat does.
            let result =
                validate_remote_lane_access(libc::S_IFIFO | mode, 1000, worker_uid, allow_root);
            if let Some(reason) = reason {
                assert!(result.unwrap_err().to_string().contains(reason), "{case}");
            } else {
                assert!(result.is_ok(), "{case}: {result:?}");
            }
        }
    }

    // WO-232@v2: test all group and other bits individually, including execute.
    #[test]
    fn remote_lane_access_refuses_each_group_and_other_bit() {
        // WO-232@v2: demonstrate the full mask is enforced even under the owner opt-out.
        for bit in [0o040, 0o020, 0o010, 0o004, 0o002, 0o001] {
            assert!(
                validate_remote_lane_access(libc::S_IFIFO | 0o600 | bit, 1000, None, true)
                    .unwrap_err()
                    .to_string()
                    .contains("group or other")
            );
        }
    }

    // WO-182@v1: a missing verdict FIFO must fail without redirection creating it.
    #[test]
    fn remote_lane_verdict_writer_refuses_a_missing_lane_without_creating_it() {
        let dir = test_scratch_dir("remote-missing-lane");
        // WO-348@v1: only a private directory passes the check, so set the mode under any umask.
        let private = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&dir, private).unwrap();
        let lane = dir.join("verdicts");
        let command = build_remote_verdict_writer(lane.to_str().unwrap(), 1, "0");
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(command)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(74));
        assert!(!lane.exists(), "the verdict writer created a missing lane");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("remote FIFO did not appear"),
            "missing-lane error was not reported: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    // WO-182@v1: prove the real remote writer delivers through an existing FIFO.
    #[cfg(target_os = "linux")]
    #[test]
    fn remote_lane_verdict_writer_delivers_a_line_to_an_existing_fifo() {
        use std::io::{Read, Write};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;

        // WO-182@v1: bound both FIFO delivery and writer exit without fixed sleeps.
        const REMOTE_VERDICT_DELIVERY_BOUND: Duration = Duration::from_secs(2);

        let dir = test_scratch_dir("remote-existing-lane");
        // WO-348@v1: only a private directory passes the check, so set the mode under any umask.
        let private = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&dir, private).unwrap();
        let lane = dir.join("verdicts");
        let lane_c = std::ffi::CString::new(lane.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(lane_c.as_ptr(), 0o600) }, 0);

        let mut reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&lane)
            .unwrap();
        let command = build_remote_verdict_writer(lane.to_str().unwrap(), 1, "0");
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(command)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let payload = b"allow-session 5:12:1000:42:3\n";
        child.stdin.take().unwrap().write_all(payload).unwrap();

        let deadline = std::time::Instant::now() + REMOTE_VERDICT_DELIVERY_BOUND;
        let mut received = Vec::new();
        let mut child_exited = false;
        loop {
            let mut chunk = [0_u8; 128];
            let fifo_closed = match reader.read(&mut chunk) {
                Ok(0) => true,
                Ok(n) => {
                    received.extend_from_slice(&chunk[..n]);
                    false
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => false,
                Err(err) => panic!("cannot read verdict FIFO: {err}"),
            };

            if !child_exited {
                child_exited = child.try_wait().unwrap().is_some();
            }
            if fifo_closed && child_exited {
                // WO-182@v1: drain bytes queued between stale EOF and writer exit.
                loop {
                    let mut trailing = [0_u8; 128];
                    match reader.read(&mut trailing) {
                        Ok(0) => break,
                        Ok(n) => received.extend_from_slice(&trailing[..n]),
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(err) => panic!("cannot drain verdict FIFO: {err}"),
                    }
                }
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("remote verdict writer did not exit before the deadline");
            }
            std::thread::yield_now();
        }

        let status = child.wait().unwrap();
        let mut writer_stderr = Vec::new();
        stderr.read_to_end(&mut writer_stderr).unwrap();
        assert_eq!(received, payload);
        assert!(status.success(), "writer exited with {status}");
        assert!(
            writer_stderr.is_empty(),
            "writer stderr was not empty: {}",
            String::from_utf8_lossy(&writer_stderr)
        );
        drop(reader);
        let _ = std::fs::remove_dir_all(dir);
    }

    // WO-192@v1: a failed lane reopen must not terminate the POSIX cleanup trap.
    #[cfg(target_os = "linux")]
    #[test]
    fn remote_cleanup_survives_a_lane_that_cannot_be_opened() {
        use std::io::Read;
        use std::os::unix::ffi::OsStrExt;

        // WO-192@v1: bound the real generated cleanup without fixed sleeps.
        const REMOTE_CLEANUP_BOUND: Duration = Duration::from_secs(2);

        if unsafe { libc::geteuid() } == 0 {
            eprintln!("remote cleanup EACCES proof requires a non-root uid");
            return;
        }

        let run_dir = test_scratch_dir("remote-cleanup-unopenable-lane");
        // WO-348@v1: cleanup removes only a private directory, so set the mode under any umask.
        let private = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&run_dir, private).unwrap();
        let prompt_lane = run_dir.join("prompts");
        let verdict_lane = run_dir.join("verdicts");
        for lane in [&prompt_lane, &verdict_lane] {
            let lane_c = std::ffi::CString::new(lane.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(lane_c.as_ptr(), 0o000) }, 0);
        }

        let script = build_gate_script(
            run_dir.to_str().unwrap(),
            prompt_lane.to_str().unwrap(),
            verdict_lane.to_str().unwrap(),
            "sudo /usr/local/bin/bulwark",
            None,
            None,
            "fixture.invalid",
            "--protect '/etc/shadow'",
            None,
            None,
            "'/bin/true'",
            false,
            // WO-317: keep this fixture focused on the existing script behavior.
            None,
        );
        // WO-348@v1: start at the removal, which stands before the cleanup that calls it.
        let cleanup_start = script
            .find("remove_private_dirs() {")
            .expect("cleanup definition");
        let trap_line = "trap cleanup EXIT INT TERM HUP";
        let trap_end = script[cleanup_start..]
            .find(trap_line)
            .map(|offset| cleanup_start + offset + trap_line.len())
            .expect("cleanup trap");
        // WO-348@v1: the removal needs this test, which the script defines before everything else.
        let cleanup_probe = format!(
            "set -e\n{}\n{}\nexit 7\n",
            deploy::PRIVATE_DIR,
            &script[cleanup_start..trap_end]
        );

        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", &cleanup_probe])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn cleanup probe");
        let mut stderr = child.stderr.take().expect("piped cleanup stderr");
        let deadline = std::time::Instant::now() + REMOTE_CLEANUP_BOUND;
        let status = loop {
            match child.try_wait().expect("poll cleanup probe") {
                Some(status) => break status,
                None if std::time::Instant::now() < deadline => std::thread::yield_now(),
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("remote cleanup did not exit before the deadline");
                }
            }
        };
        let mut cleanup_stderr = Vec::new();
        stderr
            .read_to_end(&mut cleanup_stderr)
            .expect("read cleanup stderr");
        let run_dir_survived = run_dir.exists();
        if run_dir_survived {
            let _ = std::fs::remove_dir_all(&run_dir);
        }
        let cleanup_stderr = String::from_utf8_lossy(&cleanup_stderr);

        assert_eq!(status.code(), Some(7), "cleanup stderr: {cleanup_stderr}");
        assert!(!run_dir_survived, "cleanup left the remote run directory");
        assert!(!cleanup_stderr.contains("cannot create"));
        assert!(!cleanup_stderr.contains("Permission denied"));
    }

    // WO-182@v1: distinguish missing lanes from ordinary control teardown.
    // WO-333@v1: reap command doubles before polling to make already-reported results deterministic.
    #[test]
    fn remote_control_exit_preserves_observed_gate_result() {
        let exited = |code: &str| {
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", &format!("exit {code}")])
                .spawn()
                .unwrap();
            child.wait().unwrap();
            child
        };
        let mut failures = Vec::new();
        for (gate, prompt, verdict, expected) in [
            ("0", "0", "141", Some(0)),
            ("23", "1", "0", Some(23)),
            ("255", "255", "255", Some(255)),
            ("0", "141", "74", None),
            ("23", "74", "141", None),
        ] {
            let result = wait_remote_gate_and_controls(
                &mut exited(gate),
                &mut exited(prompt),
                &mut exited(verdict),
            );
            let matched = match expected {
                Some(code) => matches!(&result, Ok(Some(status)) if status.code() == Some(code)),
                None => {
                    matches!(&result, Err(error) if error.to_string().contains("exit status: 74"))
                }
            };
            if !matched {
                failures.push(format!(
                    "gate {gate}, prompt {prompt}, verdict {verdict}: {result:?}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    // WO-348@v1: a refused lane never ends in success, and a gate that failed too keeps its code.
    #[test]
    fn remote_lane_refusal_is_a_lane_failure() {
        // WO-348@v1: each session has ended before the launcher polls, so every run sees the same.
        let exited = |code: i32| {
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", &format!("exit {code}")])
                .spawn()
                .unwrap();
            child.wait().unwrap();
            child
        };
        for (gate, prompt, verdict, expected) in [
            (0, 73, 0, None),
            (0, 0, 73, None),
            (0, 73, 73, None),
            (23, 73, 73, Some(23)),
            (73, 73, 73, Some(73)),
        ] {
            let result = wait_remote_gate_and_controls(
                &mut exited(gate),
                &mut exited(prompt),
                &mut exited(verdict),
            );
            let case = format!("gate {gate}, prompt {prompt}, verdict {verdict}: {result:?}");
            match expected {
                Some(code) => assert_eq!(result.unwrap().unwrap().code(), Some(code), "{case}"),
                None => {
                    let error = result.expect_err(&case).to_string();
                    assert!(error.contains("lane closed before the gate"), "{case}");
                    assert!(error.contains("exit status: 73"), "{case}");
                }
            }
        }
    }

    // WO-209@v1: the keepalive line must stay opaque to the existing verdict
    // parser so old engines skip it and the consent message format is unchanged.
    #[test]
    fn keepalive_line_is_not_a_verdict() {
        assert!(remote::parse_verdict_reply(REMOTE_KEEPALIVE_LINE).is_none());
    }

    // WO-209@v1: the liveness env rides the existing sudo env identity prefix on
    // worker dispatches only; the no-worker script stays byte-identical.
    #[test]
    fn gate_script_arms_verdict_keepalive_only_for_worker_dispatch() {
        let with = build_gate_script(
            "/tmp/d",
            "/tmp/d/p",
            "/tmp/d/v",
            "sudo /usr/local/bin/bulwark",
            None,
            None,
            "nullbot@host",
            "--protect '/etc/shadow'",
            None,
            Some(1000),
            "'agent'",
            false,
            // WO-317: keep this fixture focused on the existing script behavior.
            None,
        );
        assert!(
            with.contains(&format!(
                "LOGNAME=bulwark-worker {VERDICT_KEEPALIVE_ENV}={REMOTE_VERDICT_KEEPALIVE_SECS} "
            )),
            "worker dispatch must arm the verdict-lane liveness drain:\n{with}"
        );
        let without = build_gate_script(
            "/tmp/d",
            "/tmp/d/p",
            "/tmp/d/v",
            "sudo /usr/local/bin/bulwark",
            None,
            None,
            "nullbot@host",
            "--protect '/etc/shadow'",
            None,
            None,
            "'agent'",
            false,
            // WO-317: keep this fixture focused on the existing script behavior.
            None,
        );
        assert!(
            !without.contains(VERDICT_KEEPALIVE_ENV),
            "no worker dispatch => no liveness env in the script:\n{without}"
        );
    }

    // WO-209@v1: pin the client-side keepalive values every ssh session carries.
    #[test]
    fn ssh_session_options_pin_the_keepalive_bound() {
        let opts = ssh_session_options();
        assert!(opts.contains(&"ServerAliveInterval=5".to_string()));
        assert!(opts.contains(&"ServerAliveCountMax=3".to_string()));
        assert!(opts.contains(&"StrictHostKeyChecking=accept-new".to_string()));
    }

    // WO-209@v1: three missed heartbeats must fit inside the liveness window.
    #[test]
    fn keepalive_interval_fits_the_liveness_window() {
        assert!(REMOTE_KEEPALIVE_INTERVAL.as_secs() > 0);
        assert!(REMOTE_KEEPALIVE_INTERVAL.as_secs() * 3 <= REMOTE_VERDICT_KEEPALIVE_SECS);
    }

    // WO-209@v1: the activity reader stamps every consumed line, including the
    // comment-shaped keepalive the intake parser skips.
    // WO-209: check that the stamp comes from probe issue time, never receipt time.
    #[test]
    fn verdict_activity_reader_stamps_echoed_probe_issue_times() {
        use std::io::BufRead;
        // WO-209: emulate a gate that already issued a newer probe.
        let heartbeat = Arc::new(RemoteHeartbeat {
            start: Instant::now(),
            issued: AtomicU64::new(9000),
            confirmed: AtomicU64::new(0),
        });
        // WO-209: include a delayed echo, a replay, an unissued timestamp and ordinary traffic.
        let mut reader = VerdictActivityReader {
            inner: std::io::Cursor::new(
                b"# bulwark-keepalive 5000\n# bulwark-keepalive 4000\n# bulwark-keepalive 9999\nnot a probe\n",
            ),
            heartbeat: Some(Arc::clone(&heartbeat)),
        };
        // WO-209: prove the wrapped reader still passes the full line downstream.
        let mut line = String::new();
        reader.read_line(&mut line).expect("read keepalive line");
        assert_eq!(line, "# bulwark-keepalive 5000\n");
        assert_eq!(
            heartbeat.confirmed.load(Ordering::SeqCst),
            5000,
            "confirmed liveness must use the original issue time"
        );
        // WO-209: subsequent lane traffic cannot renew the deadline with stale or future stamps.
        for _ in 0..3 {
            line.clear();
            reader
                .read_line(&mut line)
                .expect("read next verdict lane line");
            assert_eq!(heartbeat.confirmed.load(Ordering::SeqCst), 5000);
        }
    }

    // WO-209: expiry counts from the newest confirmed probe's issue time, never
    // wraps when the confirmation is sampled ahead of the clock, and probes follow
    // the interval.
    #[test]
    fn liveness_step_expires_from_the_confirmed_issue_time() {
        let window = Duration::from_secs(REMOTE_VERDICT_KEEPALIVE_SECS);
        // WO-209: the first probe goes out at once, stamped zero.
        assert_eq!(
            liveness_step(Duration::ZERO, Duration::ZERO, Duration::ZERO, window),
            LivenessStep::Probe {
                stamp: 0,
                next: REMOTE_KEEPALIVE_INTERVAL
            }
        );
        // WO-209: a confirmation newer than the sampled clock saturates to zero age.
        assert_eq!(
            liveness_step(
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(5),
                window
            ),
            LivenessStep::Wait
        );
        // WO-209: a due probe carries the gate's own millisecond clock.
        let elapsed = Duration::from_millis(7_250);
        assert_eq!(
            liveness_step(
                elapsed,
                Duration::from_secs(5),
                Duration::from_secs(5),
                window
            ),
            LivenessStep::Probe {
                stamp: 7_250,
                next: elapsed + REMOTE_KEEPALIVE_INTERVAL
            }
        );
        // WO-209: one millisecond inside the window nothing is due; at the window, drain.
        assert_eq!(
            liveness_step(
                Duration::from_millis(19_999),
                Duration::from_secs(5),
                Duration::from_secs(25),
                window
            ),
            LivenessStep::Wait
        );
        assert_eq!(
            liveness_step(
                Duration::from_secs(20),
                Duration::from_secs(5),
                Duration::from_secs(25),
                window
            ),
            LivenessStep::Expire
        );
        // WO-209: expiry wins over a probe that is also due.
        assert_eq!(
            liveness_step(
                Duration::from_secs(20),
                Duration::from_secs(5),
                Duration::ZERO,
                window
            ),
            LivenessStep::Expire
        );
    }

    // WO-209: a parked probe goes out between records, never inside one, even when
    // the FIFO accepts a record in several partial writes.
    #[test]
    fn probe_first_sink_writes_parked_probes_only_between_records() {
        use std::io::Write;
        // WO-209: a sink that accepts at most four bytes per write call.
        struct Trickle(Vec<u8>);
        // WO-209: accept the record in pieces.
        impl Write for Trickle {
            // WO-209: take at most four bytes.
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let n = buf.len().min(4);
                self.0.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            // WO-209: nothing is buffered here.
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let parked = Arc::new(AtomicU64::new(NO_PARKED_PROBE));
        let mut sink = ProbeFirstSink {
            inner: Trickle(Vec::new()),
            parked: Arc::clone(&parked),
            at_record_start: true,
        };
        let record = b"CONSENT\thost=h\tgrant=1:2:3:4:5\tpath=/p\tancestry=a\n";
        // WO-209: park a probe after the record's first partial write.
        let first = sink.write(record).expect("first partial write");
        assert!(first < record.len(), "the record must span several writes");
        parked.store(7_000, Ordering::SeqCst);
        sink.write_all(&record[first..])
            .expect("rest of the record");
        sink.write_all(record).expect("next record");
        let mut expected = record.to_vec();
        expected.extend_from_slice(remote_probe_line(7_000).as_bytes());
        expected.extend_from_slice(record);
        assert_eq!(sink.inner.0, expected);
        assert_eq!(parked.load(Ordering::SeqCst), NO_PARKED_PROBE);
    }

    // WO-209: a consent flood that fills the bounded prompt queue cannot drop a
    // liveness probe, and a refused probe is not reported as a lost consent prompt.
    #[test]
    fn full_prompt_queue_parks_the_probe_ahead_of_the_next_record() {
        use std::io::Write;
        use std::sync::mpsc;
        // WO-209: name the waits so a regression fails instead of hanging.
        const EVENT_BOUND: Duration = Duration::from_secs(10);
        // WO-209: hold the queue's writer thread inside the first record until released.
        struct GatedSink {
            out: Arc<Mutex<Vec<u8>>>,
            entered: Option<mpsc::Sender<()>>,
            release: mpsc::Receiver<()>,
        }
        // WO-209: block the writer thread on demand.
        impl Write for GatedSink {
            // WO-209: report entry, then wait for the release.
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if let Some(entered) = self.entered.take() {
                    let _ = entered.send(());
                    let _ = self.release.recv_timeout(EVENT_BOUND);
                }
                self.out.lock().expect("sink lock").extend_from_slice(buf);
                Ok(buf.len())
            }
            // WO-209: nothing is buffered here.
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let out = Arc::new(Mutex::new(Vec::new()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let mut writer = SharedRemotePromptWriter::spawn(GatedSink {
            out: Arc::clone(&out),
            entered: Some(entered_tx),
            release: release_rx,
        })
        .expect("spawn the prompt queue");
        let record = |n: usize| format!("CONSENT\tgrant={n}\n");
        writer
            .write_all(record(0).as_bytes())
            .expect("enqueue the held record");
        entered_rx
            .recv_timeout(EVENT_BOUND)
            .expect("the writer thread holds the first record");
        // WO-209: flood consent records until the queue refuses one.
        let mut attempted = 1;
        while writer.stats.dropped() == 0 {
            writer
                .write_all(record(attempted).as_bytes())
                .expect("enqueue a consent record");
            attempted += 1;
            assert!(attempted < 100_000, "the prompt queue never filled");
        }
        writer.submit_probe(42_000);
        assert_eq!(
            writer.stats.dropped(),
            2,
            "one consent record and the probe"
        );
        assert_eq!(
            writer.consent_lines_dropped(),
            1,
            "a parked probe is not a lost consent prompt"
        );
        release_tx.send(()).expect("release the writer thread");
        // WO-209: the probe precedes the first record after the held one.
        let mut expected = record(0);
        expected.push_str(&remote_probe_line(42_000));
        for n in 1..attempted - 1 {
            expected.push_str(&record(n));
        }
        let deadline = Instant::now() + EVENT_BOUND;
        while out.lock().expect("sink lock").len() < expected.len() {
            assert!(
                Instant::now() < deadline,
                "the queue did not drain after release"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            String::from_utf8(out.lock().expect("sink lock").clone()).expect("utf-8 output"),
            expected
        );
    }

    // WO-209: the documented stop bound is the liveness window plus the gate's own
    // drain timers, a polling allowance and headroom; docs/remote.md states 25 s.
    #[cfg(target_os = "linux")]
    #[test]
    fn remote_stop_bound_covers_window_drain_and_polling() {
        let window = Duration::from_secs(REMOTE_VERDICT_KEEPALIVE_SECS);
        let drain = gate::SHUTDOWN_GRACE + gate::SIGTERM_TO_KILL;
        // WO-209: the 100 ms watchdog poll and the event loop's 200 ms polls before
        // the grace clock starts and at each escalation stay under one second.
        let polling = Duration::from_secs(1);
        // WO-209: headroom for a loaded host on top of the deterministic parts.
        let headroom = Duration::from_secs(5);
        assert_eq!(REMOTE_STOP_BOUND, window + drain + polling + headroom);
        assert_eq!(
            REMOTE_STOP_BOUND.as_secs(),
            25,
            "docs/remote.md and tests/remote_lane_safety.rs state 25 s"
        );
    }
}
