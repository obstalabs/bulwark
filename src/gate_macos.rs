//! macOS Endpoint Security `AUTH_OPEN` read gate.
//!
//! WO-23: this is the macOS counterpart to the Linux fanotify gate. Rust keeps
//! policy resolution, child launch, and fail-closed supervision; a signed,
//! entitled Swift ES edge answers kernel `AUTH_OPEN` events by `(dev, ino)`.
//!
//! The child is forked in a stopped state. The ES edge must subscribe and write
//! its readiness marker before Rust sends `SIGCONT`, so the command is never run
//! before the kernel gate is live.

use std::ffi::CString;
use std::fs;
// WO-328@v2: give the stopped child the run lock descriptor to close.
use std::os::fd::RawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};

use crate::allowlist::AllowList;
use crate::consent::{ConsentRequest, Source, Verdict};
use crate::protect::{InodeKey, ProtectedSet};
// WO-316@v2: record the edge death with a declared source.
use crate::receipt::{Decision, Receipt, ReceiptLog, ReceiptSource};
// WO-292@v1: the read floor installed through the stopped-child sequence.
use crate::sandbox_floor::FloorLaunch;

// WO-23@v1: the operator can point the CLI at a specific signed edge binary.
// WO-163@v2: when set, this override wins over auto-discovery.
const ES_EDGE_ENV: &str = "BULWARK_MACOS_ES_GATE";
// WO-275@v1: pin install-root to the release signing identity.
// WO-275: use the release Developer ID team and the bundle ID from GateInfo.plist.
// WO-284: enforce one signing requirement for installation and launch.
const MACOS_GATE_REQUIREMENT: &str = r#"=anchor apple generic and certificate leaf[subject.OU] = "NX2ATXN74T" and identifier "dev.obstalabs.bulwark.es-gate""#;
const EDGE_READY_TIMEOUT: Duration = Duration::from_secs(10);
const EDGE_POLL_INTERVAL: Duration = Duration::from_millis(25);
// WO-207@v1: the edge exits with this code, without writing its ready marker,
// when it could not mute its own process; keep in step with es_gate.swift.
const EDGE_EXIT_NOT_SELF_MUTED: i32 = 69;

/// Same public surface as the Linux gate.
pub enum GateMode<'a> {
    /// WO-23: macOS currently supports the static deny-list path. Interactive
    /// consent is WO-24 startup-seeded into the ES edge so AUTH_OPEN callbacks
    /// still answer from in-memory policy only.
    DenyList {
        protected: &'a ProtectedSet,
    },
    AllowList {
        allow: &'a AllowList,
    },
}

/// Same public surface as the Linux gate. The ES edge reads pushed policy and
/// startup consent decisions from its config, then answers AUTH_OPEN from memory.
// WO-23@v1: preserve the Linux gate contract on the Endpoint Security surface.
pub trait ConsentDecider {
    // WO-23@v1: enforce protected inode decisions through the macOS ES edge.
    fn decide(&mut self, req: &ConsentRequest) -> (Verdict, Source);

    /// Decide with a caller-chosen deadline (default: `decide`). Kept for API
    /// parity with the Linux gate; the macOS edge prompts from its seeded policy.
    // WO-154@v1: keep deadline-aware consent API parity with the Linux gate.
    // WO-173@v2: Linux-only: callers use deadline-aware consent in the fanotify gate.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn decide_deadline(&mut self, req: &ConsentRequest, _deadline: Duration) -> (Verdict, Source) {
        self.decide(req)
    }

    /// Receive the supervised tree's membership scope identifier, mirroring the
    /// Linux gate so the shared `CachingProvider` impl type-checks on every
    /// platform. macOS attributes the tree by the Endpoint Security PID set held
    /// in the supervisor (not a cgroup path), so the consent socket has no scope
    /// string to bind here yet and this is a no-op: socket membership stays the
    /// ancestry check. Wiring the ES PID set into the consent socket (the macOS
    /// analog of the cgroup fix) is tracked as a documented residual.
    // WO-71@v1: retain the shared membership-binding contract across platforms.
    // WO-173@v2: Linux-only: callers bind consent to fanotify cgroup scope.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn bind_scope(&mut self, _scope_rel: Option<&str>) {}

    /// Mirror of the Linux gate's log-sink hook. No-op on macOS (the ES gate
    /// prompts from seeded policy before any worker thread exists).
    // WO-154@v1: retain the shared asynchronous-log contract across platforms.
    // WO-173@v2: Linux-only: callers attach logs to fanotify consent workers.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn attach_log(&mut self, _sink: crate::receipt::LogSink) {}

    /// Mirror of the Linux gate's deny-forever readback. Default empty.
    // WO-154@v1: retain the shared consent-result contract across platforms.
    fn deny_forever_paths(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Result of a supervised run: the child's exit code plus the deny-forever
/// paths the operator chose this session (for the caller to persist).
// WO-154@v1: return persisted consent outcomes with the supervised exit status.
pub struct RunOutcome {
    pub exit_code: i32,
    pub deny_forever_paths: Vec<String>,
}

// WO-23@v1: enforce protected inode decisions through the macOS ES edge.
pub(crate) fn shutdown_requested() -> bool {
    false
}

/// Whether the supervisor is tearing the run down (the Linux gate's fanotify
/// drain). The macOS Endpoint Security gate has no fanotify permission loop and
/// no deferred-consent drain, so there is no draining teardown to observe — the
/// consent socket's drain check is therefore always false here. Provided for a
/// shared call surface with the Linux gate, not cfg'd away at the call site.
// WO-155@v1: expose teardown state through the shared gate surface.
pub(crate) fn draining() -> bool {
    false
}

// WO-49@v1: drop the supervised worker below the privileged gate.
/// Credentials to drop the supervised child to before exec. The supervisor and
/// the Endpoint Security edge stay root; only the agent child becomes
/// unprivileged, so it cannot `SIGKILL` the edge and exploit the kernel's
/// allow-while-no-subscriber window on edge death. Attribution is by audit-token
/// PID ancestry, which the uid drop does not change.
#[derive(Clone, Copy)]
pub struct WorkerCreds {
    pub uid: u32,
    pub gid: u32,
}

/// Drop the calling process to `creds`, in the security-critical order:
/// supplementary groups, then gid, then uid. Returns `Err` on any failure — the
/// caller MUST NOT exec if this fails. Runs in the forked child before exec, so it
/// uses only raw libc calls (no allocation, no panics). Mirrors the Linux gate's
/// `drop_to`.
///
/// LIMITATION (honest): unlike Linux, macOS has no `PR_SET_NO_NEW_PRIVS`, so this
/// drop is NOT irreversible — a dropped agent that execs a setuid-root binary can
/// regain root, and a re-rooted agent could then `SIGKILL` the ES edge (re-opening
/// the edge-death fail-open window). The `setuid(0)`-must-fail check below proves
/// only that the *current* credentials cannot regain root. There is no macOS
/// primitive to ignore setuid bits on future execs; this residual is documented in
/// `docs/macos.md`. The mitigations that do hold: the agent runs unprivileged for
/// its own opens, and the ES membership set lives in the gate's memory (not an
/// agent-writable filesystem), so a re-rooted agent cannot rewrite tree membership
/// the way a Linux root agent can rewrite cgroup membership.
///
/// # Safety
/// Must be called in the child between `fork()` and `execvp()`.
// WO-49@v1: drop the agent outside the root edge's signal authority.
unsafe fn drop_to(creds: WorkerCreds) -> std::result::Result<(), i32> {
    let groups = [creds.gid as libc::gid_t];
    if libc::setgroups(1, groups.as_ptr()) != 0 {
        return Err(libc::EPERM);
    }
    if libc::setgid(creds.gid as libc::gid_t) != 0 {
        return Err(libc::EPERM);
    }
    if libc::setuid(creds.uid as libc::uid_t) != 0 {
        return Err(libc::EPERM);
    }
    // The drop must be permanent for the *current* credentials: regaining root must
    // now fail. (macOS cannot also block setuid-bit exec — see the doc comment.)
    if libc::setuid(0) == 0 {
        return Err(libc::EPERM);
    }
    Ok(())
}

// WO-23@v1: supervise the agent behind an armed Endpoint Security edge.
// WO-224@v1: provide the stopped child with its prepared worker environment.
// WO-224: keep the Endpoint Security edge's own environment separate from the worker's.
// WO-292@v1: the CLI has no floor yet (WO-293); this surface stays the Linux gate's.
// WO-328@v2: pass the run descriptor through to stopped-child setup.
#[allow(clippy::too_many_arguments)]
pub fn run(
    mode: GateMode,
    consent: Option<Box<dyn ConsentDecider + Send>>,
    consent_timeout: Duration,
    mark_paths: &[PathBuf],
    receipts: Option<&Path>,
    command: &[String],
    // WO-224@v1: carry the environment with the credentials through stopped spawn.
    // WO-224: keep the child's exec storage owned for the duration of the launch.
    worker: Option<crate::Worker>,
    // WO-328@v2: close this inherited lock before the worker stops.
    run_record: Option<RawFd>,
) -> Result<RunOutcome> {
    run_with_floor(
        mode,
        consent,
        consent_timeout,
        mark_paths,
        receipts,
        command,
        worker,
        None,
        // WO-328@v2: forward the descriptor for immediate post-fork close.
        run_record,
    )
}

// WO-292@v1: the gated run with an optional read floor. `floor` is a compiled profile;
// it is installed after the uid drop and after the ES edge is ready, so the edge
// supervises the trampoline from its first instruction, and any install failure ends
// the run before the agent executes anything.
#[allow(clippy::too_many_arguments)]
// WO-328@v2: carry the record lock through to the pre-stop close.
pub(crate) fn run_with_floor(
    mode: GateMode,
    mut consent: Option<Box<dyn ConsentDecider + Send>>,
    _consent_timeout: Duration,
    _mark_paths: &[PathBuf],
    receipts: Option<&Path>,
    command: &[String],
    worker: Option<crate::Worker>,
    floor: Option<String>,
    // WO-328@v2: prevent an orphaned stopped worker from holding the supervisor's lock.
    run_record: Option<RawFd>,
) -> Result<RunOutcome> {
    if command.is_empty() {
        bail!("no command given");
    }
    if unsafe { libc::geteuid() } != 0 {
        bail!("macOS Endpoint Security gate must run as root");
    }
    // WO-224@v1: validate the drop UID on the worker that will exec.
    // WO-224: retain the prepared environment for spawn after checking credentials.
    if let Some(w) = &worker {
        if w.creds.uid == 0 {
            bail!("worker uid 0 is not a privilege drop");
        }
    }

    // The decider survives through `supervise` so its deny-forever paths can be
    // read back at the end (same contract as the Linux gate).
    let (policy, decider) = match mode {
        GateMode::DenyList { protected } => {
            if protected.is_empty() {
                bail!("no protected inodes resolved — nothing to guard");
            }
            let mut decider = consent
                .take()
                .ok_or_else(|| anyhow!("deny-list launch requires a consent decider"))?;
            let decisions = seed_denylist_decisions(protected, &mut *decider);
            (
                EdgePolicy::DenyList {
                    protected,
                    decisions,
                },
                Some(decider),
            )
        }
        GateMode::AllowList { allow } => {
            // WO-41: replaces the former
            // "macOS allow-list/default-deny mode is not implemented yet"
            // fail-closed path with a pushed allow-list policy.
            (EdgePolicy::AllowList { allow }, None)
        }
    };

    let edge = edge_path()?;
    ensure_executable(&edge)?;
    // WO-284@v1: authenticate the pinned gate before either child process starts.
    // WO-284: the check applies regardless of the ownership waiver.
    let bundle = find_app_bundle(&edge)?;
    verify_gate_bundle_signature(bundle)?;
    // WO-284@v1: the bundle's signing requirement authenticates its main executable.
    // WO-284: an override must select that executable, even inside a verified bundle.
    anyhow::ensure!(
        edge == bundle.join(ES_EDGE_REL),
        "ES edge {} must be {ES_EDGE_REL} in gate bundle {}",
        edge.display(),
        bundle.display()
    );

    let temp = GateTemp::new()?;
    // WO-292@v1: validate the profile and build the pipes before fork.
    // WO-302@v1: check the environment the trampoline will be exec'd with: the worker's
    // prepared environment after a uid drop, else this process's.
    let mut floor = floor
        .map(|profile| {
            FloorLaunch::prepare(profile, command, worker.as_ref().map(|w| w.env_entries()))
        })
        .transpose()?;
    // WO-224@v1: hand the prebuilt environment to the child before it stops.
    // WO-224: keep environment lookups and allocation in the parent.
    // WO-328@v2: give the child the lock number before it enters the stopped launch state.
    let child = spawn_stopped(command, worker.as_ref(), floor.as_ref(), run_record)?;
    // WO-292@v1: drop the launcher's copies of the child ends, or EOF never arrives.
    if let Some(floor) = floor.as_mut() {
        floor.close_child_ends();
    }
    let child_pid = child.pid;
    wait_until_stopped(child_pid).with_context(|| {
        let _ = kill_pid(child_pid, libc::SIGKILL);
        format!("child {child_pid} did not enter stopped launch state")
    })?;

    if let Err(err) = write_config(&temp.config, &policy, child_pid, receipts, &temp.ready) {
        let _ = kill_pid(child_pid, libc::SIGKILL);
        return Err(err);
    }

    let mut edge_child = match Command::new(&edge).arg(&temp.config).spawn() {
        Ok(child) => child,
        Err(err) => {
            let _ = kill_pid(child_pid, libc::SIGKILL);
            return Err(anyhow!(err)).with_context(|| format!("start ES edge {}", edge.display()));
        }
    };

    refuse_unless_ready(&temp.ready, &mut edge_child, child_pid)?;

    match worker {
        // WO-224@v1: report the credentials paired with the environment used at exec.
        // WO-224: keep the existing UID and GID in the gate's startup line.
        Some(w) => eprintln!(
            "[bulwark] macOS ES gate live: supervising pid {child_pid} (uid={} gid={}): {}",
            w.creds.uid,
            w.creds.gid,
            command.join(" ")
        ),
        None => eprintln!(
            "[bulwark] macOS ES gate live: supervising pid {child_pid}: {}",
            command.join(" ")
        ),
    }
    kill_pid(child_pid, libc::SIGCONT).context("resume supervised child")?;
    // WO-292@v1: the agent runs only after the trampoline confirms the floor; on any
    // failure install() has reaped the child, so stop the edge and end the run.
    if let Some(floor) = floor.as_mut() {
        if let Err(failure) = floor.install(child_pid) {
            terminate_edge(&mut edge_child)?;
            bail!("{failure}");
        }
        eprintln!("[bulwark] macOS read floor installed for pid {child_pid}");
    }
    // WO-127@v4: the receipt log is where an abnormal edge death is recorded.
    let code = supervise(child_pid, &mut edge_child, receipts)?;
    terminate_edge(&mut edge_child)?;
    let deny_forever_paths = decider.map(|d| d.deny_forever_paths()).unwrap_or_default();
    Ok(RunOutcome {
        exit_code: code,
        deny_forever_paths,
    })
}

/// Path to the edge executable relative to the root of the gate bundle.
// WO-163@v2: the bundle-relative path discovery probes under libexec and beside the binary.
// WO-284: discovery and signature enforcement use the same executable location.
const ES_EDGE_REL: &str = "Contents/MacOS/bulwark_es_gate";

/// Resolve the ES edge binary. Order:
///
/// 1. `BULWARK_MACOS_ES_GATE` if set (explicit override).
/// 2. Auto-discovery relative to the running CLI, so a packaged install (Homebrew,
///    release tarball) works with no environment setup. Tried in order:
///    `<bin>/../libexec/<rel>` (Homebrew: CLI in bin/, bundle in libexec/), then
///    `<bin>/../<rel>` (extracted tarball: bundle beside the binary), then
///    `<bin>/<rel>` (bundle in the same dir as the binary).
///
/// The first existing path wins; the env override always takes precedence.
/// Resolve the ES edge path (env override, then auto-discovery) without erroring —
/// for `doctor`, which reports presence rather than failing. `None` means neither the
/// env var nor discovery found an edge.
// WO-163@v2: the env override wins; otherwise discover the gate next to the installed CLI.
pub fn resolve_edge_path() -> Option<PathBuf> {
    if let Some(value) = std::env::var_os(ES_EDGE_ENV) {
        return Some(PathBuf::from(value));
    }
    discover_edge()
}

/// The edge path as resolved once for this process: `raw` is the absolute form of
/// what the env override or discovery named (symlinks intact, for reporting), and
/// `canonical` is the fully resolved path that is both checked and executed.
// WO-270@v1: one resolution shared by the root-path refusal and the spawn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedEdge {
    pub raw: PathBuf,
    pub canonical: PathBuf,
}

// WO-270@v1: the refusal check and the spawn read this one value, so a symlink
// retargeted after the check cannot change which file root executes.
static PINNED_EDGE: std::sync::OnceLock<Option<PinnedEdge>> = std::sync::OnceLock::new();

/// Absolutize (against the cwd) and canonicalize an edge path. A path that cannot
/// be canonicalized (missing) keeps its absolute form; the spawn then fails closed.
// WO-270@v1: the canonical path is the only form that is checked and executed.
pub fn pin_edge(raw: PathBuf) -> PinnedEdge {
    let raw = if raw.is_absolute() {
        raw
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&raw))
            .unwrap_or(raw)
    };
    let canonical = raw.canonicalize().unwrap_or_else(|_| raw.clone());
    PinnedEdge { raw, canonical }
}

/// The edge for this process, resolved on first use and never re-read.
// WO-270@v1: single choke point for the edge path (check and spawn).
pub fn pinned_edge() -> Option<&'static PinnedEdge> {
    pinned_in(&PINNED_EDGE, resolve_edge_path)
}

/// Resolve into `cell` once; later calls return the first result whatever the
/// resolver would say now. Split out so a test can prove it on a private cell.
// WO-270@v1: once-only resolution; the value checked is the value spawned.
fn pinned_in(
    cell: &std::sync::OnceLock<Option<PinnedEdge>>,
    resolve: impl FnOnce() -> Option<PathBuf>,
) -> Option<&PinnedEdge> {
    cell.get_or_init(|| resolve().map(pin_edge)).as_ref()
}

// WO-163@v2: a missing gate is an error that names the packaged location and the override.
// WO-270@v1: spawn the pinned canonical path, the same one the refusal checked.
fn edge_path() -> Result<PathBuf> {
    pinned_edge().map(|p| p.canonical.clone()).ok_or_else(|| {
        anyhow!(
            "could not locate the Endpoint Security edge. It ships beside the CLI in a \
             packaged install; set {ES_EDGE_ENV} to override \
             (for example bulwark_es_gate.app/Contents/MacOS/bulwark_es_gate)"
        )
    })
}

// WO-258@v1: walk up to the .app bundle that holds the ES edge binary.
// WO-284@v1: share the enclosing bundle lookup with install-root.
// WO-284: start at the edge's parent and name the edge if no bundle encloses it.
pub(super) fn find_app_bundle(edge: &Path) -> Result<&Path> {
    edge.ancestors()
        .skip(1)
        .find(|path| path.extension().is_some_and(|ext| ext == "app"))
        .with_context(|| format!("cannot find the gate app bundle for {}", edge.display()))
}

// WO-275@v1: enforce the release requirement during strict signature verification.
// WO-275: return the bundle path and the system verifier's diagnostic on failure.
// WO-284@v1: use the same strict verifier for install-root and gate startup.
// WO-284: expose the verifier to the installer from the macOS gate module.
pub(super) fn verify_gate_bundle_signature(bundle: &Path) -> Result<()> {
    // WO-275: capture the result from the system verifier at its absolute path.
    let output = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "-R", MACOS_GATE_REQUIREMENT, "--"])
        .arg(bundle)
        .output()
        .with_context(|| format!("run /usr/bin/codesign for gate bundle {}", bundle.display()))?;
    // WO-275: include the verifier status even when it provides no stderr.
    anyhow::ensure!(
        output.status.success(),
        "codesign verification failed for gate bundle {} ({}): {}",
        bundle.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// Look for the gate bundle relative to the current executable. Returns the first
/// candidate that exists; `None` if discovery comes up empty (caller errors).
// WO-163@v2: probe ../libexec (Homebrew), then beside the binary, so a packaged install needs no setup.
// WO-284@v1: discover exactly the entry point that launch can authenticate.
fn discover_edge() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    // Canonicalize to resolve a Homebrew bin symlink to the real Cellar path.
    let exe = exe.canonicalize().unwrap_or(exe);
    let bin_dir = exe.parent()?;
    // WO-284: keep the probe order while sharing the bundle-relative executable path.
    let candidates = [
        bin_dir.join("..").join("libexec"),
        bin_dir.join(".."),
        bin_dir.to_path_buf(),
    ];
    candidates
        .into_iter()
        .map(|dir| dir.join("bulwark_es_gate.app").join(ES_EDGE_REL))
        .find(|p| p.exists())
}

// WO-23@v1: enforce protected inode decisions through the macOS ES edge.
fn ensure_executable(path: &Path) -> Result<()> {
    let meta = fs::metadata(path).with_context(|| format!("stat ES edge {}", path.display()))?;
    if !meta.is_file() {
        bail!("ES edge is not a file: {}", path.display());
    }
    if meta.permissions().mode() & 0o111 == 0 {
        bail!("ES edge is not executable: {}", path.display());
    }
    Ok(())
}

// WO-23@v1: enforce protected inode decisions through the macOS ES edge.
struct GateTemp {
    config: PathBuf,
    ready: PathBuf,
}

// WO-23@v1: enforce protected inode decisions through the macOS ES edge.
enum EdgePolicy<'a> {
    DenyList {
        protected: &'a ProtectedSet,
        decisions: EdgeDecisionSeeds,
    },
    // WO-41: default-deny macOS gate policy pushed to the ES edge.
    AllowList {
        allow: &'a AllowList,
    },
}

#[derive(Default)]
struct EdgeDecisionSeeds {
    allow_once: Vec<InodeKey>,    // WO-24: one-open operator grants
    allow_session: Vec<InodeKey>, // WO-24: session-cache operator grants
}

// WO-23@v1: enforce protected inode decisions through the macOS ES edge.
impl GateTemp {
    // WO-23@v1: enforce protected inode decisions through the macOS ES edge.
    fn new() -> Result<Self> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("bulwark-macos-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&base)
            .with_context(|| format!("create macOS gate temp dir {}", base.display()))?;
        Ok(GateTemp {
            config: base.join("edge.conf"),
            ready: base.join("edge.ready"),
        })
    }
}

// WO-72@v1: serialize allow-list grants as launch-snapshot inode identities.
fn write_config(
    path: &Path,
    policy: &EdgePolicy<'_>,
    root_pid: libc::pid_t,
    receipts: Option<&Path>,
    ready: &Path,
) -> Result<()> {
    let mut body = String::new();
    push_config_line(&mut body, "root_pid", &root_pid.to_string())?;
    push_config_line(&mut body, "ready", &ready.display().to_string())?;
    if let Some(receipts) = receipts {
        push_config_line(&mut body, "receipts", &receipts.display().to_string())?;
    }
    match policy {
        EdgePolicy::DenyList {
            protected,
            decisions,
        } => {
            push_config_line(&mut body, "mode", "denylist")?;
            for key in protected.keys() {
                push_config_line(&mut body, "protected", &format!("{}:{}", key.dev, key.ino))?;
            }
            for key in &decisions.allow_once {
                push_config_line(&mut body, "allow_once", &format!("{}:{}", key.dev, key.ino))?;
            }
            for key in &decisions.allow_session {
                push_config_line(
                    &mut body,
                    "allow_session",
                    &format!("{}:{}", key.dev, key.ino),
                )?;
            }
        }
        EdgePolicy::AllowList { allow } => {
            push_config_line(&mut body, "mode", "allowlist")?;
            for glob in allow.base_globs() {
                push_config_line(&mut body, "allow_glob", glob)?;
            }
            // Grants are gated on inode identity, NOT a path-beneath grant root.
            // The prior `allow_root` rule allowed any object whose canonical path
            // sat under the grant directory, so a foreign secret hardlinked or
            // renamed into a granted path was allowed (B2 ported to macOS). The ES
            // edge already enforces an `allow_inode` membership set; we feed it the
            // launch snapshot of grant-glob-matching inodes so an inode that was
            // never genuinely under the grant is denied.
            for key in allow.grant_inode_keys() {
                push_config_line(
                    &mut body,
                    "allow_inode",
                    &format!("{}:{}", key.dev, key.ino),
                )?;
            }
        }
    }
    fs::write(path, body).with_context(|| format!("write ES edge config {}", path.display()))
}

// WO-41@v1: apply macOS default-deny grants without broadening the runtime base.
fn push_config_line(body: &mut String, key: &str, value: &str) -> Result<()> {
    if value.contains('\n') || value.contains('\r') {
        bail!("ES edge config value for {key} contains a newline");
    }
    body.push_str(key);
    body.push('=');
    body.push_str(value);
    body.push('\n');
    Ok(())
}

// WO-24@v1: keep macOS deny-list decisions aligned with the portable CLI.
fn seed_denylist_decisions(
    protected: &ProtectedSet,
    consent: &mut dyn ConsentDecider,
) -> EdgeDecisionSeeds {
    let mut seeds = EdgeDecisionSeeds::default();
    for origin in protected.origins() {
        let req = ConsentRequest {
            pid: 0,
            key: origin.key,
            path: origin.path.clone(),
            ancestry: "bulwark macOS launch preflight".to_string(),
            reason: "protected inode requires a macOS edge startup verdict".to_string(),
        };
        let (verdict, _source) = consent.decide(&req);
        match verdict {
            Verdict::AllowOnce => seeds.allow_once.push(origin.key),
            Verdict::AllowSession => seeds.allow_session.push(origin.key),
            Verdict::Deny | Verdict::DenyForever => {}
        }
    }
    seeds
}

// WO-23@v1: enforce protected inode decisions through the macOS ES edge.
struct StoppedChild {
    pid: libc::pid_t,
}

// WO-273@v1: the close loop covers valid descriptor numbers below the soft limit.
// WO-273: bound the inclusive endpoint without truncation or underflow.
fn last_fd_to_close(soft_limit: libc::rlim_t) -> libc::c_int {
    soft_limit
        .saturating_sub(1)
        .min(libc::c_int::MAX as libc::rlim_t) as libc::c_int
}

// WO-49@v1: arm the edge before resuming and dropping the supervised child.
// WO-224@v1: exec the resumed, dropped child with its prepared environment.
// WO-224: preserve stopped launch ordering and leave the parent environment intact.
// WO-273@v1: close inherited descriptors when the resumed child is ready to exec.
// WO-273: keep the descriptor cleanup confined to the agent child.
// WO-292@v1: with a floor, the resumed child execs the trampoline instead of the agent.
// WO-328@v2: release the inherited record before stopping for the ES edge.
fn spawn_stopped(
    command: &[String],
    worker: Option<&crate::Worker>,
    floor: Option<&FloorLaunch>,
    // WO-328@v2: carry the descriptor across fork without touching the parent's lock.
    run_record: Option<RawFd>,
) -> Result<StoppedChild> {
    let prog = CString::new(command[0].as_bytes())?;
    let argv: Vec<CString> = command
        .iter()
        .map(|a| CString::new(a.as_bytes()))
        .collect::<std::result::Result<_, _>>()?;
    let mut argv_ptr: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_ptr.push(std::ptr::null());
    // WO-292@v1: pick the exec image and the first descriptor to close before fork.
    let (exec_prog, exec_argv, first_close) = match floor {
        Some(floor) => {
            let (prog, argv) = floor.exec_target();
            (prog, argv, crate::sandbox_floor::FIRST_UNRESERVED_FD)
        }
        None => (prog.as_c_str(), &argv_ptr[..], 3),
    };

    // WO-273@v1: snapshot the descriptor limit before forking the stopped child.
    // WO-273: prepare the close loop bound while still in the parent.
    let mut nofile = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // WO-273@v1: refuse the launch if the close loop bound is unavailable.
    // WO-273: report the limit query error before forking the child.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut nofile) } != 0 {
        return Err(std::io::Error::last_os_error()).context("getrlimit(RLIMIT_NOFILE)");
    }
    // WO-273@v1: finish computing the close range before fork.
    // WO-273: pass a descriptor-sized endpoint into the child.
    let last_fd = last_fd_to_close(nofile.rlim_cur);

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(anyhow!(std::io::Error::last_os_error())).context("fork");
    }
    if pid == 0 {
        unsafe {
            // WO-328@v2: a supervisor killed during edge setup must leave an unlocked record.
            if let Some(fd) = run_record {
                libc::close(fd);
            }
            // Stop so the edge can subscribe by this PID before the command runs.
            libc::raise(libc::SIGSTOP);
            // Resumed (SIGCONT) only once the edge is live. Drop privileges now —
            // after the edge is attributing this PID, before exec — so the agent
            // runs unprivileged and cannot kill the root edge. A failed drop must
            // never exec the agent half-dropped.
            // WO-224@v1: use the credentials that the worker environment was built for.
            // WO-224: retain the same worker for exec after a successful drop.
            if let Some(worker) = worker {
                if drop_to(worker.creds).is_err() {
                    libc::_exit(126);
                }
            }
            // WO-292@v1: put the floor pipes on the trampoline's fixed descriptors (dup2 only).
            if let Some(floor) = floor {
                if !floor.wire_child_fds() {
                    libc::_exit(crate::sandbox_floor::CHILD_EXIT_FD_WIRING);
                }
            }
            // WO-273@v1: close the descriptors above stderr just before exec.
            // WO-273: sweep the descriptor numbers using only close after fork.
            // WO-292@v1: with a floor, keep the two descriptors the trampoline reads.
            for fd in first_close..=last_fd {
                libc::close(fd);
            }
            // WO-224@v1: apply the environment after the edge is ready and the UID has dropped.
            // WO-224: use the shared exec path for both platforms' worker environments.
            // WO-292@v1: the trampoline inherits the worker environment and passes it on.
            crate::exec_worker(exec_prog, exec_argv, worker);
            libc::_exit(127);
        }
    }
    Ok(StoppedChild { pid })
}

// WO-292@v1: test-only: run the floor install through the same stopped-child sequence as
// a gated run, without root, an ES edge or a uid drop, so the handshake is testable as
// uid 501. Fault-injection builds only; release binaries do not contain it.
#[cfg(feature = "fault-injection")]
pub(crate) fn run_floor_ungated(profile: String, command: &[String]) -> Result<i32> {
    // WO-302@v1: no uid drop here, so the trampoline inherits this process's environment.
    let mut floor = FloorLaunch::prepare(profile, command, None)?;
    // WO-328@v2: the standalone floor path has no integrity record.
    let child = spawn_stopped(command, None, Some(&floor), None)?;
    floor.close_child_ends();
    let pid = child.pid;
    wait_until_stopped(pid).with_context(|| {
        let _ = kill_pid(pid, libc::SIGKILL);
        format!("child {pid} did not enter stopped launch state")
    })?;
    kill_pid(pid, libc::SIGCONT).context("resume floored child")?;
    floor.install(pid).map_err(|failure| anyhow!("{failure}"))?;
    let (agent_pgid, own_pgid) = unsafe { (libc::getpgid(pid), libc::getpgrp()) };
    eprintln!(
        "[bulwark] read floor installed: agent pid {pid} pgid {agent_pgid}; launcher pgid {own_pgid}"
    );
    loop {
        if let Some(code) = try_wait(pid)? {
            return Ok(code);
        }
        thread::sleep(EDGE_POLL_INTERVAL);
    }
}

// WO-23@v1: enforce protected inode decisions through the macOS ES edge.
fn wait_until_stopped(pid: libc::pid_t) -> Result<()> {
    let mut status: libc::c_int = 0;
    let r = unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED) };
    if r < 0 {
        return Err(anyhow!(std::io::Error::last_os_error())).context("waitpid stopped child");
    }
    if libc::WIFSTOPPED(status) {
        return Ok(());
    }
    bail!("child exited before ES edge was ready")
}

// WO-23@v1: enforce protected inode decisions through the macOS ES edge.
fn wait_for_ready(ready: &Path, edge: &mut Child) -> Result<()> {
    let start = SystemTime::now();
    loop {
        if ready.exists() {
            return Ok(());
        }
        if let Some(status) = edge.try_wait().context("poll ES edge readiness")? {
            // WO-207@v1: name the self-mute refusal instead of a bare exit status.
            if status.code() == Some(EDGE_EXIT_NOT_SELF_MUTED) {
                bail!("ES edge refused to go ready: it could not mute its own process ({status})");
            }
            bail!("ES edge exited before readiness: {status}");
        }
        if start.elapsed().unwrap_or_default() > EDGE_READY_TIMEOUT {
            bail!(
                "timed out waiting for ES edge readiness marker {}",
                ready.display()
            );
        }
        thread::sleep(EDGE_POLL_INTERVAL);
    }
}

// WO-207@v1: the marker is written only after es_subscribe succeeded, so a
// missing marker means no kernel gate. Refuse the run: the still-stopped child is
// killed without ever receiving SIGCONT, so the command never executes ungated.
fn refuse_unless_ready(ready: &Path, edge: &mut Child, child_pid: libc::pid_t) -> Result<()> {
    if let Err(err) = wait_for_ready(ready, edge) {
        let _ = kill_pid(child_pid, libc::SIGKILL);
        let _ = terminate_edge(edge);
        return Err(err);
    }
    Ok(())
}

// WO-127@v4: an abnormal edge death is a fail-open window the kernel already
// honored; it must leave an audit record even when the run otherwise looks done.
fn record_edge_death(
    receipts: Option<&Path>,
    child_pid: libc::pid_t,
    status: &std::process::ExitStatus,
    detail: &str,
) {
    // Best effort: the error the caller returns is the primary signal.
    let Ok(mut log) = ReceiptLog::new(receipts) else {
        return;
    };
    log.record(&Receipt {
        pid: child_pid,
        dev: 0,
        ino: 0,
        decision: Decision::Deny,
        path: "",
        ancestry: "",
        reason: &format!("ES edge exited abnormally ({status}); {detail}"),
        // WO-316@v2: name the declared source.
        source: ReceiptSource::Integrity,
        would_deny: false, // WO-240@v1: only watch receipts carry the flag.
    });
}

// WO-62@v1: keep the edge alive until its tracked process set drains.
fn supervise(child_pid: libc::pid_t, edge: &mut Child, receipts: Option<&Path>) -> Result<i32> {
    // The foreground child exiting is NOT the end of the supervised tree: a
    // process that double-fork()s leaves an orphan (reparented to launchd) that
    // may still read after its parent is gone. The ES edge tracks the whole tree
    // and self-exits (status 0) only once it drains to empty — every member,
    // orphan included, has fired NOTIFY_EXIT. So we keep the edge running past
    // the foreground child's exit and tear down only when the edge itself exits;
    // otherwise the canonical double-fork attack wins by racing teardown.
    let mut foreground_code: Option<i32> = None;
    loop {
        if let Some(status) = edge.try_wait().context("poll ES edge")? {
            // Edge exited. Reap the child one last time first: with no orphan, the
            // child and the edge exit almost simultaneously (child exits -> ES
            // delivers its NOTIFY_EXIT -> edge drains -> edge exits), so the child
            // may be a zombie we have not yet collected this iteration. Only if
            // the child is genuinely still running did the edge die unexpectedly.
            if foreground_code.is_none() {
                foreground_code = try_wait(child_pid)?;
            }
            // WO-127@v4: only a clean drain (exit 0) is a normal end. An edge killed
            // by a signal or exiting non-zero stopped answering the kernel at
            // some point, and the kernel allowed every open after that. That is
            // true even if the child has already finished: the 0.9.0 leak looked
            // like a normal run precisely because the agent was quick.
            match foreground_code {
                Some(code) if status.success() => return Ok(code),
                Some(code) => {
                    let detail = format!(
                        "the supervised command (pid {child_pid}) had already exited with {code}; \
                         opens after the edge died were not gated"
                    );
                    record_edge_death(receipts, child_pid, &status, &detail);
                    bail!("ES edge exited abnormally ({status}) after the supervised command finished; {detail}");
                }
                None => {
                    let _ = kill_pid(child_pid, libc::SIGKILL);
                    record_edge_death(
                        receipts,
                        child_pid,
                        &status,
                        "supervised command was still running and was killed",
                    );
                    bail!("ES edge exited while child was running: {status}");
                }
            }
        }
        if foreground_code.is_none() {
            if let Some(code) = try_wait(child_pid)? {
                // Record the foreground exit code but keep the edge alive so it
                // can drain any orphaned descendants before we collect it.
                foreground_code = Some(code);
            }
        }
        thread::sleep(EDGE_POLL_INTERVAL);
    }
}

// WO-23@v1: enforce protected inode decisions through the macOS ES edge.
fn try_wait(pid: libc::pid_t) -> Result<Option<i32>> {
    let mut status: libc::c_int = 0;
    let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    if r < 0 {
        return Err(anyhow!(std::io::Error::last_os_error())).context("waitpid child");
    }
    if r == 0 {
        return Ok(None);
    }
    if libc::WIFEXITED(status) {
        return Ok(Some(libc::WEXITSTATUS(status)));
    }
    if libc::WIFSIGNALED(status) {
        return Ok(Some(128 + libc::WTERMSIG(status)));
    }
    Ok(None)
}

// WO-23@v1: enforce protected inode decisions through the macOS ES edge.
fn terminate_edge(edge: &mut Child) -> Result<()> {
    if edge
        .try_wait()
        .context("poll ES edge before terminate")?
        .is_some()
    {
        return Ok(());
    }
    let pid = edge.id() as libc::pid_t;
    kill_pid(pid, libc::SIGTERM).context("terminate ES edge")?;
    for _ in 0..20 {
        if edge
            .try_wait()
            .context("wait ES edge after SIGTERM")?
            .is_some()
        {
            return Ok(());
        }
        thread::sleep(EDGE_POLL_INTERVAL);
    }
    kill_pid(pid, libc::SIGKILL).context("kill ES edge")?;
    let _ = edge.wait();
    Ok(())
}

// WO-23@v1: enforce protected inode decisions through the macOS ES edge.
fn kill_pid(pid: libc::pid_t, sig: libc::c_int) -> Result<()> {
    let rc = unsafe { libc::kill(pid, sig) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(anyhow!(err))
}

#[cfg(test)]
// WO-72@v1: pin inode-grant serialization for the macOS edge.
mod allowlist_edge_tests {
    use super::*;
    use crate::allowlist::AllowList;

    // WO-132@v1: collision-free scratch dir (pid + nanos + counter, never reused).
    fn scratch(tag: &str) -> std::path::PathBuf {
        crate::test_scratch_dir(&format!("es-{tag}"))
    }

    /// B-B1 regression: macOS allow-list grants are emitted to the ES edge as
    /// inode-membership (`allow_inode`) entries, NOT as a path-beneath
    /// `allow_root`. The prior `allow_root` rule allowed any object whose
    /// canonical path was under the grant, so a hardlink/rename of a foreign
    /// secret into a granted path leaked. Reverting to `allow_root` makes this
    /// red on the `allow_inode`/no-`allow_root` assertions.
    #[test]
    // WO-72@v1: reject path-root grants that admit moved or hardlinked inodes.
    fn allowlist_grants_emit_inode_not_root() {
        let dir = scratch("grants");
        let f = dir.join("app.log");
        fs::write(&f, b"x").unwrap();

        let mut al = AllowList::new(vec![format!("{}/**", dir.display())]).without_base();
        al.snapshot_grants();

        let cfg = scratch("cfg").join("edge.conf");
        let ready = scratch("ready").join("edge.ready");
        write_config(
            &cfg,
            &EdgePolicy::AllowList { allow: &al },
            1234,
            None,
            &ready,
        )
        .unwrap();
        let body = fs::read_to_string(&cfg).unwrap();

        let key = InodeKey::of(&fs::metadata(&f).unwrap());
        assert!(
            body.contains(&format!("allow_inode={}:{}", key.dev, key.ino)),
            "grant inode must be emitted as allow_inode; got:\n{body}"
        );
        assert!(
            !body.contains("allow_root="),
            "grants must not be emitted as path-beneath allow_root; got:\n{body}"
        );
    }
}

// WO-127@v4: the supervisor must fail closed on an abnormal edge death, including
// after the foreground child already finished (that is how the 0.9.0 leak hid).
// The spawned children are reaped by `supervise` itself through libc::waitpid,
// exactly as in production, so std's `wait()` must not be called on them here.
#[cfg(test)]
#[allow(clippy::zombie_processes)]
mod supervise_tests {
    use super::*;
    use std::process::Stdio;

    #[test]
    // WO-273@v1: cover the exclusive limit and the largest representable descriptor.
    // WO-273: prevent wraparound or an off-by-one in the macOS close loop bound.
    fn last_fd_to_close_respects_descriptor_bounds() {
        assert_eq!(last_fd_to_close(0), 0);
        assert_eq!(last_fd_to_close(3), 2);
        assert_eq!(last_fd_to_close(4), 3);
        assert_eq!(last_fd_to_close(1024), 1023);
        assert_eq!(last_fd_to_close(libc::RLIM_INFINITY), libc::c_int::MAX);
    }

    // WO-132@v1: collision-free scratch dir (pid + nanos + counter, never reused).
    fn scratch(tag: &str) -> PathBuf {
        crate::test_scratch_dir(&format!("sup-{tag}"))
    }

    // WO-127@v4: a fake edge that signals readiness, then exits the way asked:
    // "trap" dies by SIGTRAP like the real 0.9.0 crash, "clean" drains with 0.
    fn fake_edge(ready: &Path, how: &str) -> Child {
        let script = match how {
            "trap" => format!("echo ready > '{}'; kill -TRAP $$", ready.display()),
            _ => format!("echo ready > '{}'; sleep 0.3; exit 0", ready.display()),
        };
        Command::new("/bin/sh")
            .args(["-c", &script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fake edge")
    }

    // WO-127@v4: require the fake edge to prove readiness before supervision.
    fn wait_ready(ready: &Path) {
        for _ in 0..200 {
            if ready.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("fake edge never signalled readiness");
    }

    // WO-127@v4: verify abnormal edge teardown does not leave the child alive.
    fn pid_alive(pid: libc::pid_t) -> bool {
        unsafe { libc::kill(pid, 0) == 0 }
    }

    #[test]
    // WO-127@v4: audit an abnormal edge exit after the child has finished.
    fn abnormal_edge_exit_after_child_finished_is_an_error_with_audit() {
        let dir = scratch("after");
        let receipts = dir.join("r.jsonl");
        // The supervised command already finished before the edge dies.
        let child = Command::new("/usr/bin/true").spawn().unwrap();
        let child_pid = child.id() as libc::pid_t;
        thread::sleep(Duration::from_millis(200));
        let ready = dir.join("ready");
        let mut edge = fake_edge(&ready, "trap");
        wait_ready(&ready);

        let err = supervise(child_pid, &mut edge, Some(&receipts))
            .expect_err("an edge killed by a signal must not look like a normal run");
        let msg = err.to_string();
        assert!(msg.contains("ES edge exited abnormally"), "{msg}");
        let body = fs::read_to_string(&receipts).expect("audit record missing");
        assert!(body.contains(r#""source":"integrity""#), "{body}");
        assert!(body.contains("ES edge exited abnormally"), "{body}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    // WO-127@v4: kill the supervised child when the edge dies first.
    fn abnormal_edge_exit_with_live_child_kills_it() {
        let dir = scratch("live");
        let receipts = dir.join("r.jsonl");
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let child_pid = child.id() as libc::pid_t;
        let ready = dir.join("ready");
        let mut edge = fake_edge(&ready, "trap");
        wait_ready(&ready);

        let err = supervise(child_pid, &mut edge, Some(&receipts))
            .expect_err("edge death with a live child must fail");
        assert!(
            err.to_string()
                .contains("ES edge exited while child was running"),
            "{err}"
        );
        // Reap: a SIGKILLed child shows up as signaled, never still running.
        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(child_pid, &mut status, 0) };
        assert_eq!(r, child_pid);
        assert!(libc::WIFSIGNALED(status), "child was not killed");
        assert!(!pid_alive(child_pid));
        assert!(fs::read_to_string(&receipts)
            .unwrap_or_default()
            .contains(r#""source":"integrity""#));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    // WO-127@v4: preserve the child status after a clean edge drain.
    fn clean_edge_drain_returns_the_child_exit_code() {
        let dir = scratch("clean");
        let child = Command::new("/bin/sh")
            .args(["-c", "exit 7"])
            .spawn()
            .unwrap();
        let child_pid = child.id() as libc::pid_t;
        let ready = dir.join("ready");
        let mut edge = fake_edge(&ready, "clean");
        wait_ready(&ready);
        let code = supervise(child_pid, &mut edge, None).expect("clean drain");
        assert_eq!(code, 7);
        let _ = fs::remove_dir_all(&dir);
    }

    // WO-207@v1: an edge that exits without ever writing the ready marker. The
    // launched command, if it ran, would create `ran`; it must never appear.
    fn edge_exits_before_ready(tag: &str, edge_exit: i32) -> (anyhow::Error, bool) {
        let dir = scratch(tag);
        let ran = dir.join("ran");
        let command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("echo ran > '{}'", ran.display()),
        ];
        // WO-292@v1: no read floor in this edge-readiness check.
        // WO-328@v2: this isolated spawn test does not own an integrity record.
        let child = spawn_stopped(&command, None, None, None).expect("spawn stopped child");
        wait_until_stopped(child.pid).expect("child stopped");
        let ready = dir.join("ready");
        let mut edge = Command::new("/bin/sh")
            .args(["-c", &format!("exit {edge_exit}")])
            .spawn()
            .expect("spawn fake edge");

        let err = refuse_unless_ready(&ready, &mut edge, child.pid)
            .expect_err("an edge that never went ready must refuse the run");

        // Reap: the stopped child was killed, never resumed.
        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(child.pid, &mut status, 0) };
        assert_eq!(r, child.pid);
        assert!(libc::WIFSIGNALED(status), "child was not killed");
        assert_eq!(libc::WTERMSIG(status), libc::SIGKILL);
        assert!(!ready.exists(), "no ready marker may exist");
        let command_ran = ran.exists();
        let _ = fs::remove_dir_all(&dir);
        (err, command_ran)
    }

    #[test]
    // WO-207@v1: a failed self-mute refuses the run and the command never executes.
    fn edge_not_self_muted_refuses_and_never_resumes_the_child() {
        let (err, command_ran) = edge_exits_before_ready("nomute", EDGE_EXIT_NOT_SELF_MUTED);
        assert!(
            err.to_string().contains("could not mute its own process"),
            "{err}"
        );
        assert!(
            !command_ran,
            "the command ran although the edge never went ready"
        );
    }

    #[test]
    // WO-207@v1: a failed es_subscribe (edge exit 67) now happens before readiness.
    fn edge_subscribe_failure_refuses_and_never_resumes_the_child() {
        let (err, command_ran) = edge_exits_before_ready("nosub", 67);
        assert!(
            err.to_string().contains("ES edge exited before readiness"),
            "{err}"
        );
        assert!(
            !command_ran,
            "the command ran although the edge never went ready"
        );
    }
}

// WO-270@v1: the edge path is resolved once; the checked path is the spawned path.
#[cfg(test)]
mod pinned_edge_tests {
    use super::*;

    // WO-284@v1: locate the app that contains the pinned edge.
    // WO-284: cover nested apps and an override with no enclosing bundle.
    #[test]
    fn finds_the_enclosing_app_bundle() {
        // WO-284: the innermost app is the one whose signature must be verified.
        let bundle = Path::new("/opt/Outer.app/Contents/Helpers/bulwark_es_gate.app");
        assert_eq!(find_app_bundle(&bundle.join(ES_EDGE_REL)).unwrap(), bundle);
        assert!(find_app_bundle(Path::new("/opt/bulwark_es_gate")).is_err());
    }

    // WO-270@v1: a symlink retargeted after the first resolution does not change
    // the pinned canonical path, and that path is the link's ORIGINAL target.
    #[test]
    fn retargeting_the_link_after_pinning_does_not_change_the_spawn_path() {
        let dir = crate::test_scratch_dir("wo270-pin");
        let first = dir.join("first");
        let second = dir.join("second");
        fs::write(&first, b"a").unwrap();
        fs::write(&second, b"b").unwrap();
        let link = dir.join("edge");
        std::os::unix::fs::symlink(&first, &link).unwrap();

        let cell = std::sync::OnceLock::new();
        let checked = pinned_in(&cell, || Some(link.clone())).unwrap().clone();
        assert_eq!(checked.canonical, first.canonicalize().unwrap());
        assert_eq!(
            checked.raw, link,
            "raw keeps the configured symlink for reporting"
        );

        // The user retargets the link between the check and the spawn.
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&second, &link).unwrap();

        let spawned = pinned_in(&cell, || Some(link.clone())).unwrap();
        assert_eq!(
            spawned, &checked,
            "the spawn must use the path the refusal checked, not a re-resolution"
        );
        assert_ne!(spawned.canonical, link.canonicalize().unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    // WO-270@v1: a relative override is absolutized against the cwd before pinning.
    #[test]
    fn relative_override_is_pinned_absolute() {
        let p = pin_edge(PathBuf::from("no-such-dir-wo270/bulwark_es_gate"));
        assert!(p.raw.is_absolute(), "{}", p.raw.display());
        assert!(p.canonical.is_absolute(), "{}", p.canonical.display());
    }
}
