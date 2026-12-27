//! Remote binary auto-deploy for `bulwark ssh` (WO-18).
//!
//! The remote read gate must run on the remote kernel. This module resolves a
//! launch plan for that gate, preferring trace-minimal delivery before falling
//! back to legacy release-fetch behavior.

use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
// WO-332@v1: stage private files and hand verified descriptors to SSH.
use std::fs::{self, File};
use std::io::Seek;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
// WO-332@v1: manage local child processes and poll for stop signals.
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::Duration;

/// The release version this binary was built from. The dist-fetch path pulls the
/// matching release so local and remote never skew.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Repo whose GitHub Releases hold the published gate tarballs. Releases ship from
/// this same source repo, so the dist-fetch path pulls from its own Releases.
pub const DIST_REPO: &str = "obstalabs/bulwark";

/// Local override for the static Linux gate payload streamed to memfd or shm.
pub const STREAMABLE_GATE_ENV: &str = "BULWARK_GATE_BINARY";

// WO-311: test-only release-base override, compiled IN only under the
// `fault-injection` feature (debug-only; a release build compile_error!s on
// that feature), so a shipped binary can never be pointed at another
// download source. The dist tests use it to fetch from a loopback server.
#[cfg(feature = "fault-injection")]
pub const DIST_URL_BASE_ENV: &str = "BULWARK_TEST_DIST_URL_BASE";

const DEPLOY_DIR_PREFIX: &str = "bulwark-deploy";
const REMOTE_TMP: &str = "/tmp";
const REMOTE_SHM: &str = "/dev/shm";

/// How `bulwark ssh` is allowed to obtain the remote binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// WO-86@v1: select the most ephemeral viable remote delivery rung.
pub enum DeployMode {
    /// Choose the most ephemeral viable delivery rung.
    Auto,
    /// Require an existing remote bulwark; never deploy.
    Never,
    /// Stream a static Linux gate into an anonymous memfd and fexecve it.
    Memfd,
    /// Stream a static Linux gate into `/dev/shm` as the RAM-backed fallback.
    Shm,
    /// Force the scp-the-local-binary path; fail if it is not possible.
    Scp,
    /// Force the remote dist-fetch path.
    Dist,
}

// WO-18@v1: select and deploy a compatible remote binary before execution.
impl DeployMode {
    /// Parse the `--deploy` flag value. Unknown values return `None`.
    // WO-86@v1: recognize every selectable remote delivery rung.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "auto" => Some(DeployMode::Auto),
            "never" => Some(DeployMode::Never),
            "memfd" => Some(DeployMode::Memfd),
            "shm" => Some(DeployMode::Shm),
            "scp" => Some(DeployMode::Scp),
            "dist" => Some(DeployMode::Dist),
            _ => None,
        }
    }
}

// WO-18@v1: select and deploy a compatible remote binary before execution.
/// The remote host's OS and CPU arch, as reported by `uname -s -m`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePlatform {
    /// `uname -s`, e.g. `Linux`.
    pub os: String,
    /// `uname -m`, e.g. `x86_64` or `aarch64`.
    pub arch: String,
}

// WO-86@v1: carry the selected delivery rung and its remote execution plan.
// WO-332@v1: carry the verified gate file with the remote execution plan.
/// The resolved remote gate source and the shell fragments needed to execute it.
#[derive(Debug)]
pub struct RemoteBulwark {
    source: DeploySource,
    plain_invocation: String,
    gate_invocation: String,
    // WO-332@v1: retain the verified file across deploy rungs.
    payload: Option<GatePayload>,
    prelude: Option<String>,
    cleanup_dir: Option<String>,
    run_dir_base: &'static str,
}

// WO-348@v1: tell a gate this script stages from one that an earlier connection staged.
#[derive(Debug, Clone, Copy)]
pub struct Staging<'a> {
    // WO-348@v1: a script may remove this directory only after creating or checking it.
    pub dir: &'a str,
    // WO-348@v1: runs directly before the gate, to stage it or to check the staged one.
    pub prelude: &'a str,
    // WO-348@v1: an earlier connection's gate must outlive a passed preflight.
    pub earlier: bool,
}

// WO-348@v1: the prelude shows which connection makes the directory, so no caller says it.
impl<'a> Staging<'a> {
    /// Pair a deploy directory with the text that runs directly before the gate. It
    /// counts as made by an earlier connection unless that text starts by creating it.
    // WO-348@v1: only a script that makes the directory itself, exclusively, needs no check.
    pub(crate) fn new(dir: &'a str, prelude: &'a str) -> Self {
        Staging {
            dir,
            prelude,
            earlier: !prelude.starts_with(&remote_dir_create(dir)),
        }
    }

    /// Shell line that says whether cleanup may already remove the directory.
    // WO-348@v1: a directory that has passed its check may go at once, a new one after its mkdir.
    pub(crate) fn owned_init(&self) -> &'static str {
        if self.earlier {
            "deploy_owned=1\n"
        } else {
            "deploy_owned=\n"
        }
    }
}

// WO-332@v1: distinguish caller-provided paths from a verified, unlinked download.
#[derive(Debug)]
enum GatePayload {
    Local(PathBuf),
    Downloaded(File),
}

// WO-332@v1: open the payload for each sequential SSH consumer.
impl GatePayload {
    // WO-332@v1: rewind the verified file for the next probe or launch.
    fn open(&self) -> Result<File> {
        match self {
            Self::Local(path) => File::open(path)
                .with_context(|| format!("open streamable gate payload {}", path.display())),
            Self::Downloaded(file) => {
                // WO-332@v1: Give SSH its own descriptor for the selected file.
                let mut stream = file.try_clone().context("duplicate verified gate file")?;
                stream.rewind().context("rewind verified gate file")?;
                Ok(stream)
            }
        }
    }
}

/// Which deploy rung was selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// WO-86@v1: identify the delivery rung chosen for the remote gate.
pub enum DeploySource {
    Existing,
    Scp,
    Dist,
    Memfd,
    Shm,
}

// WO-86@v1: expose the selected remote delivery plan to the SSH launcher.
impl RemoteBulwark {
    // WO-86@v1: report which remote delivery rung was selected.
    pub fn source(&self) -> DeploySource {
        self.source
    }

    /// Invocation for non-root preflight commands such as `landlock-check`.
    // WO-85@v1: expose the transient gate invocation used before privilege escalation.
    pub fn plain_invocation(&self) -> &str {
        &self.plain_invocation
    }

    /// Invocation for the actual remote gate run, including sudo where needed.
    // WO-85@v1: expose the privileged invocation for the streamed remote gate.
    pub fn gate_invocation(&self) -> &str {
        &self.gate_invocation
    }

    // WO-85@v1: identify the static gate payload streamed over SSH.
    // WO-332@v1: hand SSH an open file so it never reopens a download path.
    pub fn open_payload(&self) -> Result<Option<File>> {
        self.payload.as_ref().map(GatePayload::open).transpose()
    }

    /// Shell prelude to run directly before the gate. It consumes the streamed
    /// payload, or checks the program that an earlier connection staged.
    // WO-85@v1: stage the streamed payload for transient remote execution.
    // WO-348@v1: an scp or dist gate has a prelude too, which only checks it.
    pub fn prelude(&self) -> Option<&str> {
        self.prelude.as_deref()
    }

    /// Remote directory the caller must remove during teardown.
    // WO-87@v1: expose the deploy directory that teardown must remove.
    pub fn cleanup_dir(&self) -> Option<&str> {
        self.cleanup_dir.as_deref()
    }

    // WO-348@v1: give both hardened scripts the directory together with its prelude.
    pub fn staging(&self) -> Option<Staging<'_>> {
        Some(Staging::new(self.cleanup_dir()?, self.prelude()?))
    }

    /// The same streamed rung staged under `preflight_id`, or `None` when the gate
    /// is installed or was staged by an earlier connection.
    // WO-348@v1: the launch must not start a gate that the preflight left behind.
    pub fn preflight_copy(&self, preflight_id: &str) -> Option<RemoteBulwark> {
        match self.source {
            DeploySource::Memfd => Some(memfd_remote(None, preflight_id)),
            DeploySource::Shm => Some(shm_remote(None, preflight_id)),
            DeploySource::Existing | DeploySource::Scp | DeploySource::Dist => None,
        }
    }

    /// Base directory for consent lanes. Memfd/shm avoid `/tmp`.
    // WO-86@v1: keep control lanes on the selected ephemeral storage rung.
    pub fn run_dir_base(&self) -> &'static str {
        self.run_dir_base
    }

    // WO-85@v1: stream a binary only for delivery rungs that consume SSH stdin.
    pub fn needs_binary_stdin(&self) -> bool {
        matches!(self.source(), DeploySource::Memfd | DeploySource::Shm)
    }
}

// WO-18@v1: select and deploy a compatible remote binary before execution.
impl RemotePlatform {
    // WO-18@v1: select and deploy a compatible remote binary before execution.
    /// Parse the output of `uname -s -m` (e.g. `"Linux x86_64"`).
    pub fn parse_uname(s: &str) -> Option<Self> {
        let mut parts = s.split_whitespace();
        let os = parts.next()?.to_string();
        let arch = parts.next()?.to_string();
        Some(RemotePlatform { os, arch })
    }
}

/// Map `uname -m` to the static musl target used for streamable gates.
// WO-84@v1: select the static musl artifact for the remote architecture.
pub fn target_triple(arch: &str) -> Result<&'static str> {
    match arch {
        "x86_64" | "amd64" => Ok("x86_64-unknown-linux-musl"),
        "aarch64" | "arm64" => Ok("aarch64-unknown-linux-musl"),
        other => Err(anyhow!(
            "no published bulwark release for arch '{other}' (supported: x86_64, aarch64)"
        )),
    }
}

// WO-18@v1: select and deploy a compatible remote binary before execution.
/// The dist release tarball name for a version + arch, matching the asset names
/// published by `release.yml` (`bulwark-<version>-<target>.tar.gz`).
pub fn dist_asset(version: &str, arch: &str) -> Result<String> {
    Ok(format!("bulwark-{version}-{}.tar.gz", target_triple(arch)?))
}

// WO-18@v1: select and deploy a compatible remote binary before execution.
/// The full download URL for a dist release asset.
pub fn dist_url(version: &str, asset: &str) -> String {
    format!("{}/v{version}/{asset}", dist_release_base())
}

// WO-311: resolve the release download base. The loopback override is compiled
// IN only under the test-only `fault-injection` feature; a default or release
// build always resolves to the published GitHub base and cannot be redirected
// at another download source. The `.sha256` URL is derived from `dist_url`, so
// it follows the same base.
fn dist_release_base() -> String {
    #[cfg(feature = "fault-injection")]
    if let Some(base) = std::env::var_os(DIST_URL_BASE_ENV) {
        let base = base.to_string_lossy();
        let base = base.trim_end_matches('/');
        if !base.is_empty() {
            return base.to_string();
        }
    }
    format!("https://github.com/{DIST_REPO}/releases/download")
}

/// Whether the LOCAL binary can be scp'd to the remote and run there: true only
/// when this build is Linux and its arch matches the remote arch. On macOS this
/// is always false (a Mach-O binary will not run on Linux), forcing dist-fetch.
// WO-18@v1: use a local binary only when it can run on the remote host.
pub fn local_can_scp(remote: &RemotePlatform) -> bool {
    if std::env::consts::OS != "linux" || remote.os != "Linux" {
        return false;
    }
    let local_arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        _ => return false,
    };
    matches!(normalized_arch(&remote.arch), Ok(a) if a == local_arch)
}

// ---- I/O layer: probing and deploying over ssh/scp ------------------------

/// Common ssh options for the non-interactive control commands: accept a
/// first-seen host key and never block on a password prompt.
const SSH_OPTS: &[&str] = &[
    "-o",
    "StrictHostKeyChecking=accept-new",
    "-o",
    "BatchMode=yes",
];

// WO-18@v1: select and deploy a compatible remote binary before execution.
/// Run `ssh <target> <remote_cmd>` and return trimmed stdout. Errors if ssh
/// itself fails to run; a non-zero remote exit yields an empty-ish result the
/// caller interprets.
fn ssh_capture(target: &str, remote_cmd: &str) -> Result<std::process::Output> {
    Command::new("ssh")
        .args(SSH_OPTS)
        .arg(target)
        .arg(remote_cmd)
        .output()
        .with_context(|| format!("cannot ssh to {target}"))
}

// WO-90@v1: exercise the streamed payload while probing remote viability.
// WO-332@v1: accept an already open payload for the streamed probe.
fn ssh_capture_with_payload(
    target: &str,
    remote_cmd: &str,
    // WO-332@v1: consume the probe descriptor opened by the caller.
    payload: File,
) -> Result<std::process::Output> {
    Command::new("ssh")
        .args(SSH_OPTS)
        .arg(target)
        .arg(remote_cmd)
        .stdin(payload)
        .output()
        .with_context(|| format!("cannot ssh to {target}"))
}

// WO-18@v1: select and deploy a compatible remote binary before execution.
/// Detect the remote OS + arch via `uname -s -m`.
pub fn detect_platform(target: &str) -> Result<RemotePlatform> {
    let out = ssh_capture(target, "uname -s -m")?;
    if !out.status.success() {
        return Err(anyhow!(
            "could not detect remote platform on {target}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let s = String::from_utf8_lossy(&out.stdout);
    RemotePlatform::parse_uname(s.trim())
        .ok_or_else(|| anyhow!("unexpected `uname -s -m` output: {:?}", s.trim()))
}

// WO-18@v1: select and deploy a compatible remote binary before execution.
/// Whether the remote already has a runnable `bulwark` on `PATH`. Returns the
/// resolved command name (`"bulwark"`) if so.
fn remote_has_bulwark(target: &str) -> bool {
    matches!(
        ssh_capture(target, "command -v bulwark"),
        Ok(o) if o.status.success() && !o.stdout.is_empty()
    )
}

// WO-84@v1: normalize remote architecture names for static artifact selection.
fn normalized_arch(arch: &str) -> Result<&'static str> {
    match arch {
        "x86_64" | "amd64" => Ok("x86_64"),
        "aarch64" | "arm64" => Ok("aarch64"),
        other => Err(anyhow!(
            "no streamable bulwark gate for arch '{other}' (supported: x86_64, aarch64)"
        )),
    }
}

// WO-85@v1: preserve loader arguments while composing the remote shell command.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

// WO-90@v1: retain the remote probe reason when a delivery rung is rejected.
fn output_reason(out: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !stderr.is_empty() {
        return stderr;
    }
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !stdout.is_empty() {
        return stdout;
    }
    format!("remote exit {:?}", out.status.code())
}

// WO-222@v2: reject a writable non-sticky parent before placing remote files.
pub(crate) fn remote_parent_check(parent: &str) -> String {
    // WO-222@v2: include BSD stat's special bits and reject unrecognized modes.
    format!(
        r#"parent_mode=$(stat -Lc %a {parent} 2>/dev/null || stat -Lf %Mp%Lp {parent}) || {{
  echo "[bulwark] cannot inspect remote directory parent {parent}" >&2
  exit 73
}}
case "$parent_mode" in
  [1357][0-7][0-7][0-7]) ;;
  [0145]|[0145][0145]|[0-7][0145][0145]|[0246][0-7][0145][0145]) ;;
  [2367]|[2367][0-7]|[0-7][2367]|[0-7][2367][0-7]|[0-7][0-7][2367]|[0246][0-7][2367][0-7]|[0246][0-7][0-7][2367])
    echo "[bulwark] unsafe remote directory parent {parent}: writable without sticky bit" >&2
    exit 73 ;;
  *)
    echo "[bulwark] unsafe remote directory parent {parent}: unexpected stat mode" >&2
    exit 73 ;;
esac"#
    )
}

// WO-222@v2: reserve a private directory without adopting an existing path.
pub(crate) fn remote_dir_create(dir: &str) -> String {
    // WO-222@v2: evaluate the shared parent before attempting the exclusive mkdir.
    let parent = dir.rsplit_once('/').expect("absolute remote directory").0;
    format!(
        r#"{parent_check}
if ! mkdir -m 700 {dir}; then
  echo "[bulwark] could not exclusively create remote dir {dir}" >&2
  exit 73
fi"#,
        parent_check = remote_parent_check(parent)
    )
}

// WO-75@v1: make remote directory names impractical to predict.
// WO-222@v2: give each capability probe and deployment independent random material.
pub(crate) fn remote_dir_token() -> Result<String> {
    // WO-222@v2: fail closed if the OS cannot supply fresh entropy.
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| anyhow!("cannot generate remote directory token: {error}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

// WO-222@v2: arm streamed deploy cleanup immediately after its exclusive mkdir.
fn streamed_prelude(dir: &str, executable: &str) -> String {
    format!(
        "{}\ndeploy_owned=1\ncat > {executable}\nchmod 700 {executable}",
        remote_dir_create(dir)
    )
}

/// Exit code of a remote script that refuses a directory or what it finds in it.
// WO-348@v1: the launcher tells a refused lane from one that has ended by this code.
pub(crate) const DIR_REFUSED_EXIT_CODE: i32 = 73;

/// Shell text that defines `private_dir DIR UID`: true only while DIR is a real
/// directory of that user with mode 0700. It leaves what it found in `dir_entry`.
/// The builders below put it in front of the check and the cleanup that use it.
// WO-348@v1: one lookup reads type, mode and owner together; a setgid parent only adds the S.
pub(crate) const PRIVATE_DIR: &str = r#"login_uid=$(id -u)
private_dir() {
  dir_entry=$(stat -c '%A uid %u' "$1" 2>/dev/null || stat -f '%Sp uid %u' "$1" 2>/dev/null) || dir_entry=missing
  case "$dir_entry" in
    "drwx------ uid $2"|"drwx--S--- uid $2") return 0 ;;
  esac
  return 1
}"#;

/// A directory that an earlier connection made, for a command of a later one.
// WO-348@v1: a command names such a directory here, and so it always comes with its check.
pub(crate) struct EarlierDir<'a> {
    // WO-348@v1: what the refusal calls the directory.
    pub(crate) name: &'a str,
    // WO-348@v1: the path to check, spelled as in the script that uses it.
    pub(crate) path: &'a str,
    // WO-348@v1: absent for a directory of the login user.
    pub(crate) owner: Option<u32>,
    // WO-348@v1: whole shell lines to run before the refusal; they leave this directory alone.
    pub(crate) on_refusal: &'a str,
}

/// Build a remote command that uses a directory made in an EARLIER connection, or two
/// of them. `body` runs only after every one has passed its check; otherwise the
/// command names the directory that did not pass and exits 73.
///
/// The invariant: a directory with our random name, in a sticky parent, that is a real
/// directory of the login user with mode 0700, cannot be replaced by another user while
/// this connection is open, because the session keeps the host from removing it. So one
/// check at the start of each connection is enough, and no connection touches the
/// directory before it.
// WO-348@v1: every such command is built here, so no caller can leave the check out.
pub(crate) fn earlier_dir_command(
    dir: &EarlierDir,
    second: Option<&EarlierDir>,
    body: &str,
) -> String {
    let mut command = PRIVATE_DIR.to_string();
    for dir in std::iter::once(dir).chain(second) {
        command.push('\n');
        command.push_str(&private_dir_check(dir));
    }
    command.push('\n');
    command.push_str(body);
    command
}

/// Shell text that refuses, by name and with exit 73, to go on unless `dir` is a
/// private directory of the login user, or of its `owner` when it names one.
// WO-348@v1: a script goes on only with the directory that an earlier connection made.
fn private_dir_check(dir: &EarlierDir) -> String {
    let EarlierDir {
        name,
        path,
        owner,
        on_refusal,
    } = dir;
    // WO-348@v1: the script itself asks who logged in, only another owner is written into it.
    let (uid, owner) = match owner {
        Some(uid) => (uid.to_string(), format!("uid {uid}")),
        None => (r#""$login_uid""#.to_string(), "the login user".to_string()),
    };
    // WO-348@v1: the caller's lines come first, and the refusal always ends the command.
    format!(
        r#"if ! private_dir {path} {uid}; then
{on_refusal}  echo "[bulwark] {name} refused: {path} is not a directory of {owner} with mode 0700 (found: $dir_entry)" >&2
  exit {DIR_REFUSED_EXIT_CODE}
fi"#
    )
}

/// The directory that an earlier connection staged the gate in.
// WO-348@v1: the chmod, the consent gate and both hardened scripts refuse it in the same words.
pub(crate) fn staged_dir<'a>(path: &'a str, on_refusal: &'a str) -> EarlierDir<'a> {
    EarlierDir {
        name: "staged gate",
        path,
        owner: None,
        on_refusal,
    }
}

/// Build a remote command around a gate that is installed, that `body` stages itself,
/// or that an earlier connection staged.
// WO-348@v1: the staging says which one it is, so the check cannot be missing for the last.
pub(crate) fn staged_command(staging: Option<Staging>, body: &str) -> String {
    match staging {
        Some(stage) if stage.earlier => {
            let body = format!("set -e\n{body}");
            earlier_dir_command(&staged_dir(stage.dir, ""), None, &body)
        }
        // WO-348@v1: a script that makes its directories itself needs the test for its cleanup.
        _ => format!("set -e\n{PRIVATE_DIR}\n{body}"),
    }
}

/// Shell text that defines `remove_private_dirs` for a cleanup trap. `dirs` is a
/// list of shell words. A directory that no longer passes stays where it is and is
/// named on stderr; one that is already gone is passed over without a word.
// WO-348@v1: cleanup removes only what is a private directory of the login user at that moment.
pub(crate) fn private_dir_removal(dirs: &str) -> String {
    // WO-348@v1: what a gate wrote with sudo can need sudo to remove.
    let remove = r#"sudo -n rm -rf "$dir" 2>/dev/null || rm -rf "$dir" 2>/dev/null || true"#;
    dir_removal(dirs, remove)
}

/// The same text for a script that runs nothing with sudo.
// WO-348@v1: the login user owns all that the preflight may remove.
pub(crate) fn plain_dir_removal(dirs: &str) -> String {
    dir_removal(dirs, r#"rm -rf "$dir" 2>/dev/null || true"#)
}

// WO-348@v1: both removals ask first, and a message that cannot be written changes no exit code.
fn dir_removal(dirs: &str, remove: &str) -> String {
    format!(
        r#"remove_private_dirs() {{
  for dir in {dirs}; do
    if private_dir "$dir" "$login_uid"; then
      {remove}
    elif [ "$dir_entry" != missing ]; then
      echo "[bulwark] cleanup skipped: $dir is not a directory of the login user with mode 0700 (found: $dir_entry)" >&2 || true
    fi
  done
}}"#
    )
}

/// Shell text that refuses, by name and with exit 73, to go on unless `program` is a
/// file of the login user.
// WO-348@v1: the gate starts only from the directory and the file that an earlier connection made.
// WO-348@v1: superseded: this text asks only for the file, the command around it for the directory.
fn staged_gate_check(program: &str) -> String {
    format!(
        r#"if [ -h {program} ] || [ ! -f {program} ] || [ ! -O {program} ]; then
  echo "[bulwark] staged gate refused: {program} is not a regular file of the login user" >&2
  exit 73
fi"#
    )
}

// WO-87@v1: remove transient deploy artifacts on every shell exit path.
// WO-222@v2: a probe can remove only a directory created by this script.
fn cleanup_trap(cleanup_dir: &str) -> String {
    format!(
        r#"deploy_owned=
cleanup() {{
  rc=$?
  trap - EXIT INT TERM HUP
  if [ -n "$deploy_owned" ]; then
    sudo -n rm -rf {cleanup_dir} 2>/dev/null || rm -rf {cleanup_dir} 2>/dev/null || true
  fi
  exit "$rc"
}}
trap cleanup EXIT INT TERM HUP"#
    )
}

// WO-92@v1: execute the memfd loader without a remote runtime dependency.
fn memfd_exec_invocation(remote_loader: &str) -> String {
    let script = r#"loader=$1; shift; exec "$loader" __memfd-exec bulwark "$@" < "$loader""#;
    format!("sh -c {} sh {remote_loader}", shell_quote(script))
}

// Probe memfd through the same sudo gate path used at launch.
// WO-94@v1: validate memfd through the same sudo path used by the gate.
fn memfd_probe_script(remote: &RemoteBulwark) -> String {
    let cleanup_dir = remote
        .cleanup_dir()
        .expect("memfd probe must have a loader cleanup dir");
    let prelude = remote
        .prelude()
        .expect("memfd probe must stage a dependency-free loader");
    format!(
        "set -e\n{}\n{}\n{} __memfd-probe\n",
        cleanup_trap(cleanup_dir),
        prelude,
        remote.gate_invocation()
    )
}

// WO-90@v1: select memfd only after its full remote path proves viable.
// WO-332@v1: probe with the same verified file the selected rung will stream.
// WO-222@v2: the memfd probe never receives the launch directory name.
fn memfd_supported(target: &str, payload: &GatePayload) -> Result<(), String> {
    // WO-222@v2: reserve a separately randomized name in the probe namespace.
    let probe_id = format!("probe-{}", remote_dir_token().map_err(|e| e.to_string())?);
    let remote = memfd_remote(None, &probe_id);
    let script = memfd_probe_script(&remote);
    // WO-332@v1: open or rewind the selected file before passing it to SSH.
    match payload.open().and_then(|file| ssh_capture_with_payload(target, &script, file)) {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "memfd/fexecve sudo probe failed; requires noninteractive sudo, Linux memfd_create/fexecve, and an executable {REMOTE_SHM} loader/control dir: {}",
            output_reason(&o)
        )),
        Err(e) => Err(e.to_string()),
    }
}

// WO-90@v1: test that the shared-memory rung is writable and executable.
// WO-222@v2: create the independent shm probe directory before staging anything.
fn shm_probe_script(probe_id: &str) -> String {
    // WO-222@v2: keep the probe directory outside the launch namespace.
    let probe_dir = format!("{REMOTE_SHM}/{DEPLOY_DIR_PREFIX}-probe-{probe_id}");
    format!(
        r#"set -e
d="{probe_dir}"
{cleanup}
{create}
deploy_owned=1
printf '%s\n' '#!/bin/sh' 'exit 0' > "$d/probe"
chmod 700 "$d/probe"
sudo -n "$d/probe"
"#,
        cleanup = cleanup_trap("$d"),
        create = remote_dir_create(&probe_dir)
    )
}

// WO-90@v1: reject a shared-memory rung that cannot execute the gate.
fn shm_supported(target: &str) -> Result<(), String> {
    // WO-222@v2: generate the shm probe name separately from the deploy ID.
    let probe_id = remote_dir_token().map_err(|e| e.to_string())?;
    match ssh_capture(target, &shm_probe_script(&probe_id)) {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "{REMOTE_SHM} is not writable and executable for the shm deploy rung (possible noexec mount): {}",
            output_reason(&o)
        )),
        Err(e) => Err(e.to_string()),
    }
}

/// scp the local `bulwark` executable to a fresh remote temp dir and return the
/// remote path. Caller must have already verified `local_can_scp`.
// WO-87@v1: return the legacy deploy directory for deterministic teardown.
fn deploy_via_scp(target: &str, deploy_id: &str) -> Result<(String, String)> {
    let local = std::env::current_exe().context("cannot locate local bulwark binary")?;
    let remote_dir = format!("{REMOTE_TMP}/{DEPLOY_DIR_PREFIX}-{VERSION}-{deploy_id}");
    let remote_bin = format!("{remote_dir}/bulwark");
    // WO-222@v2: SCP must never transfer into an existing or unsafe directory.
    let mkdir = ssh_capture(target, &remote_dir_create(&remote_dir))?;
    if !mkdir.status.success() {
        // WO-222@v2: surface the named collision or unsafe-parent refusal.
        return Err(anyhow!(
            "could not create remote dir {remote_dir}: {}",
            output_reason(&mkdir)
        ));
    }
    let status = Command::new("scp")
        .args(SSH_OPTS)
        .arg(&local)
        .arg(format!("{target}:{remote_bin}"))
        .status()
        .with_context(|| format!("cannot scp bulwark to {target}"))?;
    if !status.success() {
        return Err(anyhow!("scp of bulwark to {target} failed"));
    }
    // WO-348@v1: the chmod has a connection of its own, so it starts with the check too.
    let chmod = earlier_dir_command(
        &staged_dir(&remote_dir, ""),
        None,
        &format!("chmod +x {remote_bin}"),
    );
    let chmod = ssh_capture(target, &chmod)?;
    if !chmod.status.success() {
        // WO-348@v1: pass on the named refusal, so the user sees what was found.
        return Err(anyhow!(
            "could not chmod the deployed bulwark on {target}: {}",
            output_reason(&chmod)
        ));
    }
    Ok((remote_bin, remote_dir))
}

/// Build the remote shell snippet that fetches the dist tarball for `arch`,
/// verifies its sha256, and unpacks it. Echoes the resolved binary path on
/// success. Pure string-builder (no I/O) so it is unit-testable.
// WO-87@v1: isolate each legacy dist deployment so teardown can remove it.
pub fn dist_fetch_script(version: &str, arch: &str, deploy_id: &str) -> Result<String> {
    let asset = dist_asset(version, arch)?;
    let url = dist_url(version, &asset);
    let sha_url = format!("{url}.sha256");
    let dir = format!("{REMOTE_TMP}/{DEPLOY_DIR_PREFIX}-{version}-{deploy_id}");
    // The tarball unpacks to a dir named like the asset minus `.tar.gz`.
    let unpacked = asset.trim_end_matches(".tar.gz");
    // WO-222@v2: reserve the dist directory before fetching or unpacking files.
    Ok(format!(
        r#"set -e
{create}
cd {dir}
curl -fsSL {url} -o bulwark.tar.gz
curl -fsSL {sha_url} -o bulwark.tar.gz.sha256
# The sha256 file names the asset; verify against our downloaded tarball.
echo "$(cut -d' ' -f1 bulwark.tar.gz.sha256)  bulwark.tar.gz" | sha256sum -c -
# WO-348@v1: a root login must own what it unpacks instead of restoring the archived owner.
tar xzof bulwark.tar.gz
echo {dir}/{unpacked}/bulwark
"#,
        create = remote_dir_create(&dir)
    ))
}

/// Run the dist-fetch on the remote host and return the resolved remote binary
/// path. A checksum failure (or any step) makes the remote script exit non-zero,
/// which surfaces here as an error.
// WO-87@v1: return the fetched deploy directory for deterministic teardown.
fn deploy_via_dist(target: &str, arch: &str, deploy_id: &str) -> Result<(String, String)> {
    let script = dist_fetch_script(VERSION, arch, deploy_id)?;
    let out = ssh_capture(target, &script)?;
    if !out.status.success() {
        return Err(anyhow!(
            "dist-fetch of bulwark on {target} failed (checksum or download): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // The script echoes the resolved path on its last line.
    let path = String::from_utf8_lossy(&out.stdout)
        .lines()
        .last()
        .unwrap_or("")
        .trim()
        .to_string();
    if path.is_empty() {
        return Err(anyhow!("dist-fetch on {target} produced no binary path"));
    }
    let cleanup_dir = format!("{REMOTE_TMP}/{DEPLOY_DIR_PREFIX}-{VERSION}-{deploy_id}");
    Ok((path, cleanup_dir))
}

// WO-84@v1: accept an explicit static gate artifact for remote delivery.
fn env_streamable_gate() -> Option<PathBuf> {
    std::env::var_os(STREAMABLE_GATE_ENV).map(PathBuf::from)
}

// WO-84@v1: discover release-bundled static gate artifacts beside the CLI.
fn sibling_streamable_candidates(target: &str) -> Vec<PathBuf> {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let Some(dir) = exe.parent() else {
        return Vec::new();
    };
    vec![
        dir.join(format!("bulwark-{target}")),
        dir.join(format!("bulwark-{VERSION}-{target}"))
            .join("bulwark"),
        dir.join("gates").join(format!("bulwark-{target}")),
    ]
}

// WO-84@v1: reuse the current binary only when it is a matching static artifact.
fn current_exe_is_streamable_for(remote: &RemotePlatform) -> bool {
    if !(cfg!(target_os = "linux") && cfg!(target_env = "musl")) {
        return false;
    }
    matches!(
        normalized_arch(&remote.arch),
        Ok(remote_arch) if remote_arch == std::env::consts::ARCH
    )
}

// WO-84@v1: authenticate a downloaded static gate before streaming it.
fn sha256_hex(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

// WO-84@v1: reject a static gate artifact whose published checksum differs.
fn verify_sha256_file(tarball: &Path, sha_file: &Path) -> Result<()> {
    let expected = std::fs::read_to_string(sha_file)
        .with_context(|| format!("read {}", sha_file.display()))?
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow!("empty sha256 file {}", sha_file.display()))?
        .to_string();
    let actual = sha256_hex(tarball)?;
    if actual != expected {
        return Err(anyhow!(
            "checksum mismatch for {}: expected {expected}, got {actual}",
            tarball.display()
        ));
    }
    Ok(())
}

// WO-332@v1: own only the directory created for this download.
struct DownloadDir(PathBuf);

// WO-332@v1: create and remove the private staging directory as one scoped resource.
impl DownloadDir {
    // WO-332@v1: use an exclusive mkdir with an unpredictable name and private mode.
    fn create() -> Result<Self> {
        let mut token = [0; 16];
        getrandom::getrandom(&mut token)
            .map_err(|error| anyhow!("cannot generate gate download directory name: {error}"))?;
        // WO-332@v1: Use a fixed-length filesystem-safe suffix.
        let suffix: String = token.iter().map(|byte| format!("{byte:02x}")).collect();
        // WO-332@v1: Keep new names outside the legacy cache namespace.
        let path = std::env::temp_dir().join(format!("bulwark-gate-{suffix}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .with_context(|| {
                format!("create private gate download directory {}", path.display())
            })?;
        // WO-332@v1: own the path before restoring owner permissions masked by umask.
        let dir = Self(path);
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("set permissions on {}", dir.0.display()))?;
        Ok(dir)
    }

    // WO-332@v1: report cleanup failures with the directory that needs attention.
    fn close(mut self) -> Result<()> {
        self.remove()?;
        self.0.clear();
        Ok(())
    }

    // WO-332@v1: use the same path-aware cleanup for success and failure.
    fn remove(&self) -> Result<()> {
        match fs::remove_dir_all(&self.0) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error)
                .with_context(|| format!("remove gate download directory {}", self.0.display())),
        }
    }
}

// WO-332@v1: clean up partial downloads and errors during verification or unpacking.
impl Drop for DownloadDir {
    // WO-332@v1: surface any filesystem error that prevented cleanup.
    fn drop(&mut self) {
        if self.0.as_os_str().is_empty() {
            return;
        }
        if let Err(error) = self.remove() {
            eprintln!("[bulwark] {error:#}");
        }
    }
}

// WO-332@v1: scope the existing SSH stop handler to the lifetime of named download files.
struct DownloadSignals(Vec<(libc::c_int, libc::sigaction)>);

// WO-332@v1: save the previous signal actions, including on partial installation.
impl DownloadSignals {
    // WO-332@v1: catch termination before creating the staging directory.
    fn install() -> Result<Self> {
        let mut signals = Self(Vec::new());
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // WO-332@v1: Save each old action before recording the replacement.
            let mut previous = unsafe { std::mem::zeroed() };
            crate::set_ssh_stop_handler(signal, &mut previous)
                .context("install gate download stop handler")?;
            signals.0.push((signal, previous));
        }
        Ok(signals)
    }
}

// WO-332@v1: restore ordinary SSH setup signal behavior once named files are gone.
impl Drop for DownloadSignals {
    // WO-332@v1: restore all successfully replaced signal actions.
    fn drop(&mut self) {
        for (signal, action) in &self.0 {
            unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
    }
}

// WO-332@v1: prevent retries or other deploy rungs after a stop during download.
fn check_download_stop() -> Result<()> {
    anyhow::ensure!(
        crate::SSH_STOP_SIGNAL.load(Ordering::SeqCst) == 0,
        "gate download interrupted"
    );
    Ok(())
}

// WO-84@v1: fail artifact preparation when a local release command fails.
// WO-332@v1: stop and reap the download or unpack command before removing its files.
fn run_local(cmd: &mut Command, label: &str) -> Result<()> {
    check_download_stop()?;
    // WO-332@v1: include unpacker subprocesses in cancellation.
    let mut child = cmd
        .stdin(Stdio::null())
        .process_group(0)
        .spawn()
        .with_context(|| format!("run local {label}"))?;
    loop {
        if let Err(error) = check_download_stop() {
            unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
            child
                .wait()
                .with_context(|| format!("reap local {label}"))?;
            return Err(error);
        }
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("wait for local {label}"))?
        {
            anyhow::ensure!(status.success(), "local {label} exited {status}");
            return check_download_stop();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

// WO-340@v2: make the announcement's source label testable without a download.
fn gate_download_host(url: &str) -> &str {
    // WO-340@v2: distinguish local files from network URLs, which allow up to three scheme slashes.
    let address = match url.find([':', '/', '?', '#', '@']) {
        Some(end) if url[end..].starts_with(":/") => {
            if url[..end].eq_ignore_ascii_case("file") {
                return "a local file";
            }
            url[end..]
                .strip_prefix(":///")
                .or_else(|| url[end..].strip_prefix("://"))
                .unwrap_or(&url[end + 2..])
        }
        _ => url,
    };
    // WO-340@v2: stop at the authority boundary before removing any user information.
    let authority = address.split(['/', '?', '#']).next().unwrap_or_default();
    authority
        .rsplit('@')
        .next()
        // WO-340@v2: omit the delimiter when an empty port selects the default port.
        .map(|host| host.strip_suffix(':').unwrap_or(host))
        .filter(|host| !host.is_empty())
        .unwrap_or("an unknown host")
}

// WO-84@v1: fetch and verify the matching static gate artifact locally.
// WO-332@v1: stage a single verified download in a fresh private directory.
fn fetch_streamable_gate(version: &str, target: &str) -> Result<GatePayload> {
    let asset = format!("bulwark-{version}-{target}.tar.gz");
    let url = dist_url(version, &asset);
    let sha_url = format!("{url}.sha256");
    // WO-332@v1: derive the announced host from the same URL passed to curl.
    // WO-340@v2: isolate source formatting from the download arguments.
    let host = gate_download_host(&url);
    // WO-332@v1: keep handlers installed until the staging directory has been removed.
    let _signals = DownloadSignals::install()?;
    check_download_stop()?;
    // WO-332@v1: keep all intermediate files inside the private directory.
    let dir = DownloadDir::create()?;
    let tarball = dir.0.join(&asset);
    let sha_file = dir.0.join(format!("{asset}.sha256"));
    let binary = dir
        .0
        .join(asset.trim_end_matches(".tar.gz"))
        .join("bulwark");

    // WO-332@v1: tell the operator about the release contact before starting curl.
    check_download_stop()?;
    eprintln!("[bulwark] fetching static Linux gate {asset} from {host}; set BULWARK_GATE_BINARY or pass --deploy never to avoid this download");
    run_local(
        Command::new("curl")
            .args(["-fsSL", &url, "-o"])
            .arg(&tarball),
        "curl streamable gate",
    )?;
    run_local(
        Command::new("curl")
            .args(["-fsSL", &sha_url, "-o"])
            .arg(&sha_file),
        "curl streamable gate checksum",
    )?;
    verify_sha256_file(&tarball, &sha_file)?;
    run_local(
        Command::new("tar")
            .arg("xzf")
            .arg(&tarball)
            .arg("-C")
            .arg(&dir.0),
        "untar streamable gate",
    )?;
    // WO-332@v1: let SSH stream the verified inode after all staging names are gone.
    let file =
        File::open(&binary).with_context(|| format!("open unpacked gate {}", binary.display()))?;
    dir.close()?;
    Ok(GatePayload::Downloaded(file))
}

// WO-84@v1: resolve a verified static gate payload for the remote platform.
// WO-332@v1: return either a local path or the open verified download.
fn streamable_gate(platform: &RemotePlatform) -> Result<GatePayload> {
    if platform.os != "Linux" {
        return Err(anyhow!("memfd/shm deploy only supports Linux remotes"));
    }
    let target = target_triple(&platform.arch)?;

    if let Some(path) = env_streamable_gate() {
        if path.exists() {
            // WO-332@v1: defer opening the explicit override until streaming.
            return Ok(GatePayload::Local(path));
        }
        return Err(anyhow!(
            "{STREAMABLE_GATE_ENV} points to missing file {}",
            path.display()
        ));
    }

    for candidate in sibling_streamable_candidates(target) {
        if candidate.exists() {
            // WO-332@v1: keep an installed sibling as a reusable local path.
            return Ok(GatePayload::Local(candidate));
        }
    }

    // WO-332@v1: reuse the running executable when it matches the remote.
    if current_exe_is_streamable_for(platform) {
        return std::env::current_exe()
            .map(GatePayload::Local)
            .context("locate current static bulwark executable");
    }

    // WO-332@v1: catch a stop received just before restoring the original handlers.
    let download = fetch_streamable_gate(VERSION, target);
    check_download_stop()?;
    download.with_context(|| format!("prepare local static gate payload for {target}"))
}

// WO-92@v1: stage a dependency-free loader that executes the gate from memfd.
// WO-332@v1: allow building the probe script without owning its payload.
fn memfd_remote(payload: Option<GatePayload>, deploy_id: &str) -> RemoteBulwark {
    let remote_dir = format!("{REMOTE_SHM}/{DEPLOY_DIR_PREFIX}-{VERSION}-{deploy_id}");
    let remote_loader = format!("{remote_dir}/bulwark-loader");
    // WO-222@v2: reserve the loader directory before accepting the payload.
    let prelude = streamed_prelude(&remote_dir, &remote_loader);
    // No remote Python/runtime dependency; the streamed static gate
    // becomes the tiny loader that copies itself into memfd and fexecve's it.
    let plain_invocation = memfd_exec_invocation(&remote_loader);
    let gate_invocation = format!("sudo -n {plain_invocation}");
    RemoteBulwark {
        source: DeploySource::Memfd,
        plain_invocation,
        gate_invocation,
        // WO-332@v1: a probe plan can omit the payload.
        payload,
        prelude: Some(prelude),
        cleanup_dir: Some(remote_dir),
        run_dir_base: REMOTE_SHM,
    }
}

// WO-86@v1: stage the static gate on the shared-memory fallback rung.
// WO-332@v1: retain the resolved gate across the shared-memory launch.
// WO-348@v1: a preflight copy is built without owning the payload.
fn shm_remote(payload: Option<GatePayload>, deploy_id: &str) -> RemoteBulwark {
    let remote_dir = format!("{REMOTE_SHM}/{DEPLOY_DIR_PREFIX}-{VERSION}-{deploy_id}");
    let remote_bin = format!("{remote_dir}/bulwark");
    // WO-222@v2: reserve the gate directory before accepting the payload.
    let prelude = streamed_prelude(&remote_dir, &remote_bin);
    RemoteBulwark {
        source: DeploySource::Shm,
        plain_invocation: remote_bin.clone(),
        gate_invocation: format!("sudo -n {remote_bin}"),
        // WO-332@v1: hold the payload until the shared-memory bootstrap reads it.
        // WO-348@v1: a preflight copy borrows it from the launch plan instead.
        payload,
        prelude: Some(prelude),
        cleanup_dir: Some(remote_dir),
        run_dir_base: REMOTE_SHM,
    }
}

// WO-87@v1: retain legacy deploy paths and their teardown directories.
// WO-332@v1: keep path-based delivery independent of local download files.
// WO-348@v1: every script that uses a staged path first checks its directory.
pub(crate) fn path_remote(
    source: DeploySource,
    path: String,
    cleanup_dir: Option<String>,
) -> RemoteBulwark {
    // WO-348@v1: an installed gate has no deploy directory and so no check.
    let prelude = cleanup_dir.is_some().then(|| staged_gate_check(&path));
    RemoteBulwark {
        source,
        plain_invocation: path.clone(),
        gate_invocation: format!("sudo {path}"),
        // WO-332@v1: installed or copied gates need no stdin payload.
        payload: None,
        // WO-348@v1: consent and hardened scripts run it directly before the gate.
        prelude,
        cleanup_dir,
        run_dir_base: REMOTE_TMP,
    }
}

/// Resolve a runnable remote `bulwark`, honoring the deploy mode. Returns the
/// shell plan the launcher should invoke.
// WO-86@v1: walk the delivery ladder from the most ephemeral viable rung.
// WO-332@v1: resolve the local streamed payload once for both auto rungs.
pub fn resolve_remote_bulwark(
    target: &str,
    mode: DeployMode,
    deploy_id: &str,
) -> Result<RemoteBulwark> {
    // `never`: require an existing remote binary, deploy nothing.
    if mode == DeployMode::Never {
        if remote_has_bulwark(target) {
            return Ok(path_remote(
                DeploySource::Existing,
                "bulwark".to_string(),
                None,
            ));
        }
        return Err(anyhow!(
            "no bulwark on {target} and --deploy never set; install it or use --deploy auto"
        ));
    }

    let platform = detect_platform(target)?;

    match mode {
        DeployMode::Memfd => {
            // WO-332@v1: resolve one payload for this explicit rung.
            let payload = streamable_gate(&platform)?;
            // WO-222@v2: the capability probe does not receive the deploy ID.
            if let Err(reason) = memfd_supported(target, &payload) {
                return Err(anyhow!(
                    "--deploy memfd requested but {target} cannot run the dependency-free memfd/fexecve loader: {reason}"
                ));
            }
            eprintln!("[bulwark] deploy rung: memfd on {target}");
            // WO-332@v1: carry the probed payload into the launch plan.
            Ok(memfd_remote(Some(payload), deploy_id))
        }
        DeployMode::Shm => {
            if let Err(reason) = shm_supported(target) {
                return Err(anyhow!(
                    "--deploy shm requested but {target} has no writable and executable {REMOTE_SHM} rung: {reason}"
                ));
            }
            // WO-332@v1: resolve one payload for this explicit rung.
            let payload = streamable_gate(&platform)?;
            eprintln!("[bulwark] deploy rung: /dev/shm on {target}");
            // WO-348@v1: hold the payload for the preflight and for the launch.
            Ok(shm_remote(Some(payload), deploy_id))
        }
        DeployMode::Scp => {
            if !local_can_scp(&platform) {
                return Err(anyhow!(
                    "--deploy scp requested but local {}/{} cannot run on remote {}/{}",
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    platform.os,
                    platform.arch
                ));
            }
            eprintln!("[bulwark] deploying local bulwark to {target} via scp");
            let (path, cleanup_dir) = deploy_via_scp(target, deploy_id)?;
            Ok(path_remote(DeploySource::Scp, path, Some(cleanup_dir)))
        }
        DeployMode::Dist => {
            eprintln!(
                "[bulwark] WARNING: --deploy dist is a last-resort fallback; it fetches on the remote and leaves traces until teardown"
            );
            eprintln!("[bulwark] fetching bulwark v{VERSION} on {target} from dist");
            let (path, cleanup_dir) = deploy_via_dist(target, &platform.arch, deploy_id)?;
            Ok(path_remote(DeploySource::Dist, path, Some(cleanup_dir)))
        }
        DeployMode::Auto => {
            // WO-332@v1: reuse either the verified file or the failure for the shm rung.
            let payload = streamable_gate(&platform);
            check_download_stop()?;
            match payload {
                // WO-222@v2: keep the automatic probe independent of the launch name.
                Ok(ref artifact) => match memfd_supported(target, artifact) {
                    Ok(()) => {
                        eprintln!("[bulwark] deploy rung: memfd on {target}");
                        // WO-332@v1: move the probed payload into the selected plan.
                        return payload.map(|file| memfd_remote(Some(file), deploy_id));
                    }
                    Err(reason) => {
                        eprintln!("[bulwark] WARN memfd rung unavailable: {reason}");
                    }
                },
                Err(ref e) => {
                    // WO-332@v1: report the full preparation error and retain it for fallback.
                    eprintln!("[bulwark] WARN streamable gate unavailable for memfd/shm: {e:#}");
                }
            }
            match shm_supported(target) {
                // WO-332@v1: use the saved preparation result without fetching again.
                Ok(()) => match payload {
                    Ok(payload) => {
                        eprintln!("[bulwark] deploy rung: /dev/shm on {target}");
                        // WO-348@v1: hold the payload for the preflight and for the launch.
                        return Ok(shm_remote(Some(payload), deploy_id));
                    }
                    Err(e) => {
                        // WO-332@v1: retain the underlying download error in the warning.
                        eprintln!("[bulwark] WARN /dev/shm rung unavailable: {e:#}");
                    }
                },
                Err(reason) => {
                    eprintln!("[bulwark] WARN /dev/shm rung unavailable: {reason}");
                }
            }
            if remote_has_bulwark(target) {
                eprintln!("[bulwark] deploy rung: existing remote bulwark on {target}");
                return Ok(path_remote(
                    DeploySource::Existing,
                    "bulwark".to_string(),
                    None,
                ));
            }
            eprintln!(
                "[bulwark] WARNING: dist is the last-resort deploy rung and leaves remote traces until teardown"
            );
            eprintln!("[bulwark] fetching bulwark v{VERSION} on {target} from dist");
            let (path, cleanup_dir) = deploy_via_dist(target, &platform.arch, deploy_id)?;
            Ok(path_remote(DeploySource::Dist, path, Some(cleanup_dir)))
        }
        DeployMode::Never => unreachable!("handled above"),
    }
}

// WO-18@v1: select and deploy a compatible remote binary before execution.
#[cfg(test)]
mod tests {
    use super::*;

    // WO-340@v2: cover local files, a third slash, credentials, and both authority delimiters.
    #[test]
    fn gate_download_host_announces_the_source_without_credentials() {
        for (url, expected) in [
            ("https:///x", "x"),
            ("file:///x", "a local file"),
            ("https://user:pass@example.test:8443/x", "example.test:8443"),
            (
                "https://example.test?next=user:pass@other.test/x",
                "example.test",
            ),
            (
                "https://example.test#user:pass@other.test/x",
                "example.test",
            ),
            // WO-340@v2: cover empty ports, alternate URL forms, and an absent host.
            ("https://example.test:/x", "example.test"),
            ("https://user:pass@example.test:/x", "example.test"),
            ("https://[::1]:/x", "[::1]"),
            ("example.test?next=https://other.test", "example.test"),
            ("https:/example.test/x", "example.test"),
            ("https://user:pass@/x", "an unknown host"),
        ] {
            // WO-340@v2: keep the input URL out of the assertion message.
            assert_eq!(gate_download_host(url), expected);
        }
    }

    // WO-222@v2: exercise native stat and force the BSD fallback on every test host.
    #[test]
    fn remote_parent_check_accepts_only_safe_directory_modes() {
        use std::os::unix::fs::PermissionsExt;

        // WO-222@v2: isolate mode changes from shared temporary directories.
        let parent = crate::test_scratch_dir("remote-parent");
        // WO-222@v2: check the generated shell against the scratch directory.
        let check = remote_parent_check(".");
        for (mode, bsd_mode, accepted) in [
            (0o1777, "1777", true),
            (0o0755, "0755", true),
            (0o0777, "0777", false),
            (0o0775, "0775", false),
        ] {
            fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
            // WO-222@v2: model BSD stat's permission-only and combined formats.
            let bsd_stat = format!(
                "stat() {{ case \"$2\" in %Lp) printf '%s\\n' '{:03o}';; %Mp%Lp) printf '%s\\n' '{bsd_mode}';; *) return 1;; esac; }}\n",
                mode & 0o777
            );
            for setup in ["", &bsd_stat] {
                // WO-222@v2: check the exit status and the named parent diagnostic.
                let output = Command::new("/bin/sh")
                    .args(["-c", &format!("{setup}{check}")])
                    .current_dir(&parent)
                    .output()
                    .unwrap();
                assert_eq!(
                    output.status.code(),
                    Some(if accepted { 0 } else { 73 }),
                    "{mode:o}: {output:?}"
                );
                if !accepted {
                    assert!(String::from_utf8_lossy(&output.stderr)
                        .contains("unsafe remote directory parent ."));
                }
            }
        }
        for mode in ["", "garbage", "garbage755"] {
            // WO-222@v2: a successful stat with malformed output must still refuse.
            let output = Command::new("/bin/sh")
                .args([
                    "-c",
                    &format!("stat() {{ printf '%s\\n' '{mode}'; }}\n{check}"),
                ])
                .current_dir(&parent)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(73), "{mode:?}: {output:?}");
            assert!(String::from_utf8_lossy(&output.stderr)
                .contains("unsafe remote directory parent ."));
        }
        fs::remove_dir(parent).unwrap();
    }

    // WO-222@v2: execute both generated probes with real filesystem operations and a sudo double.
    #[test]
    fn streamed_probes_reserve_safe_parents_and_clean_only_owned_directories() {
        use std::os::unix::fs::PermissionsExt;

        // WO-222@v2: use the memfd plan's real staging and invocation shell.
        let memfd = memfd_remote(None, "probe42");
        for (script, path) in [
            (memfd_probe_script(&memfd), memfd.cleanup_dir().unwrap()),
            (
                shm_probe_script("probe42"),
                "/dev/shm/bulwark-deploy-probe-probe42",
            ),
        ] {
            for case in ["collision", "unsafe-parent", "success", "failed-probe"] {
                // WO-222@v2: map shared memory to an executable, unprivileged scratch parent.
                let root = crate::test_scratch_dir("deploy-probe");
                // WO-340@v2: select safe and unsafe parent modes independently of the test umask.
                let mode = if case == "unsafe-parent" {
                    0o0775
                } else {
                    0o0755
                };
                fs::set_permissions(&root, fs::Permissions::from_mode(mode)).unwrap();
                // WO-222@v2: locate the probe directory after remapping its parent.
                let dir = root.join(Path::new(path).file_name().unwrap());
                if case == "collision" {
                    fs::create_dir(&dir).unwrap();
                    fs::write(dir.join("sentinel"), "untouched").unwrap();
                }
                // WO-222@v2: the streamed loader is a harmless executable standing in for memfd.
                let payload = root.join("payload");
                fs::write(&payload, "#!/bin/sh\nexit 0\n").unwrap();
                // WO-222@v2: run the staged executable and optionally fail after it runs.
                let sudo = r#"sudo() {
    shift
    if [ "$1" = rm ]; then "$@"; return; fi
    printf 'probe invoked\n'
    "$@" || return
    [ "$PROBE_CASE" != failed-probe ] || return 42
}"#;
                // WO-222@v2: even an inherited armed flag cannot delete a foreign path.
                let output = Command::new("/bin/sh")
                    .args([
                        "-c",
                        &format!("{sudo}\n{}", script.replace(REMOTE_SHM, ".")),
                    ])
                    .env("deploy_owned", "1")
                    .env("PROBE_CASE", case)
                    .current_dir(&root)
                    .stdin(fs::File::open(payload).unwrap())
                    .output()
                    .unwrap();
                match case {
                    "collision" | "unsafe-parent" => {
                        assert_eq!(output.status.code(), Some(73), "{case}: {output:?}");
                        assert!(output.stdout.is_empty(), "{case}: {output:?}");
                        if case == "collision" {
                            assert_eq!(fs::read(dir.join("sentinel")).unwrap(), b"untouched");
                            assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
                        } else {
                            assert!(!dir.exists(), "{case}: {output:?}");
                        }
                    }
                    _ => {
                        assert_eq!(
                            output.status.code(),
                            Some(if case == "success" { 0 } else { 42 }),
                            "{case}: {output:?}"
                        );
                        assert_eq!(output.stdout, b"probe invoked\n");
                        assert!(!dir.exists(), "{case}: leaked {dir:?}");
                    }
                }
                fs::remove_dir_all(root).unwrap();
            }
        }
    }

    // WO-311: serialize the tests that read or mutate the process-wide
    // release-base override so the override test cannot race the pinned-URL
    // assertions under a fault-injection build.
    static DIST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    // WO-86@v1: keep every delivery rung selectable by its CLI value.
    fn deploy_mode_parses_known_values() {
        assert_eq!(DeployMode::parse("auto"), Some(DeployMode::Auto));
        assert_eq!(DeployMode::parse("never"), Some(DeployMode::Never));
        assert_eq!(DeployMode::parse("memfd"), Some(DeployMode::Memfd));
        assert_eq!(DeployMode::parse("shm"), Some(DeployMode::Shm));
        assert_eq!(DeployMode::parse("scp"), Some(DeployMode::Scp));
        assert_eq!(DeployMode::parse("dist"), Some(DeployMode::Dist));
        assert_eq!(DeployMode::parse("nonsense"), None);
    }

    // WO-18@v1: select and deploy a compatible remote binary before execution.
    #[test]
    fn parse_uname_splits_os_and_arch() {
        let p = RemotePlatform::parse_uname("Linux x86_64").unwrap();
        assert_eq!(p.os, "Linux");
        assert_eq!(p.arch, "x86_64");
        assert!(RemotePlatform::parse_uname("").is_none());
    }

    #[test]
    // WO-84@v1: keep architecture aliases mapped to static musl targets.
    fn target_triple_maps_known_arches() {
        assert_eq!(
            target_triple("x86_64").unwrap(),
            "x86_64-unknown-linux-musl"
        );
        assert_eq!(target_triple("amd64").unwrap(), "x86_64-unknown-linux-musl");
        assert_eq!(
            target_triple("aarch64").unwrap(),
            "aarch64-unknown-linux-musl"
        );
        assert_eq!(
            target_triple("arm64").unwrap(),
            "aarch64-unknown-linux-musl"
        );
        assert!(target_triple("riscv64").is_err());
    }

    #[test]
    // WO-84@v1: keep static release asset names aligned with their targets.
    fn dist_asset_matches_release_naming() {
        assert_eq!(
            dist_asset("0.5.0", "x86_64").unwrap(),
            "bulwark-0.5.0-x86_64-unknown-linux-musl.tar.gz"
        );
        assert_eq!(
            dist_asset("0.5.0", "aarch64").unwrap(),
            "bulwark-0.5.0-aarch64-unknown-linux-musl.tar.gz"
        );
        assert!(dist_asset("0.5.0", "mips").is_err());
    }

    #[test]
    // WO-18@v1: keep remote bootstrap downloads pinned to the matching release.
    fn dist_url_points_at_tagged_release() {
        // WO-311: share the override lock so a concurrent override test cannot
        // redirect this pinned-URL assertion.
        let _guard = DIST_ENV_LOCK.lock().unwrap();
        let url = dist_url("0.5.0", "bulwark-0.5.0-x86_64-unknown-linux-musl.tar.gz");
        assert_eq!(
            url,
            "https://github.com/obstalabs/bulwark/releases/download/v0.5.0/bulwark-0.5.0-x86_64-unknown-linux-musl.tar.gz"
        );
    }

    #[test]
    // WO-311: a DEFAULT build must ignore the release-base override — the
    // override code is compiled out, so a shipped binary can never be pointed
    // at another download source even with the variable set.
    #[cfg(not(feature = "fault-injection"))]
    fn dist_url_ignores_override_in_default_build() {
        std::env::set_var("BULWARK_TEST_DIST_URL_BASE", "http://127.0.0.1:9");
        let url = dist_url("0.5.0", "asset.tar.gz");
        std::env::remove_var("BULWARK_TEST_DIST_URL_BASE");
        assert_eq!(
            url,
            "https://github.com/obstalabs/bulwark/releases/download/v0.5.0/asset.tar.gz"
        );
    }

    #[test]
    // WO-311: under the test-only feature, the override redirects BOTH the
    // asset URL and the derived `.sha256` URL to the loopback release base.
    #[cfg(feature = "fault-injection")]
    fn dist_url_honors_override_under_test_feature() {
        let _guard = DIST_ENV_LOCK.lock().unwrap();
        std::env::set_var(DIST_URL_BASE_ENV, "http://127.0.0.1:9/");
        let url = dist_url("0.5.0", "asset.tar.gz");
        let script = dist_fetch_script("0.5.0", "x86_64", "abc123").unwrap();
        std::env::remove_var(DIST_URL_BASE_ENV);
        assert_eq!(url, "http://127.0.0.1:9/v0.5.0/asset.tar.gz");
        assert!(script
            .contains("http://127.0.0.1:9/v0.5.0/bulwark-0.5.0-x86_64-unknown-linux-musl.tar.gz"));
        assert!(script.contains(
            "http://127.0.0.1:9/v0.5.0/bulwark-0.5.0-x86_64-unknown-linux-musl.tar.gz.sha256"
        ));
    }

    #[test]
    // WO-18@v1: verify remote bootstrap artifacts before exposing their path.
    fn dist_fetch_script_verifies_checksum_and_echoes_path() {
        // WO-311: share the override lock so a concurrent override test cannot
        // redirect this checksum-script assertion.
        let _guard = DIST_ENV_LOCK.lock().unwrap();
        let s = dist_fetch_script("0.5.0", "x86_64", "abc123").unwrap();
        // Pulls both the tarball and its sha256, and verifies with sha256sum -c.
        assert!(s.contains("bulwark-0.5.0-x86_64-unknown-linux-musl.tar.gz"));
        assert!(s.contains("/tmp/bulwark-deploy-0.5.0-abc123"));
        assert!(s.contains("sha256sum -c -"));
        assert!(s.contains("set -e")); // any failed step aborts
                                       // Echoes the resolved binary path as the last line for the caller.
        assert!(s.contains("/bulwark"));
        // WO-348@v1: the unpacked gate belongs to whoever unpacks it, also for a root login.
        assert!(s.contains("\ntar xzof bulwark.tar.gz\n"));
        assert!(dist_fetch_script("0.5.0", "sparc", "abc123").is_err());
    }

    #[test]
    // WO-92@v1: keep memfd execution independent of remote runtime packages.
    // WO-332@v1: exercise the updated plan with a local path.
    fn memfd_invocation_uses_dependency_free_fexecve_loader() {
        let r = memfd_remote(
            Some(GatePayload::Local(PathBuf::from("/tmp/static-bulwark"))),
            "run42",
        );
        assert_eq!(r.source(), DeploySource::Memfd);
        assert!(r.needs_binary_stdin());
        assert!(!r.gate_invocation().contains("python3"));
        assert!(r.gate_invocation().contains("__memfd-exec"));
        assert!(r.gate_invocation().contains("bulwark-loader"));
        assert!(r
            .prelude()
            .unwrap()
            .contains("cat > /dev/shm/bulwark-deploy-"));
        let expected_cleanup = format!("/dev/shm/bulwark-deploy-{VERSION}-run42");
        assert_eq!(r.cleanup_dir(), Some(expected_cleanup.as_str()));
        assert_eq!(r.run_dir_base(), "/dev/shm");
    }

    #[test]
    // WO-94@v1: keep the memfd probe on the gate's sudo execution path.
    // WO-332@v1: verify the probe command can be built before opening stdin.
    fn memfd_probe_exercises_loader_and_removes_probe_dir() {
        let r = memfd_remote(None, "probe42");
        let s = memfd_probe_script(&r);
        assert!(s.contains("trap cleanup EXIT INT TERM HUP"));
        assert!(s.contains(r.gate_invocation()));
        assert!(s.contains("sudo -n"));
        assert!(s.contains("__memfd-exec"));
        assert!(s.contains("__memfd-probe"));
        assert!(s.contains("rm -rf /dev/shm/bulwark-deploy-"));
        assert!(!s.contains("python3"));
    }

    #[test]
    // WO-90@v1: detect a shared-memory mount that cannot execute the gate.
    fn shm_probe_executes_from_dev_shm_to_detect_noexec() {
        // WO-222@v2: verify the separately generated probe name is used.
        let s = shm_probe_script("probe42");
        assert!(s.contains("/dev/shm/bulwark-deploy-probe-probe42"));
        assert!(s.contains("chmod 700 \"$d/probe\""));
        assert!(s.contains("sudo -n \"$d/probe\""));
        assert!(s.contains("rm -rf $d"));
    }

    #[test]
    // WO-86@v1: write the payload before invoking the shared-memory fallback.
    // WO-332@v1: verify shared-memory staging with the resolved payload type.
    fn shm_remote_writes_payload_before_exec() {
        let r = shm_remote(
            // WO-348@v1: pass the payload the way the launch plan does.
            Some(GatePayload::Local(PathBuf::from("/tmp/static-bulwark"))),
            "run42",
        );
        assert_eq!(r.source(), DeploySource::Shm);
        assert!(r.needs_binary_stdin());
        let prelude = r.prelude().unwrap();
        assert!(prelude.contains("cat > /dev/shm/bulwark-deploy-"));
        assert!(prelude.contains("chmod 700"));
        let expected_cleanup = format!("/dev/shm/bulwark-deploy-{VERSION}-run42");
        assert_eq!(r.cleanup_dir(), Some(expected_cleanup.as_str()));
    }

    // WO-348@v1: a streamed preflight and its launch never name each other's directory.
    #[test]
    fn preflight_copy_is_staged_apart_from_the_launch() {
        for launch in [memfd_remote(None, "launch"), shm_remote(None, "launch")] {
            // WO-348@v1: the copy has to check the same rung that the launch will use.
            let copy = launch.preflight_copy("preflight").unwrap();
            assert_eq!(copy.source(), launch.source());
            // WO-348@v1: compare what each of the two scripts is told to stage.
            let (theirs, ours) = (launch.staging().unwrap(), copy.staging().unwrap());
            assert!(!theirs.earlier && !ours.earlier);
            assert!(!ours.prelude.contains(theirs.dir));
            assert!(!theirs.prelude.contains(ours.dir));
        }
        // WO-348@v1: an installed gate is never staged, so there is nothing to copy or check.
        let installed = path_remote(DeploySource::Existing, "bulwark".into(), None);
        assert!(installed.staging().is_none());
        assert!(installed.preflight_copy("preflight").is_none());
        // WO-348@v1: a copied gate stays where the earlier connection put it.
        let copied = path_remote(
            DeploySource::Scp,
            "/tmp/d/bulwark".into(),
            Some("/tmp/d".into()),
        );
        assert!(copied.staging().unwrap().earlier);
        assert!(copied.preflight_copy("preflight").is_none());
    }

    // WO-18@v1: select and deploy a compatible remote binary before execution.
    #[test]
    fn local_can_scp_rejects_cross_os() {
        // A macOS host can never scp-and-run on Linux, regardless of arch.
        let linux_x86 = RemotePlatform {
            os: "Linux".into(),
            arch: "x86_64".into(),
        };
        let expected =
            std::env::consts::OS == "linux" && matches!(std::env::consts::ARCH, "x86_64");
        assert_eq!(local_can_scp(&linux_x86), expected);

        // A non-Linux remote is never scp-compatible from any local OS.
        let darwin = RemotePlatform {
            os: "Darwin".into(),
            arch: "arm64".into(),
        };
        assert!(!local_can_scp(&darwin));
    }
}
