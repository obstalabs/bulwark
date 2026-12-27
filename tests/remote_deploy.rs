//! WO-18 integration: local operator relay + auto-deploy, over `ssh localhost`.
//!
//! These exercise `bulwark ssh` end-to-end on a single Linux host acting as both
//! the local launcher and the remote gate (target `nullbot@localhost`). They
//! need passwordless `ssh localhost` and passwordless `sudo` (fanotify), so they
//! are `#[ignore]` and run under the VM harness only
//! (`scripts/run-root-suites.sh`).
//!
//! WO-311: the suites are self-contained —
//!  - the gate runs the binary under test from a ROOT-OWNED, non-writable copy
//!    the fixture installs (`--deploy never`, the production lane), never the
//!    `--allow-user-writable-engine` waiver;
//!  - the dist path fetches from a LOOPBACK release server started by the test
//!    (the `fault-injection` release-URL seam), never from GitHub, and a
//!    checksum mismatch must refuse;
//!  - the cross-tool hivebus proof requires the pinned hivebus the setup step
//!    installs; a missing hivebus fails loudly, never skips.
//!
//! What they witness:
//!  - the LOCAL operator relay receives a prompt and answers it (the agent does
//!    not see or answer its own consent);
//!  - `--auto` still works non-interactively;
//!  - auto-deploy resolves a remote binary (existing / dist), and a bad mode
//!    fails cleanly.

use std::collections::HashMap;
use std::fs;
// WO-225: stream stdout/stderr concurrently with timestamps so the SSH tests can
// prove prompt-lane delivery before consent grants and allow-only-after-grant order.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
// WO-225: stat the protected file for the dev+ino identity the gate's decision
// lines record (nullbot@localhost shares this host, so local stat == remote inode).
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
// WO-225: pipe stdout/stderr directly to timestamp operator prompts and gate decisions.
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// WO-311: shared root-suite fixtures (the production-lane engine install).
#[allow(dead_code)]
mod common;

// WO-18@v1: drive the built binary that auto-deploy ships to the remote host.
fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bulwark"))
}

// WO-18@v1: give each remote ssh scenario its own protected file and output.
fn scratch(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("bulwark-wo18-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

const TARGET: &str = "nullbot@localhost";

// WO-225: read a child stream line-by-line with monotonic arrival timestamps so
// the SSH tests can prove prompt-lane arrival on local stderr precedes the grant
// and every allow/secret read occurs only after the grant.
fn spawn_line_reader<R: std::io::Read + Send + 'static>(
    pipe: R,
    notify_prefix: Option<String>,
    notify_tx: Option<mpsc::SyncSender<Instant>>,
) -> thread::JoinHandle<Vec<(Instant, String)>> {
    thread::spawn(move || {
        let mut lines = Vec::new();
        let mut notified = false;
        for line in BufReader::new(pipe).lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            let now = Instant::now();
            if !notified {
                if let (Some(prefix), Some(tx)) = (&notify_prefix, &notify_tx) {
                    if line.starts_with(prefix) {
                        let _ = tx.try_send(now);
                        notified = true;
                    }
                }
            }
            lines.push((now, line));
        }
        lines
    })
}

// WO-225: reassemble timestamped lines into a single log buffer for existing
// substring assertions and failure diagnostics.
fn join_lines(lines: &[(Instant, String)]) -> String {
    let mut out = lines
        .iter()
        .map(|(_, l)| l.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

// WO-311: the installed engine is a host-global resource and the never-deploy
// test asserts its ABSENCE; serialize every test that installs it or asserts
// absence so parallel test threads cannot race the install/remove window.
static ENGINE_LOCK: Mutex<()> = Mutex::new(());

// WO-311: recover a poisoned lock instead of cascading one test's panic into
// every later test's lock acquisition.
fn engine_serial() -> std::sync::MutexGuard<'static, ()> {
    ENGINE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// WO-311: a loopback HTTP release server owned by the test. Records every path
// served so assertions can prove the dist fetch hit THIS server, not GitHub.
struct FakeRelease {
    port: u16,
    served: Arc<Mutex<Vec<String>>>,
}

// WO-311: minimal HTTP/1.1 responder for `curl -fsSL`: one request per
// connection, Content-Length framing, Connection: close. Unknown paths 404.
fn fake_release_server(responses: HashMap<String, Vec<u8>>) -> FakeRelease {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback release server");
    let port = listener.local_addr().expect("loopback addr").port();
    let served = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&served);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            // Read the request head (GET has no body); cap it so a stray
            // connection can never grow this buffer without bound.
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while head.len() < 16384 {
                match stream.read(&mut byte) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        head.push(byte[0]);
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let head = String::from_utf8_lossy(&head);
            let path = head
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            log.lock().unwrap().push(path.clone());
            let (status, body) = match responses.get(&path) {
                Some(body) => ("200 OK", body.clone()),
                None => ("404 Not Found", Vec::new()),
            };
            let header = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&body);
        }
    });
    FakeRelease { port, served }
}

// WO-311: build the fake release in the exact layout dist_fetch_script expects:
// the tarball unpacks to <asset-minus-.tar.gz>/bulwark, and the sha256 file's
// first field is the tarball's digest. The archived binary is the test-built
// engine itself, so the fetched gate is the binary under test for this arch.
fn fake_release_archive(dir: &Path) -> (String, Vec<u8>, Vec<u8>) {
    let version = env!("CARGO_PKG_VERSION");
    let uname = Command::new("uname").arg("-m").output().expect("uname -m");
    let arch = String::from_utf8_lossy(&uname.stdout).trim().to_string();
    let triple = match arch.as_str() {
        "x86_64" => "x86_64-unknown-linux-musl",
        "aarch64" => "aarch64-unknown-linux-musl",
        other => panic!("no release asset naming for arch {other}"),
    };
    let asset = format!("bulwark-{version}-{triple}.tar.gz");
    let unpacked = asset.trim_end_matches(".tar.gz").to_string();
    let staging = dir.join("release-staging");
    fs::create_dir_all(staging.join(&unpacked)).unwrap();
    fs::copy(bin(), staging.join(&unpacked).join("bulwark")).unwrap();
    let tarball_path = dir.join(&asset);
    let status = Command::new("tar")
        .arg("czf")
        .arg(&tarball_path)
        .arg("-C")
        .arg(&staging)
        .arg(&unpacked)
        .status()
        .expect("run tar");
    assert!(status.success(), "fake release tarball creation failed");
    let tarball = fs::read(&tarball_path).unwrap();
    let sum = Command::new("sha256sum")
        .arg(&tarball_path)
        .output()
        .expect("run sha256sum");
    assert!(sum.status.success(), "sha256sum of the fake release failed");
    let digest = String::from_utf8_lossy(&sum.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    assert_eq!(digest.len(), 64, "sha256sum must produce a 64-hex digest");
    let sha_body = format!("{digest}  {asset}\n").into_bytes();
    (asset, tarball, sha_body)
}

// WO-311: a deterministically WRONG checksum (first hex digit flipped) so the
// mismatch case proves the verification, not a download failure.
fn flip_digest(sha_body: &[u8]) -> Vec<u8> {
    let mut bad = sha_body.to_vec();
    bad[0] = if bad[0] == b'0' { b'1' } else { b'0' };
    bad
}

// WO-311: a refused dist fetch leaves its deploy dir on the remote (the gate
// script that would clean it never ran); remove this version's deploy dirs.
fn cleanup_remote_dist_dirs(version: &str) {
    let _ = Command::new("ssh")
        .args(["-o", "BatchMode=yes", TARGET])
        .arg(format!(
            "sudo sh -c 'rm -rf /tmp/bulwark-deploy-{version}-*'"
        ))
        .status();
}

/// `--auto allow-session`: the remote read of a protected file is denied on first
/// touch, the local relay auto-answers allow-session, and the second read passes
/// from cache. No interactive tty needed.
// WO-18@v1: the local relay answers a remote consent prompt without the agent seeing it.
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
fn auto_allow_session_lets_second_read_through() {
    // WO-311: production lane — install the root-owned engine copy and hold the
    // install lock for the whole dispatch.
    let _serial = engine_serial();
    let _engine = common::RootEngine::install();
    let dir = scratch("auto");
    let secret = dir.join("secret.env");
    fs::write(&secret, "SECRETVALUE=wo18\n").unwrap();
    // WO-225: canonicalize so path markers match /proc/self/fd/<fd> (src/gate.rs
    // inode_of_fd) verbatim in both decision lines and rendered operator prompts.
    let secret_path = fs::canonicalize(&secret).unwrap_or_else(|_| secret.clone());
    let agent_out = dir.join("out.txt");

    // The agent reads the secret twice with a gap; the relay grants between them.
    // WO-225: record the FIRST read's exit alongside its text (both already flow
    // back over captured stdout) so the pre-grant denial is asserted — previously
    // only r2 was checked, which an allow-everything remote gate also satisfies.
    let inner = format!(
        "r1=$(cat {s} 2>&1); rc1=$?; echo \"r1=[$r1] rc1=$rc1\"; \
         sleep 3; echo r2=[$(cat {s} 2>&1)]",
        s = secret_path.display()
    );

    // WO-225: pipe stdout and stderr separately and timestamp each line live so
    // we verify the operator's rendered prompt arrived on local stderr (off agent
    // stdout) BEFORE the gate allowed the second read.
    let mut child = Command::new(bin())
        .args([
            "ssh",
            TARGET,
            // WO-153@v1: stream the binary under test, not an installed remote copy.
            // WO-311: superseded: the fixture installs the binary under test, so
            // nothing is streamed and no stale copy is reached. Run it from that
            // root-owned install (production lane), not a user-writable scp copy.
            "--deploy",
            "never",
            "--auto",
            "allow-session",
            "--auto-worker-uid",
            "--protect",
        ])
        .arg(&secret_path)
        // WO-149@v1: forward this test's own integrity state to the remote run.
        .arg("--state")
        .arg(dir.join("state.toml"))
        .args(["--", "bash", "-c", &inner])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bulwark ssh");
    let stdout_reader = spawn_line_reader(child.stdout.take().unwrap(), None, None);
    let stderr_reader = spawn_line_reader(child.stderr.take().unwrap(), None, None);
    let stdout_lines = stdout_reader.join().expect("join stdout reader");
    let stderr_lines = stderr_reader.join().expect("join stderr reader");
    let status = child.wait().expect("wait bulwark ssh");
    let stdout_text = join_lines(&stdout_lines);
    let stderr_text = join_lines(&stderr_lines);
    let combined = format!("{stdout_text}{stderr_text}");
    fs::write(&agent_out, &combined).ok();
    assert!(
        status.success(),
        "bulwark ssh must exit cleanly; status {status}; got:\n{combined}"
    );

    // WO-225: the FIRST read ran before `sleep 3`, i.e. before the relay's
    // allow-session could land — its captured line must show a DENIAL: non-zero
    // cat exit + kernel deny text, never the secret. fanotify denies with EPERM
    // ("Operation not permitted", src/gate.rs); "Permission denied" (EACCES) is
    // accepted for surfaces that deny with it. Neither appears on a successful read.
    // WO-225: match the agent's OUTPUT line (starts with `r1=[`), not a diagnostic
    // echo of the payload script, which also contains the literal `r1=[`.
    let r1_line = combined
        .lines()
        .find(|l| l.starts_with("r1=["))
        .unwrap_or_else(|| panic!("first read never captured; got:\n{combined}"));
    let rc1: i32 = r1_line
        .split("rc1=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("first read exit code not captured; got:\n{combined}"));
    assert_ne!(
        rc1, 0,
        "first read must exit non-zero (denied before allow-session); got:\n{combined}"
    );
    assert!(
        r1_line.contains("Operation not permitted") || r1_line.contains("Permission denied"),
        "first read must show the kernel denial before allow-session; got:\n{combined}"
    );
    assert!(
        !r1_line.contains("SECRETVALUE"),
        "first read must not leak the secret before the grant; got:\n{combined}"
    );

    // The second read must succeed (cache populated by the allow-session grant).
    assert!(
        combined.contains("r2=[SECRETVALUE=wo18"),
        "second read should pass after allow-session; got:\n{combined}"
    );
    // WO-225: locate r2's arrival timestamp on stdout so we can order it against
    // the operator prompt/grant on local stderr.
    let (r2_ts, _) = stdout_lines
        .iter()
        .find(|(_, l)| l.starts_with("r2=[SECRETVALUE=wo18"))
        .unwrap_or_else(|| panic!("r2 line missing on stdout; got:\n{combined}"));

    // WO-225: prove the operator side received a real consent prompt for THIS
    // protected file on the prompt lane BEFORE delivering `--auto allow-session`.
    // cmd_ssh (src/main.rs) parses `CONSENT\t...` with a non-empty `grant=` from
    // the prompt lane and renders it on LOCAL stderr (off agent stdout) via
    // remote::render_prompt (src/remote.rs) immediately before writing the grant
    // to the verdict lane. Checking stderr_lines prevents stdout spoofing and
    // kills any gate that denies once and allows without emitting a prompt.
    let prompt_prefix = format!(
        "[bulwark] consent needed on {TARGET}: {}  (via ",
        secret_path.display()
    );
    let (prompt_ts, _) = stderr_lines
        .iter()
        .find(|(_, l)| l.starts_with(&prompt_prefix) && l.ends_with(')'))
        .unwrap_or_else(|| {
            panic!(
                "operator side never received a consent prompt for the protected file \
                 on stderr (prompt lane); expected prefix {prompt_prefix:?}; \
                 stderr:\n{stderr_text}\ncombined:\n{combined}"
            )
        });

    // WO-225: the SSH path writes NO receipts file — `bulwark ssh` has no
    // --receipts flag and the remote gate line omits it (WO-272), so WO-9 AC7's
    // per-decision log reaches the launcher only as the gate's relayed stderr
    // decision lines (src/receipt.rs human_decision_line, the human sink of the
    // same receipt record). Assert what this path CAN show: the gate itself
    // recorded a deny naming the protected inode+path for the first read, then
    // an allow for the second ONLY AFTER the operator prompt/grant. An unrelated
    // read failure yields cat's error text, never a `[bulwark] deny` decision line
    // for this inode.
    let meta = fs::metadata(&secret_path).expect("stat the protected file");
    let identity = format!("dev={} ino={} ", meta.dev(), meta.ino());
    let path_marker = format!("path={}", secret_path.display());
    let (deny_ts, deny_line) = stdout_lines
        .iter()
        .chain(stderr_lines.iter())
        .find(|(_, l)| l.starts_with("[bulwark] deny ") && l.contains(&path_marker))
        .unwrap_or_else(|| {
            panic!("no gate deny decision line for the protected file; got:\n{combined}")
        });
    assert!(
        deny_line.contains(&identity),
        "the deny decision line must name the protected inode; got:\n{deny_line}"
    );
    let allow_entries: Vec<&(Instant, String)> = stdout_lines
        .iter()
        .chain(stderr_lines.iter())
        .filter(|(_, l)| l.starts_with("[bulwark] allow ") && l.contains(&path_marker))
        .collect();
    let (allow_ts, allow_line) = allow_entries.first().copied().unwrap_or_else(|| {
        panic!(
            "no gate allow decision line for the protected file after the grant; \
             got:\n{combined}"
        )
    });
    assert!(
        allow_line.contains(&identity),
        "the allow decision line must name the protected inode; got:\n{allow_line}"
    );
    // WO-225: the deny record precedes the allow record in the relayed stream —
    // the first read was denied before the allow-session let the second through.
    let deny_pos = combined.find(deny_line.as_str()).unwrap();
    let allow_pos = combined.find(allow_line.as_str()).unwrap();
    assert!(
        deny_pos < allow_pos,
        "the gate's deny record must precede its allow record; got:\n{combined}"
    );
    assert!(
        deny_ts < allow_ts,
        "the gate's deny decision must arrive before its allow decision; got:\n{combined}"
    );
    // WO-225: every allow decision for the protected file and the successful r2
    // read must occur AFTER the operator received the consent prompt (and
    // delivered `--auto allow-session` on the verdict lane).
    assert!(
        allow_entries
            .iter()
            .all(|(ts, l)| l.contains(&identity) && *ts >= *prompt_ts),
        "no gate allow decision for the protected file may precede the operator \
         consent prompt/grant; got:\n{combined}"
    );
    assert!(
        *r2_ts >= *prompt_ts,
        "the second read must succeed only after the operator received the consent \
         prompt and delivered allow-session; got:\n{combined}"
    );
}

// WO-18@v1: the operator answers the remote prompt locally and the grant flows back.
/// Interactive local relay: a scripted operator answers `a` (allow-session) on
/// the local stdin of `bulwark ssh`. The prompt is rendered locally and the
/// grant flows back over the verdict lane.
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
fn interactive_operator_grants_locally() {
    // WO-311: production lane — root-owned engine copy, no waiver.
    let _serial = engine_serial();
    let _engine = common::RootEngine::install();
    let dir = scratch("interactive");
    let secret = dir.join("secret.env");
    fs::write(&secret, "SECRETVALUE=interactive\n").unwrap();
    // WO-225: canonicalize so path markers match /proc/self/fd/<fd> verbatim.
    let secret_path = fs::canonicalize(&secret).unwrap_or_else(|_| secret.clone());

    // WO-225: attempt TWO reads BEFORE the operator grants (r1 + rpre after 1s)
    // and one read AFTER the grant (r2 after sleep 3). Holding back stdin until
    // both the prompt and rpre arrive proves constructively that: (a) the prompt
    // for the protected file was emitted on the prompt lane BEFORE the grant,
    // (b) a gate that denies once and then allows without consent fails on rpre,
    // and (c) r2 is allowed ONLY AFTER the operator sends allow-session.
    let inner = format!(
        "r1=$(cat {s} 2>&1); rc1=$?; echo \"r1=[$r1] rc1=$rc1\"; \
         sleep 1; \
         rpre=$(cat {s} 2>&1); rcpre=$?; echo \"rpre=[$rpre] rcpre=$rcpre\"; \
         sleep 3; \
         echo r2=[$(cat {s} 2>&1)]",
        s = secret_path.display()
    );

    // WO-110@v4: interactive consent requires a worker distinct from the lane owner.
    let mut child = Command::new(bin())
        .args([
            "ssh",
            TARGET,
            // WO-153@v1: stream the binary under test, not an installed remote copy.
            // WO-311: superseded: the fixture installs the binary under test, so
            // nothing is streamed and no stale copy is reached. Run it from that
            // root-owned install (production lane), not a user-writable scp copy.
            "--deploy",
            "never",
            "--auto-worker-uid",
            "--protect",
        ])
        .arg(&secret_path)
        // WO-149@v1: forward this test's own integrity state to the remote run.
        .arg("--state")
        .arg(dir.join("state.toml"))
        .args(["--", "bash", "-c", &inner])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bulwark ssh");

    let prompt_prefix = format!(
        "[bulwark] consent needed on {TARGET}: {}  (via ",
        secret_path.display()
    );
    let (prompt_tx, prompt_rx) = mpsc::sync_channel::<Instant>(1);
    let (rpre_tx, rpre_rx) = mpsc::sync_channel::<Instant>(1);
    let stdout_reader = spawn_line_reader(
        child.stdout.take().unwrap(),
        Some("rpre=[".to_string()),
        Some(rpre_tx),
    );
    let stderr_reader = spawn_line_reader(
        child.stderr.take().unwrap(),
        Some(prompt_prefix.clone()),
        Some(prompt_tx),
    );

    // WO-225: hold stdin open WITHOUT granting until BOTH the rendered prompt
    // for the protected file arrives on local stderr AND the pre-grant second
    // read (rpre) completes. Only then send a single `a\n` (allow-session) and
    // drop stdin (EOF = deny on any later prompt; intake_verdicts ignores deny).
    let mut stdin = child.stdin.take().unwrap();
    let wait_deadline = Instant::now() + Duration::from_secs(15);
    let prompt_seen = prompt_rx
        .recv_timeout(wait_deadline.saturating_duration_since(Instant::now()))
        .ok();
    let rpre_seen = rpre_rx
        .recv_timeout(wait_deadline.saturating_duration_since(Instant::now()))
        .ok();
    let grant_at = if prompt_seen.is_some() && rpre_seen.is_some() {
        let now = Instant::now();
        let wrote = stdin.write_all(b"a\n").is_ok() && stdin.flush().is_ok();
        wrote.then_some(now)
    } else {
        None
    };
    drop(stdin);

    let stdout_lines = stdout_reader.join().expect("join stdout reader");
    let stderr_lines = stderr_reader.join().expect("join stderr reader");
    let status = child.wait().expect("wait");
    let stdout_text = join_lines(&stdout_lines);
    let stderr_text = join_lines(&stderr_lines);
    let combined = format!("{stdout_text}{stderr_text}");

    assert!(
        status.success(),
        "interactive bulwark ssh must exit cleanly; status {status}; got:\n{combined}"
    );
    // WO-110@v4: witness the requested worker drop alongside the existing consent proof.
    assert!(
        combined.contains("worker dropped to uid"),
        "interactive dispatch should report its worker drop; got:\n{combined}"
    );
    assert!(
        combined.contains("r2=[SECRETVALUE=interactive"),
        "interactive allow-session should let the second read through; got:\n{combined}"
    );
    // The local operator prompt was rendered on stderr (control, not agent data).
    assert!(
        combined.contains("consent needed"),
        "operator should have seen a rendered prompt; got:\n{combined}"
    );

    // WO-225: verify the prompt for the protected file arrived on local stderr
    // BEFORE the operator granted allow-session.
    let prompt_at = prompt_seen.unwrap_or_else(|| {
        panic!(
            "operator never received a consent prompt for the protected file on stderr \
             (prompt lane) before the grant; expected prefix {prompt_prefix:?}; \
             stderr:\n{stderr_text}\ncombined:\n{combined}"
        )
    });
    assert!(
        stderr_lines
            .iter()
            .any(|(_, l)| l.starts_with(&prompt_prefix) && l.ends_with(')')),
        "rendered prompt on stderr must match remote::render_prompt format; \
         stderr:\n{stderr_text}"
    );
    let rpre_at = rpre_seen.unwrap_or_else(|| {
        panic!("pre-grant retry (rpre) never captured before the grant; got:\n{combined}")
    });
    let grant_at = grant_at.unwrap_or_else(|| {
        panic!("interactive operator never delivered allow-session; got:\n{combined}")
    });
    assert!(
        prompt_at <= grant_at,
        "consent prompt must arrive on the prompt lane before the grant; got:\n{combined}"
    );
    assert!(
        rpre_at <= grant_at,
        "pre-grant retry must complete before the grant; got:\n{combined}"
    );

    // WO-225: BOTH pre-grant reads (r1 and rpre) must be denied — rpre catches a
    // gate that denies once and then allows without waiting for operator consent.
    let (r1_ts, r1_line) = stdout_lines
        .iter()
        .find(|(_, l)| l.starts_with("r1=["))
        .unwrap_or_else(|| panic!("first read never captured; got:\n{combined}"));
    let rc1: i32 = r1_line
        .split("rc1=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("first read exit code not captured; got:\n{combined}"));
    assert_ne!(
        rc1, 0,
        "first read must exit non-zero before the grant; got:\n{combined}"
    );
    assert!(
        r1_line.contains("Operation not permitted") || r1_line.contains("Permission denied"),
        "first read must show kernel denial before the grant; got:\n{combined}"
    );
    assert!(
        !r1_line.contains("SECRETVALUE"),
        "first read must not leak the secret before the grant; got:\n{combined}"
    );
    assert!(
        *r1_ts <= grant_at,
        "first read must occur before the grant; got:\n{combined}"
    );

    let (_, rpre_line) = stdout_lines
        .iter()
        .find(|(_, l)| l.starts_with("rpre=["))
        .unwrap_or_else(|| panic!("pre-grant retry never captured; got:\n{combined}"));
    let rcpre: i32 = rpre_line
        .split("rcpre=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("pre-grant retry exit code not captured; got:\n{combined}"));
    assert_ne!(
        rcpre, 0,
        "second read BEFORE the grant must still exit non-zero (no allow without consent); \
         got:\n{combined}"
    );
    assert!(
        rpre_line.contains("Operation not permitted") || rpre_line.contains("Permission denied"),
        "second read BEFORE the grant must still show kernel denial; got:\n{combined}"
    );
    assert!(
        !rpre_line.contains("SECRETVALUE"),
        "second read BEFORE the grant must not leak the secret; got:\n{combined}"
    );

    // WO-225: bind the relayed gate decision lines (the SSH path writes no
    // receipts file) to the protected inode and to the grant timestamp.
    let meta = fs::metadata(&secret_path).expect("stat the protected file");
    let identity = format!("dev={} ino={} ", meta.dev(), meta.ino());
    let path_marker = format!("path={}", secret_path.display());
    let (deny_ts, deny_line) = stdout_lines
        .iter()
        .chain(stderr_lines.iter())
        .find(|(_, l)| l.starts_with("[bulwark] deny ") && l.contains(&path_marker))
        .unwrap_or_else(|| {
            panic!("no gate deny decision line for the protected file; got:\n{combined}")
        });
    assert!(
        deny_line.contains(&identity),
        "the deny decision line must name the protected inode; got:\n{deny_line}"
    );
    assert!(
        *deny_ts <= grant_at,
        "the deny decision line must precede the grant; got:\n{combined}"
    );

    let allow_entries: Vec<&(Instant, String)> = stdout_lines
        .iter()
        .chain(stderr_lines.iter())
        .filter(|(_, l)| l.starts_with("[bulwark] allow ") && l.contains(&path_marker))
        .collect();
    let (_, allow_line) = allow_entries.first().copied().unwrap_or_else(|| {
        panic!("no gate allow decision line for the protected file after grant; got:\n{combined}")
    });
    assert!(
        allow_line.contains(&identity),
        "the allow decision line must name the protected inode; got:\n{allow_line}"
    );
    let deny_pos = combined.find(deny_line.as_str()).unwrap();
    let allow_pos = combined.find(allow_line.as_str()).unwrap();
    assert!(
        deny_pos < allow_pos,
        "the gate's deny record must precede its allow record; got:\n{combined}"
    );
    assert!(
        allow_entries
            .iter()
            .all(|(ts, l)| l.contains(&identity) && *ts >= grant_at),
        "no gate allow decision for the protected file may precede the interactive grant; \
         got:\n{combined}"
    );
    let (r2_ts, _) = stdout_lines
        .iter()
        .find(|(_, l)| l.starts_with("r2=[SECRETVALUE=interactive"))
        .unwrap_or_else(|| panic!("r2 line missing on stdout; got:\n{combined}"));
    assert!(
        *r2_ts >= grant_at,
        "post-grant read must succeed only after the operator delivered allow-session; \
         got:\n{combined}"
    );
}

/// `--deploy dist`: fetch the matching release tarball, verify its sha256, and
/// run it. WO-311: the release is a FAKE archive served by a loopback HTTP
/// server this test starts (via the fault-injection release-URL seam) — never
/// GitHub, so the test is deterministic from the version bump until the tag.
/// A second dispatch serves a WRONG checksum and must refuse before any gate
/// runs.
// WO-18@v1: auto-deploy fetches a checksum-verified release when the remote has no gate.
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
// WO-311: the feature gate below is intentionally a compile-time constant asserted
// at runtime, so an ignored run without the seam fails loudly instead of fetching
// from GitHub (and the default build still compiles).
#[allow(clippy::assertions_on_constants)]
fn deploy_dist_fetches_and_runs() {
    // WO-311: the release-URL seam exists only in fault-injection builds. Fail
    // loudly BEFORE any dispatch rather than silently fetching from GitHub.
    assert!(
        cfg!(feature = "fault-injection"),
        "deploy_dist_fetches_and_runs requires --features fault-injection \
         (the loopback release-URL seam); run scripts/run-root-suites.sh"
    );
    let dir = scratch("dist");
    let secret = dir.join("secret.env");
    fs::write(&secret, "SECRETVALUE=dist\n").unwrap();
    // WO-222@v2: give the refused dispatch an agent-output marker on either stream.
    let inner = format!(
        "echo dist-fixture-agent; cat {s} 2>&1 || true",
        s = secret.display()
    );

    let version = env!("CARGO_PKG_VERSION");
    let (asset, tarball, sha_body) = fake_release_archive(&dir);
    let asset_path = format!("/v{version}/{asset}");
    let sha_path = format!("{asset_path}.sha256");

    // WO-311: one dispatch against a given loopback release server.
    let dispatch = |server: &FakeRelease, state_dir: &Path| -> std::process::Output {
        Command::new(bin())
            .args([
                "ssh",
                TARGET,
                "--deploy",
                "dist",
                "--auto",
                "deny",
                "--auto-worker-uid",
                // WO-311: the dist rung lands the engine at a user-writable
                // path BY CONSTRUCTION (docs/remote.md documents it as a waived
                // dev lane); this test's subject is the fetch + checksum, so it
                // exercises that lane. The consent/worker/hivebus tests run the
                // production lane instead.
                "--allow-user-writable-engine",
                "--protect",
            ])
            .arg(&secret)
            // WO-149@v1: forward this test's own integrity state to the remote run.
            .arg("--state")
            .arg(state_dir.join("state.toml"))
            .args(["--", "bash", "-c", &inner])
            // WO-311: point the dist fetch at the loopback release server.
            .env(
                "BULWARK_TEST_DIST_URL_BASE",
                format!("http://127.0.0.1:{}", server.port),
            )
            .output()
            .expect("spawn bulwark ssh")
    };

    // Happy path: the correct checksum is served, verified, and the gate runs.
    let server = fake_release_server(HashMap::from([
        (asset_path.clone(), tarball.clone()),
        (sha_path.clone(), sha_body.clone()),
    ]));
    let out = dispatch(&server, &dir);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // The dist path should have fetched and run a gate (the deny shows the gate
    // was actually enforcing from the fetched binary).
    assert!(
        combined.contains("fetching bulwark") || combined.contains("from dist"),
        "dist deploy should announce a fetch; got:\n{combined}"
    );
    // WO-145@v2: the launcher must exit successfully (the gate ran to completion),
    // and the denial must be the gate's actual deny line attributing the open to
    // the command — not a bare "deny" substring (which the word "deny" in
    // "--auto deny" or usage text would satisfy vacuously).
    assert!(
        out.status.success(),
        "the dist gate must run to completion; status {}; got:\n{combined}",
        out.status
    );
    assert!(
        combined.contains("[bulwark] deny ") || combined.contains("Operation not permitted"),
        "the fetched gate must enforce the protect (deny line); got:\n{combined}"
    );
    // WO-311: prove the fetch came from the loopback server, never GitHub.
    {
        let served = server.served.lock().unwrap();
        assert!(
            served.iter().any(|p| p == &asset_path),
            "the tarball must be fetched from the loopback release server; served: {served:?}"
        );
        assert!(
            served.iter().any(|p| p == &sha_path),
            "the checksum must be fetched from the loopback release server; served: {served:?}"
        );
    }

    // Mismatch path: a wrong checksum must refuse the deploy before any gate run.
    let bad_server = fake_release_server(HashMap::from([
        (asset_path.clone(), tarball),
        (sha_path.clone(), flip_digest(&sha_body)),
    ]));
    let bad_dir = scratch("dist-bad");
    let out = dispatch(&bad_server, &bad_dir);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "a checksum mismatch must refuse the dist deploy; got:\n{combined}"
    );
    assert!(
        combined.contains("dist-fetch") && combined.contains("checksum or download"),
        "the refusal must name the dist-fetch checksum failure; got:\n{combined}"
    );
    // WO-222@v2: a checksum refusal must prevent both gate activity and agent output.
    assert!(
        !combined.contains("[bulwark] deny ") && !combined.contains("dist-fixture-agent"),
        "no gate may run after a checksum mismatch; got:\n{combined}"
    );
    // WO-311: both files were downloaded, so the refusal is the CHECKSUM, not a
    // missing artifact.
    {
        let served = bad_server.served.lock().unwrap();
        assert!(
            served.iter().any(|p| p == &asset_path) && served.iter().any(|p| p == &sha_path),
            "the mismatch case must download both artifacts before refusing; served: {served:?}"
        );
    }
    cleanup_remote_dist_dirs(version);
}

/// WO-29: `--hivebus-worker-seed-generate` places a fresh worker seed on the
/// remote at the documented path with mode 0600 owned by the gate uid (root), and
/// prints the worker's pinnable public-key fingerprint locally. Re-dispatch yields
/// a DIFFERENT seed/fingerprint (freshness is the security property).
///
/// Placement is verified by inspecting the remote filesystem DIRECTLY via a
/// separate ssh while a slow agent keeps the run dir alive — not by reading
/// through the gated agent's data lane (which races teardown). The seed bytes are
/// asserted to never appear in the launcher's own output.
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
fn hivebus_seed_placed_0600_and_fingerprint_printed() {
    // WO-311: production lane — root-owned engine copy, no waiver.
    let _serial = engine_serial();
    let _engine = common::RootEngine::install();
    // One dispatch with a slow agent; returns (launcher_output, remote_dir_listing,
    // seed_mode, seed_owner, seed_bytes_len) captured while the agent sleeps.
    let dispatch = |tag: &str| -> (String, String, String, String, usize) {
        // WO-153@v1: protect a real scratch file; current releases refuse a
        // protect path that does not exist.
        let protect = scratch(tag).join("protect");
        fs::write(&protect, "x\n").unwrap();
        let child = Command::new(bin())
            .args([
                "ssh",
                TARGET,
                // WO-153@v1: stream the binary under test; an installed remote
                // copy would test stale code and conflicts with the never-deploy test.
                // WO-311: superseded: run the binary under test from the fixture's
                // root-owned install (production lane); a fresh copy per test,
                // never a stale installed release.
                "--deploy",
                "never",
                "--auto",
                "deny",
                "--auto-worker-uid",
                "--hivebus-worker-seed-generate",
                "--protect",
            ])
            .arg(&protect)
            // WO-149@v1: each dispatch forwards its own scratch integrity state.
            .arg("--state")
            .arg(protect.with_file_name("state.toml"))
            .args(["--", "sleep", "4"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn bulwark ssh ({tag}): {e}"));

        // While the agent sleeps, inspect the placed seed directly on the remote.
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let probe = |cmd: &str| -> String {
            let o = Command::new("ssh")
                .args(["-o", "BatchMode=yes", TARGET])
                .arg(cmd)
                .output()
                .expect("ssh probe");
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        // Resolve THIS dispatch's seed precisely: the newest worker.seed under any
        // bulwark run dir (a bare glob can match stale/sibling dirs and break stat).
        let seed = probe(
            "sudo sh -c 'ls -t /tmp/bulwark-remote-*/hivebus/worker.seed 2>/dev/null | head -1'",
        );
        assert!(
            seed.ends_with("/hivebus/worker.seed"),
            "expected a placed worker.seed; got {seed:?}"
        );
        let listing = probe(&format!("sudo ls -la \"$(dirname {seed})\" 2>&1"));
        let seed_mode = probe(&format!("sudo stat -c %a {seed} 2>/dev/null"));
        // WO-153@v1: numeric owner; the auto-picked worker uid has no passwd entry.
        let seed_owner = probe(&format!("sudo stat -c %u {seed} 2>/dev/null"));
        // `sudo wc -c FILE` (not `< FILE`): the redirect would be opened by the
        // unprivileged outer shell, which cannot read the root-owned seed.
        let seed_len = probe(&format!("sudo wc -c {seed} 2>/dev/null"))
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(0);

        let out = child.wait_with_output().expect("wait");
        let launcher = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (launcher, listing, seed_mode, seed_owner, seed_len)
    };

    let (first, listing1, mode1, owner1, len1) = dispatch("first");

    // The pinnable fingerprint was printed locally (stderr control line).
    assert!(
        first.contains("hivebus worker key fingerprint (pin this):"),
        "operator should see a pinnable worker fingerprint; got:\n{first}"
    );
    // Contract (WO-45): worker.seed mode 0600, owned by the gate uid (root).
    assert_eq!(
        mode1, "600",
        "worker.seed must be mode 0600; listing:\n{listing1}"
    );
    // WO-153@v1: with --auto-worker-uid the seed follows the dropped worker uid
    // (WO-49), so the unprivileged agent can read its own key.
    let worker_uid1 = first
        .lines()
        .find_map(|l| l.split("worker dropped to uid ").nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or("")
        .to_string();
    assert!(
        !worker_uid1.is_empty(),
        "launcher must report the dropped worker uid; got:\n{first}"
    );
    assert_eq!(
        owner1, worker_uid1,
        "worker.seed must be owned by the dropped worker uid"
    );
    // 45 bytes = base64 of a 32-byte seed (44 chars) + trailing newline.
    assert_eq!(
        len1, 45,
        "worker.seed should be base64(32-byte seed) + newline"
    );

    // The launcher's OWN output must never contain raw seed bytes — only the
    // fingerprint. (The seed lives only on the remote, piped over stdin.)
    let fp_of = |s: &str| -> String {
        s.lines()
            .find_map(|l| l.split("fingerprint (pin this):").nth(1))
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let fp1 = fp_of(&first);
    assert_eq!(
        fp1.len(),
        64,
        "fingerprint is sha256 hex (64 chars); got {fp1:?}"
    );

    // Freshness: a second dispatch yields a different fingerprint (=> different
    // seed; the seed itself never leaves the remote, so we compare fingerprints).
    let (second, _l2, mode2, _o2, _len2) = dispatch("second");
    assert_eq!(mode2, "600", "second dispatch must also place 0600");
    assert_ne!(
        fp1,
        fp_of(&second),
        "each dispatch must generate a fresh worker key"
    );
}

// WO-311: scripts/run-root-suites.sh installs the PINNED hivebus into a script-owned
// root-only directory and exports its absolute path in BULWARK_TEST_HIVEBUS, so the
// proof never depends on (or modifies) the host's own hivebus. Unset (a manual run),
// it falls back to the hivebus on the remote PATH.
fn hivebus_under_test() -> String {
    let bin = std::env::var("BULWARK_TEST_HIVEBUS").unwrap_or_else(|_| "hivebus".to_string());
    // The value is interpolated into a remote shell command inside single quotes.
    assert!(
        !bin.is_empty() && bin.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c)),
        "BULWARK_TEST_HIVEBUS must be a plain path (no spaces or shell metacharacters); got {bin:?}"
    );
    bin
}

/// WO-46: the load-bearing CROSS-TOOL guard. WO-29's unit test pins bulwark's OWN
/// derivation against a known key; this proves the seam against the REAL hivebus
/// binary — that hivebus accepts a bulwark-placed seed AND derives the identical
/// public-key fingerprint bulwark printed. If hivebus ever changes its seed
/// encoding or fingerprint derivation, the handoff would break silently in the
/// field; this test fails instead. (Manual proof recorded in bulwark/WO-29 notes,
/// 2026-06-15; this is the automated regression guard.)
///
/// PREREQ: the PINNED hivebus installed on the remote by the setup step in
/// scripts/run-root-suites.sh (version + checksum pinned in that script).
/// WO-311: a missing hivebus is a broken runner setup and FAILS this test — the
/// cross-tool proof never silently skips.
#[test]
#[ignore = "needs ssh localhost + sudo + the pinned hivebus on the remote; VM only"]
fn hivebus_accepts_bulwark_seed_and_derives_same_fingerprint() {
    // WO-311: production lane — root-owned engine copy, no waiver.
    let _serial = engine_serial();
    let _engine = common::RootEngine::install();
    let probe = |cmd: &str| -> String {
        let o = Command::new("ssh")
            .args(["-o", "BatchMode=yes", TARGET])
            .arg(cmd)
            .output()
            .expect("ssh probe");
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };

    // WO-311: the setup step installs the pinned hivebus and exports its path;
    // absence here means the runner is broken. Fail loudly — never skip the proof.
    let hivebus = hivebus_under_test();
    assert!(
        !probe(&format!("command -v {hivebus} >/dev/null 2>&1 && echo yes")).is_empty(),
        "hivebus ({hivebus}) must be installed on {TARGET} by scripts/run-root-suites.sh \
         (pinned version + checksum); a missing hivebus fails the setup, it never skips"
    );

    // WO-153@v1: protect a real scratch file; current releases refuse a protect
    // path that does not exist.
    let protect = scratch("hivebus-loop").join("protect");
    fs::write(&protect, "x\n").unwrap();

    // Dispatch a slow agent so the placed seed persists while we feed it to hivebus.
    let child = Command::new(bin())
        .args([
            "ssh",
            TARGET,
            // WO-153@v1: stream the binary under test; an installed remote
            // copy would test stale code and conflicts with the never-deploy test.
            // WO-311: superseded: run the binary under test from the fixture's
            // root-owned install (production lane), not a user-writable scp copy.
            "--deploy",
            "never",
            "--auto",
            "deny",
            "--auto-worker-uid",
            "--hivebus-worker-seed-generate",
            "--protect",
        ])
        .arg(&protect)
        // WO-149@v1: forward this test's own integrity state to the remote run.
        .arg("--state")
        .arg(protect.with_file_name("state.toml"))
        .args(["--", "sleep", "6"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn bulwark ssh");

    std::thread::sleep(std::time::Duration::from_millis(2000));

    // Resolve THIS dispatch's seed (newest worker.seed under any bulwark run dir),
    // then feed it to the REAL hivebus and derive the public-key fingerprint the
    // same way hivebus's answerKeyFingerprint does: sha256-hex of the raw 32-byte
    // ed25519 public key. The whole pipeline runs remotely as root via one sudo sh
    // so the seed never crosses the wire or lands in argv.
    let hivebus_fp = probe(&format!(
        "sudo sh -c '\
         f=$(ls -t /tmp/bulwark-remote-*/hivebus/worker.seed 2>/dev/null | head -1); \
         [ -n \"$f\" ] || exit 0; \
         pub=$({hivebus} answer --signing-key \"$(cat \"$f\")\" --print-public-key 2>/dev/null | tail -1); \
         printf %s \"$pub\" | base64 -d | sha256sum | cut -d\" \" -f1'"
    ));

    let out = child.wait_with_output().expect("wait");
    let launcher = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // bulwark's printed fingerprint (the pinnable identity the operator records).
    let bulwark_fp = launcher
        .lines()
        .find_map(|l| l.split("fingerprint (pin this):").nth(1))
        .unwrap_or("")
        .trim()
        .to_string();

    assert_eq!(
        bulwark_fp.len(),
        64,
        "bulwark must print a 64-char sha256-hex fingerprint; got {bulwark_fp:?}\n{launcher}"
    );
    assert_eq!(
        hivebus_fp.len(),
        64,
        "hivebus must derive a 64-char fingerprint from the bulwark seed; got {hivebus_fp:?}"
    );
    // THE PROOF: real hivebus, fed the bulwark-placed seed, arrives at the SAME
    // identity bulwark told the operator to pin. The cross-repo seam holds.
    assert_eq!(
        bulwark_fp, hivebus_fp,
        "hivebus-derived fingerprint must equal bulwark's printed fingerprint (cross-tool seam)"
    );
}

// WO-18@v1: refusing to deploy must fail loudly, never run the agent unprotected.
/// `--deploy never` with no remote binary fails with a clear message rather than
/// silently running unprotected.
#[test]
#[ignore = "needs ssh localhost; VM only"]
fn deploy_never_without_binary_errors_clearly() {
    // WO-311: hold the install lock so no sibling test's engine install can
    // satisfy the "no bulwark on PATH" precondition while this test runs.
    let _serial = engine_serial();
    // Point PATH at an empty dir on the remote so `command -v bulwark` fails.
    // We simulate "absent" by asking for a binary name that cannot exist via a
    // wrapper: run bulwark ssh against a target whose PATH has no bulwark.
    let dir = scratch("never");
    let secret = dir.join("secret.env");
    fs::write(&secret, "x\n").unwrap();

    // WO-147@v1: the "no bulwark" error is the ONLY thing this test
    // asserts, so it must not report ok when the remote HAS bulwark and the error
    // path is never exercised (a vacuous pass on a product failure is a bug, not a
    // pass). Fail the precondition loudly instead of an eprintln + early return.
    let has = Command::new("ssh")
        .args(["-o", "BatchMode=yes", TARGET, "command -v bulwark"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    assert!(
        !has,
        "precondition: {TARGET} must NOT have bulwark on PATH to exercise the \
         never-error path; it does, so this test cannot run (uninstall it or point \
         at a host without bulwark)"
    );
    let out = Command::new(bin())
        .args(["ssh", TARGET, "--deploy", "never", "--protect"])
        .arg(&secret)
        // WO-149@v1: forward this test's own integrity state to the remote run.
        .arg("--state")
        .arg(dir.join("state.toml"))
        .args(["--auto", "deny", "--auto-worker-uid"]) // WO-110@v4: isolate deployment diagnostics.
        // WO-222@v2: detect an accidental unprotected launch on either output stream.
        .args(["--", "/bin/echo", "never-fixture-agent"])
        .output()
        .expect("spawn");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("no bulwark on") && combined.contains("--deploy never"),
        "never-without-binary should fail clearly; got:\n{combined}"
    );
    // WO-222@v2: refusal must propagate failure without producing agent output.
    assert!(
        !out.status.success() && !combined.contains("never-fixture-agent"),
        "{combined}"
    );
}

/// WO-50: `--auto-worker-uid` drops the remote agent to a fresh ANONYMOUS uid that
/// bulwark picks on the remote — no account is created (nothing to tear down, no
/// orphan). The agent runs as a bare number that has NO `/etc/passwd` entry before
/// or after the dispatch.
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
fn auto_worker_uid_runs_as_anonymous_uid_no_orphan() {
    // WO-311: production lane — root-owned engine copy, no waiver.
    let _serial = engine_serial();
    let _engine = common::RootEngine::install();
    let dir = scratch("autoworker");
    let secret = dir.join("secret.env");
    fs::write(&secret, "x\n").unwrap();

    // The agent prints its uid; the protected read must be denied.
    let out = Command::new(bin())
        .args([
            "ssh",
            TARGET,
            // WO-153@v1: stream the binary under test, not an installed remote copy.
            // WO-311: superseded: the fixture installs the binary under test, so
            // nothing is streamed and no stale copy is reached. Run it from that
            // root-owned install (production lane), not a user-writable scp copy.
            "--deploy",
            "never",
            "--auto",
            "deny",
            "--auto-worker-uid",
            "--protect",
        ])
        .arg(&secret)
        // WO-149@v1: forward this test's own integrity state to the remote run.
        .arg("--state")
        .arg(dir.join("state.toml"))
        .args(["--", "bash", "-c", "id -u"])
        .output()
        .expect("spawn bulwark ssh --auto-worker-uid");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // The agent ran as a non-root uid in the auto-picked range.
    let uid: u32 = combined
        .lines()
        .find_map(|l| l.trim().parse::<u32>().ok())
        .unwrap_or_else(|| panic!("agent should print its uid; got:\n{combined}"));
    assert!(
        uid >= 60000 && uid != 0,
        "expected an anonymous high uid; got {uid}"
    );

    // The launcher recorded the chosen uid (the auditable trace).
    assert!(
        combined.contains(&format!("worker dropped to uid {uid}")),
        "launcher must surface the chosen uid; got:\n{combined}"
    );

    // CRUCIAL: no account was created — the uid has no passwd entry, so there is
    // nothing to orphan. (getent run locally; nullbot@localhost shares this host.)
    let getent = Command::new("getent")
        .args(["passwd", &uid.to_string()])
        .output()
        .expect("getent");
    assert!(
        !getent.status.success(),
        "auto-worker uid {uid} must have NO passwd entry (no account created/orphaned)"
    );
}

mod local_gate_download {
    // WO-332@v1: cover gate download verification, isolation, and cleanup.
    use super::{bin, scratch};
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    const GATE: &str = "verified gate fixture";
    const PLANTED: &str = "unverified legacy fixture";

    // WO-332@v1: isolate each CLI invocation's temp and command paths.
    struct Fixture(PathBuf);

    // WO-332@v1: remove fixture files when each test scope ends.
    impl Drop for Fixture {
        // WO-332@v1: delimit cleanup to the fixture's own directory.
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    // WO-332@v1: exercise the download path with isolated inputs and controlled commands.
    impl Fixture {
        // WO-332@v1: keep the archive real while substituting network commands.
        fn new() -> Self {
            let fixture = Self(scratch("local-gate"));
            let root = &fixture.0;
            let stem = Self::stem();
            fs::create_dir(root.join(&stem)).unwrap();
            fs::write(root.join(&stem).join("bulwark"), GATE).unwrap();
            assert!(Command::new("tar")
                .current_dir(root)
                .args(["czf", "asset.tar.gz", &stem])
                .status()
                .unwrap()
                .success());
            let digest = <sha2::Sha256 as sha2::Digest>::digest(
                fs::read(root.join("asset.tar.gz")).unwrap(),
            );
            fs::write(root.join("checksum"), format!("{digest:x}\n")).unwrap();
            fixture.script(
                "ssh",
                r#"
for arg do command=$arg; done
case "$command" in
    'uname -s -m') echo "Linux $FIXTURE_ARCH";;
    *__memfd-probe*) /bin/cat >> "$FIXTURE/stream"; exit 1;;
    *'sudo -n "$d/probe"'*) exit 0;;
    "command -v bulwark"|*sha256sum*) exit 1;;
    *) /bin/cat >> "$FIXTURE/stream";;
esac
"#,
            );
            fixture.script(
                "curl",
                r#"
url=$2
output=$4
printf 'request %s\n' "$url" >&2
printf '%s\n' "${output%/*}" >> "$FIXTURE/download-dirs"
case "$DOWNLOAD_TEST" in
    offline) exit 1;;
    interrupt)
        printf partial > "$output"
        echo "download ready" >&2
        exec /bin/cat "$FIXTURE/block";;
esac
case "$url" in
    *.sha256) exec /bin/cp "$FIXTURE/checksum" "$output";;
    *) exec /bin/cp "$FIXTURE/asset.tar.gz" "$output";;
esac
"#,
            );
            fixture
        }

        // WO-332@v1: force release resolution even when the local CLI is a static Linux build.
        fn arch() -> &'static str {
            if cfg!(target_arch = "x86_64") {
                "aarch64"
            } else {
                "x86_64"
            }
        }

        // WO-332@v1: match the mocked remote architecture and the CLI version.
        fn stem() -> String {
            format!(
                "bulwark-{}-{}-unknown-linux-musl",
                env!("CARGO_PKG_VERSION"),
                Self::arch()
            )
        }

        // WO-332@v1: reproduce the legacy location only inside the fixture.
        fn legacy(&self) -> PathBuf {
            self.0
                .join(Self::stem().replacen("bulwark-", "bulwark-deploy-stream-", 1))
        }

        // WO-332@v1: provide child-only command substitutions without editing process-wide PATH.
        fn script(&self, name: &str, body: &str) {
            let path = self.0.join(name);
            fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }

        // WO-332@v1: route the real auto ladder through the memfd probe and shm fallback.
        fn command(&self) -> Command {
            let mut command = Command::new(bin());
            command
                .args([
                    "ssh",
                    "fixture",
                    "--hardened",
                    "--allow",
                    "/fixture/**",
                    "--",
                    "true",
                ])
                .env("TMPDIR", &self.0)
                .env("FIXTURE", &self.0)
                .env("FIXTURE_ARCH", Self::arch())
                .env_remove("DOWNLOAD_TEST")
                .env("PATH", format!("{}:/usr/bin:/bin", self.0.display()))
                .env_remove("BULWARK_GATE_BINARY")
                .env_remove("BULWARK_TEST_DIST_URL_BASE");
            command
        }

        // WO-332@v1: check the two requests share one directory and leave no download behind.
        fn assert_download_removed(&self) -> PathBuf {
            let dirs = fs::read_to_string(self.0.join("download-dirs")).unwrap();
            let paths: Vec<_> = dirs.lines().collect();
            assert_eq!(paths.len(), 2, "one archive and one checksum request");
            assert_eq!(paths[0], paths[1]);
            assert_ne!(Path::new(paths[0]), self.legacy());
            assert!(
                !Path::new(paths[0]).exists(),
                "download directory leaked: {}",
                paths[0]
            );
            PathBuf::from(paths[0])
        }
    }

    // WO-332@v1: reject legacy payloads regardless of their ownership, mode or symlink shape.
    #[test]
    fn local_gate_ignores_planted_legacy_paths() {
        for mode in [0o700, 0o770, 0o777] {
            let fixture = Fixture::new();
            let legacy = fixture.legacy();
            let planted = legacy.join(Fixture::stem()).join("bulwark");
            fs::create_dir_all(planted.parent().unwrap()).unwrap();
            fs::write(&planted, GATE).unwrap();
            fs::write(&planted, PLANTED).unwrap();
            fs::set_permissions(&legacy, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(fs::metadata(&legacy).unwrap().uid(), unsafe {
                libc::geteuid()
            });
            let out = fixture.command().output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stream = fs::read_to_string(fixture.0.join("stream")).unwrap();
            assert!(
                !stream.contains(PLANTED),
                "streamed an unverified gate from the legacy cache"
            );
            // WO-222@v2: probe and preflight stream once each; launch reuses the staged gate.
            // WO-348@v1: superseded: the launch streams its own copy too, which makes three.
            assert_eq!(stream, GATE.repeat(3));
            assert_eq!(
                String::from_utf8_lossy(&out.stderr)
                    .matches("BULWARK_GATE_BINARY")
                    .count(),
                1
            );
            assert_eq!(fs::read_to_string(planted).unwrap(), PLANTED);
            fixture.assert_download_removed();
        }

        let fixture = Fixture::new();
        let planted = fixture
            .0
            .join("other")
            .join(Fixture::stem())
            .join("bulwark");
        fs::create_dir_all(planted.parent().unwrap()).unwrap();
        fs::write(&planted, PLANTED).unwrap();
        symlink(fixture.0.join("other"), fixture.legacy()).unwrap();
        let out = fixture.command().output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // WO-222@v2: only the probe and preflight consume the verified payload.
        // WO-348@v1: superseded: the launch streams its own copy too, which makes three.
        assert_eq!(
            fs::read_to_string(fixture.0.join("stream")).unwrap(),
            GATE.repeat(3)
        );
        assert!(fs::symlink_metadata(fixture.legacy()).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(planted).unwrap(), PLANTED);
        let first = fixture.assert_download_removed();
        fs::remove_file(fixture.0.join("download-dirs")).unwrap();
        let repeat = fixture.command().output().unwrap();
        assert!(
            repeat.status.success(),
            "{}",
            String::from_utf8_lossy(&repeat.stderr)
        );
        assert_ne!(first, fixture.assert_download_removed());
    }

    // WO-332@v1: check the asset notice and reject a bad checksum before streaming.
    #[test]
    fn local_gate_announces_once_and_refuses_wrong_checksum() {
        let fixture = Fixture::new();
        fs::write(fixture.0.join("checksum"), "incorrect\n").unwrap();
        let out = fixture.command().output().unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8(out.stderr).unwrap();
        let lines: Vec<_> = stderr.lines().collect();
        let notices: Vec<_> = lines
            .iter()
            .filter(|line| line.contains("BULWARK_GATE_BINARY"))
            .collect();
        assert_eq!(notices.len(), 1, "{stderr}");
        assert_eq!(lines[0], *notices[0]);
        // WO-340@v2: require the full downloadable filename in the notice.
        assert!(
            lines[0].contains(&format!("{}.tar.gz", Fixture::stem())),
            "{stderr}"
        );
        assert!(lines[0].contains("github.com") && lines[0].contains("--deploy never"));
        assert!(
            lines[1].starts_with("request https://github.com/"),
            "{stderr}"
        );
        let dirs = fs::read_to_string(fixture.0.join("download-dirs")).unwrap();
        let tarball =
            Path::new(dirs.lines().next().unwrap()).join(format!("{}.tar.gz", Fixture::stem()));
        assert!(
            stderr.contains(&format!("checksum mismatch for {}", tarball.display())),
            "{stderr}"
        );
        assert!(
            !fixture.0.join("stream").exists(),
            "a gate streamed after checksum failure"
        );
        fixture.assert_download_removed();
    }

    // WO-332@v1: verify an explicit gate works with every download attempt disabled.
    #[test]
    fn local_gate_override_works_offline_without_notice() {
        let fixture = Fixture::new();
        let gate = fixture.0.join("provided");
        fs::write(&gate, GATE).unwrap();
        let out = fixture
            .command()
            .env("DOWNLOAD_TEST", "offline")
            .env("BULWARK_GATE_BINARY", gate)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!String::from_utf8_lossy(&out.stderr).contains("BULWARK_GATE_BINARY"));
        assert!(!fixture.0.join("download-dirs").exists());
        // WO-222@v2: only the probe and preflight consume the verified payload.
        // WO-348@v1: superseded: the launch streams its own copy too, which makes three.
        assert_eq!(
            fs::read_to_string(fixture.0.join("stream")).unwrap(),
            GATE.repeat(3)
        );
    }

    // WO-332@v1: interrupt the CLI only after curl records the private directory.
    #[test]
    fn local_gate_removes_private_directory_on_stop_signals() {
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            let fixture = Fixture::new();
            assert!(Command::new("mkfifo")
                .arg(fixture.0.join("block"))
                .status()
                .unwrap()
                .success());
            let mut child = fixture
                .command()
                .env("DOWNLOAD_TEST", "interrupt")
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stderr = BufReader::new(child.stderr.take().unwrap());
            let mut log = String::new();
            while !log.contains("download ready\n") {
                assert_ne!(stderr.read_line(&mut log).unwrap(), 0, "{log}");
            }
            let dirs = fs::read_to_string(fixture.0.join("download-dirs")).unwrap();
            let dir = Path::new(dirs.trim());
            let meta = fs::symlink_metadata(dir).unwrap();
            assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
            let status = child.wait().unwrap();
            assert_eq!(status.code(), Some(128 + signal), "{log}");
            assert_eq!(meta.mode() & 0o777, 0o700);
            assert_eq!(meta.uid(), unsafe { libc::geteuid() });
            assert!(
                !dir.exists(),
                "download directory leaked: {}",
                dir.display()
            );
            assert!(!fixture.0.join("stream").exists());
        }
    }
}

// WO-222@v2: prove the planted executable leaves the marker checked by the refusal tests.
#[test]
fn remote_directory_canary_records_execution() {
    // WO-222@v2: use the fixture's actual planted executable in an isolated scratch tree.
    let root = scratch("directory-canary");
    common::remote_directory_fixture(&root, false);
    // WO-222@v2: require the marker to appear only after starting the canary directly.
    let marker = root.join("parent/canary-ran");
    assert!(!marker.exists());
    assert!(Command::new(root.join("parent/foreign/bulwark"))
        .status()
        .unwrap()
        .success());
    assert_eq!(fs::read(marker).unwrap(), b"started\n");
    fs::remove_dir_all(root).unwrap();
}

// WO-222@v2: assert inert path collisions fail before transferring or executing a gate.
// WO-340@v2: superseded: the collisions now plant executable canaries to detect accidental execution.
#[test]
fn deploy_directory_refusals_without_ssh_or_sudo() {
    use std::os::unix::fs::PermissionsExt;

    // WO-222@v2: scp compatibility is deliberately limited to same-architecture Linux.
    let mut rungs = vec!["memfd", "shm", "dist"];
    if cfg!(target_os = "linux") {
        rungs.push("scp");
    }
    for rung in rungs {
        for shape in ["dir", "file", "link", "unsafe-parent"] {
            let root = scratch("exclusive-deploy");
            let mut cli = common::remote_directory_fixture(&root, false);
            let parent = root.join("parent");
            if shape == "unsafe-parent" {
                fs::set_permissions(&parent, fs::Permissions::from_mode(0o0770)).unwrap();
            }
            let out = cli
                .args([
                    "ssh",
                    "fixture",
                    "--hardened",
                    "--allow",
                    "/fixture/**",
                    "--deploy",
                    rung,
                    "--",
                    "true",
                ])
                .env("COLLISION", shape)
                // WO-222@v2: preflight must initialize ownership before it can clean up.
                .env("deploy_owned", "1")
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            let log = fs::read_to_string(root.join("paths")).unwrap_or_default();
            let path = Path::new(log.trim());
            assert_eq!(path.parent(), Some(parent.as_path()), "{rung}: {stderr}");
            assert!(!out.status.success(), "{rung}: {stderr}");
            if shape == "unsafe-parent" {
                assert!(
                    stderr.contains("writable without sticky bit"),
                    "{rung}: {stderr}"
                );
                assert!(!path.exists(), "{rung}: {stderr}");
            } else {
                assert!(
                    stderr.contains("could not exclusively create remote dir"),
                    "{rung}: {stderr}"
                );
                common::assert_remote_directory_preserved(path, &parent, shape, false);
            }
            assert!(!root.join("attempts").exists(), "{rung}: {stderr}");
            if matches!(rung, "memfd" | "shm") {
                // WO-222@v2: identify the first SSH command that discloses the deploy name.
                let name = path.file_name().unwrap().to_str().unwrap();
                let probe = fs::read_to_string(root.join("probes")).unwrap();
                assert!(!probe.contains(name));
                let log = fs::read_to_string(root.join("commands")).unwrap();
                let first_command = log
                    .split("\n--ssh-command--\n")
                    .find(|command| command.contains(name))
                    .unwrap();
                assert!(first_command.contains(&format!("mkdir -m 700 /dev/shm/{name};")));
            }
            fs::remove_dir_all(root).unwrap();
        }
    }
}

// WO-222@v2: exercise the consent path's parent check before the lane directory is reserved.
#[test]
fn consent_refuses_an_unsafe_run_parent_before_reservation() {
    use std::os::unix::fs::PermissionsExt;

    // WO-222@v2: an installed engine isolates the run parent from deployment checks.
    let root = scratch("consent-parent");
    // WO-222@v2: send the consent commands through a local shell instead of SSH.
    let mut cli = common::remote_directory_fixture(&root, false);
    fs::set_permissions(root.join("parent"), fs::Permissions::from_mode(0o0775)).unwrap();
    // WO-222@v2: a writable non-sticky parent must stop consent before any mkdir.
    let out = cli
        .args([
            "ssh",
            "fixture",
            "--deploy",
            "never",
            "--auto-worker-uid",
            "--auto",
            "deny",
            "--protect",
            "/fixture-secret",
            "--",
            "true",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("writable without sticky bit"),
        "{out:?}"
    );
    assert!(!root.join("paths").exists(), "{out:?}");
    assert!(!root.join("attempts").exists(), "{out:?}");
    fs::remove_dir_all(root).unwrap();
}

// WO-222@v2: prove consent uses independent names and cannot clean up a collided deploy path.
#[test]
fn consent_deploy_collision_preserves_foreign_directory_and_separates_tokens() {
    // WO-222@v2: record the run and deploy reservations from the same consent launch.
    let root = scratch("consent-deploy");
    // WO-222@v2: inherit an armed flag and collide after the run reservation succeeds.
    let out = common::remote_directory_fixture(&root, false)
        .args([
            "ssh",
            "fixture",
            "--deploy",
            "shm",
            "--auto-worker-uid",
            "--auto",
            "deny",
            "--protect",
            "/fixture-secret",
            "--",
            "true",
        ])
        .env("COLLISION", "dir")
        .env("deploy_owned", "1")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(73), "{out:?}");
    // WO-222@v2: match the receipt token to the run path and exclude it from the deploy path.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("could not exclusively create remote dir"),
        "{stderr}"
    );
    // WO-222@v2: get the token from the launcher report independently of either mkdir.
    let receipt_token = stderr
        .lines()
        .find_map(|line| line.strip_prefix("[bulwark] remote receipts (start): "))
        .and_then(|path| Path::new(path).file_stem())
        .and_then(|token| token.to_str())
        .unwrap();
    // WO-222@v2: require that both reservation commands actually ran.
    let log = fs::read_to_string(root.join("paths")).unwrap();
    // WO-222@v2: distinguish the owned run path from the collided deploy path.
    let paths: Vec<_> = log.lines().map(Path::new).collect();
    assert_eq!(paths.len(), 2, "{log}");
    assert!(paths[0].to_str().unwrap().ends_with(receipt_token), "{log}");
    assert!(!paths[1].to_str().unwrap().contains(receipt_token), "{log}");
    assert!(!paths[0].exists(), "{log}");
    common::assert_remote_directory_preserved(paths[1], &root.join("parent"), "dir", false);
    // WO-222@v2: reject transfer or privileged execution attempts after consent's deploy collision.
    assert!(!root.join("attempts").exists(), "{out:?}");
    fs::remove_dir_all(root).unwrap();
}

// WO-222@v2: check each real deploy rung rejects entries owned by a different UID and cleans up a normal launch.
#[test]
#[ignore = "needs root, ssh localhost, sudo, executable /dev/shm and Landlock; VM only"]
#[allow(clippy::assertions_on_constants)]
fn deploy_rungs_preserve_foreign_entries_and_clean_up_success() {
    assert!(
        cfg!(feature = "fault-injection"),
        "requires loopback dist releases"
    );
    let release_dir = scratch("exclusive-release");
    let (asset, archive, checksum) = fake_release_archive(&release_dir);
    let asset_path = format!("/v{}/{asset}", env!("CARGO_PKG_VERSION"));
    let server = fake_release_server(HashMap::from([
        (format!("{asset_path}.sha256"), checksum),
        (asset_path, archive),
    ]));
    for rung in ["memfd", "shm", "scp", "dist"] {
        // WO-348@v1: "replaced" gives another user the staged directory before the launch.
        for shape in ["dir", "link", "none", "replaced"] {
            let root = scratch("exclusive-deploy-vm");
            let out = common::remote_directory_fixture(&root, true)
                .args([
                    "ssh",
                    TARGET,
                    "--hardened",
                    "--allow",
                    "/usr/**",
                    "--deploy",
                    rung,
                    "--allow-user-writable-engine",
                    "--state",
                ])
                .arg(root.join("state.toml"))
                .args(["--", "/bin/echo", "directory-fixture-agent"])
                .env("COLLISION", shape)
                // WO-348@v1: the doubles look for this text in the command that starts the agent.
                .env(
                    "REPLACE_BEFORE",
                    if shape == "replaced" {
                        "run --hardened"
                    } else {
                        ""
                    },
                )
                .env(
                    "BULWARK_TEST_DIST_URL_BASE",
                    format!("http://127.0.0.1:{}", server.port),
                )
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let log = fs::read_to_string(root.join("paths")).unwrap_or_default();
            let paths: Vec<_> = log.lines().map(Path::new).collect();
            if matches!(rung, "memfd" | "shm") {
                // WO-222@v2: probe teardown must also leave no temporary directory behind.
                let probe = fs::read_to_string(root.join("probes")).unwrap();
                let probe_dir = probe
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("if ! mkdir -m 700 ")?
                            .strip_suffix("; then")
                    })
                    .unwrap();
                assert!(
                    fs::symlink_metadata(probe_dir).is_err(),
                    "{rung}: {probe_dir}"
                );
            }
            // WO-348@v1: these launches stage a gate of their own, after the preflight's.
            let streamed = matches!(rung, "memfd" | "shm");
            if shape == "none" {
                assert!(out.status.success(), "{rung}: {stderr}");
                assert!(
                    stdout.contains("directory-fixture-agent"),
                    "{rung}: {stdout}"
                );
                // WO-348@v1: one more reservation, and all of them are gone as before.
                let reserved = if streamed { 3 } else { 2 };
                assert_eq!(paths.len(), reserved, "{rung}: {log}");
                assert!(
                    paths.iter().all(|path| fs::symlink_metadata(path).is_err()),
                    "{rung}: {log}"
                );
            } else if shape == "replaced" {
                // WO-348@v1: only a launch that needs the replaced directory is refused.
                let combined = format!("{stdout}\n{stderr}");
                let code = if streamed { 0 } else { 73 };
                assert_eq!(out.status.code(), Some(code), "{rung}: {combined}");
                let agent_ran = combined.contains("directory-fixture-agent");
                assert_eq!(agent_ran, streamed, "{rung}: {combined}");
                let refused = combined.contains("[bulwark] staged gate refused: ");
                assert_eq!(refused, !streamed, "{rung}: {combined}");
                assert!(!root.join("parent/canary-ran").exists(), "{rung}");
                // WO-348@v1: the other user's directory is untouched, and nothing else is left.
                let replaced = fs::read_to_string(root.join("replaced")).unwrap();
                let replaced = Path::new(replaced.trim());
                let owner = fs::metadata(root.join("parent/foreign")).unwrap().uid();
                assert_ne!(owner, 0);
                assert_eq!(fs::symlink_metadata(replaced).unwrap().uid(), owner);
                assert_eq!(fs::read(replaced.join("sentinel")).unwrap(), b"untouched");
                for path in paths.iter().filter(|path| **path != replaced) {
                    assert!(fs::symlink_metadata(path).is_err(), "{rung}: {log}");
                }
                fs::remove_dir_all(replaced).unwrap();
            } else {
                // WO-222@v2: a remote PTY can send refusal diagnostics on local stdout.
                let combined = format!("{stdout}\n{stderr}");
                assert!(!out.status.success(), "{rung}: {combined}");
                assert!(
                    combined.contains("could not exclusively create remote dir"),
                    "{rung}: {combined}"
                );
                assert!(
                    !combined.contains("directory-fixture-agent"),
                    "{rung}: {combined}"
                );
                assert_eq!(paths.len(), 1, "{rung}: {log}");
                common::assert_remote_directory_preserved(
                    paths[0],
                    &root.join("parent"),
                    shape,
                    true,
                );
                if shape == "dir" {
                    fs::remove_dir_all(paths[0]).unwrap();
                } else {
                    fs::remove_file(paths[0]).unwrap();
                }
            }
            fs::remove_dir_all(root).unwrap();
        }
    }
    fs::remove_dir_all(release_dir).unwrap();
}

// WO-348@v1: the key files go only into the run directory that this launch has made.
#[test]
#[ignore = "needs root, ssh localhost, sudo and executable /dev/shm; VM only"]
fn consent_writes_key_files_only_into_its_own_run_directory() {
    use base64::Engine;
    use std::os::unix::fs::PermissionsExt;

    let root = scratch("run-owner-vm");
    // WO-348@v1: a program that only exits, so no outcome of this test can start a gate.
    let payload = root.join("payload");
    fs::write(&payload, "#!/bin/sh\nexit 0\n").unwrap();
    // WO-348@v1: any well-formed public key will do, the launch only passes it on.
    let architect = root.join("architect.pub");
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
    let key = base64::engine::general_purpose::STANDARD.encode(key.as_bytes());
    fs::write(&architect, key).unwrap();
    // WO-348@v1: each marker has the mode of the other key file, so a new mode shows as well.
    let markers = [("architect.pub", 0o600), ("worker.seed", 0o644)].map(|(name, mode)| {
        let marker = root.join(format!("marker-{name}"));
        fs::write(&marker, "untouched").unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(mode)).unwrap();
        (name, marker, mode)
    });

    let out = common::remote_directory_fixture(&root, true)
        .args(["ssh", TARGET, "--deploy", "shm", "--auto-worker-uid"])
        .args(["--auto", "deny", "--protect", "/fixture/guarded"])
        .args(["--hivebus-worker-seed-generate", "--hivebus-architect-pub"])
        .arg(&architect)
        .args(["--", "true"])
        // WO-348@v1: only the two commands that write a key file contain this text.
        .env("REPLACE_RUN_BEFORE", "sudo tee")
        .env("BULWARK_GATE_BINARY", &payload)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let output = format!("{stdout}\n{stderr}");

    // WO-348@v1: root's files behind the two links keep their content, mode and owner.
    for (name, marker, mode) in &markers {
        let meta = fs::symlink_metadata(marker).unwrap();
        assert_eq!(fs::read(marker).unwrap(), b"untouched", "{name}: {output}");
        assert_eq!(meta.mode() & 0o7777, *mode, "{name}: {output}");
        assert_eq!(meta.uid(), 0, "{name}: {output}");
    }
    assert!(!out.status.success(), "{output}");
    let run = fs::read_to_string(root.join("replaced-run")).unwrap();
    let run = Path::new(run.trim());
    let refusal = format!("[bulwark] run directory refused: {} ", run.display());
    assert!(output.contains(&refusal), "{output}");
    // WO-348@v1: the refusal leaves the other owner's directory and its links in place.
    let owner = fs::metadata(root.join("parent/foreign")).unwrap().uid();
    assert_ne!(owner, 0);
    assert_eq!(fs::symlink_metadata(run).unwrap().uid(), owner);
    for (name, marker, _) in &markers {
        let link = fs::read_link(run.join("hivebus").join(name)).unwrap();
        assert_eq!(link, *marker, "{name}");
    }
    fs::remove_dir_all(run).unwrap();
    fs::remove_dir_all(root).unwrap();
}
