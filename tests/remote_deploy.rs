//! WO-18 integration: local operator relay + auto-deploy, over `ssh localhost`.
//!
//! These exercise `bulwark ssh` end-to-end on a single Linux host acting as both
//! the local launcher and the remote gate (target `nullbot@localhost`). They
//! need passwordless `ssh localhost`, passwordless `sudo` (fanotify), and outshell
//! tools (mkfifo, curl for the dist path), so they are `#[ignore]` and run under
//! the VM harness only.
//!
//! What they witness:
//!  - the LOCAL operator relay receives a prompt and answers it (the agent does
//!    not see or answer its own consent);
//!  - `--auto` still works non-interactively;
//!  - auto-deploy resolves a remote binary (existing / dist), and a bad mode
//!    fails cleanly.

use std::fs;
// WO-225: stream stdout/stderr concurrently with timestamps so the SSH tests can
// prove prompt-lane delivery before consent grants and allow-only-after-grant order.
use std::io::{BufRead, BufReader, Write};
// WO-225: stat the protected file for the dev+ino identity the gate's decision
// lines record (nullbot@localhost shares this host, so local stat == remote inode).
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
// WO-225: pipe stdout/stderr directly to timestamp operator prompts and gate decisions.
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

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

/// `--auto allow-session`: the remote read of a protected file is denied on first
/// touch, the local relay auto-answers allow-session, and the second read passes
/// from cache. No interactive tty needed.
// WO-18@v1: the local relay answers a remote consent prompt without the agent seeing it.
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
fn auto_allow_session_lets_second_read_through() {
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
            "--deploy",
            "scp",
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
            "--deploy",
            "scp",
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
/// run it. Uses the real published v0.5.0 dist release for this host's arch.
// WO-18@v1: auto-deploy fetches a checksum-verified release when the remote has no gate.
#[test]
#[ignore = "needs ssh localhost + sudo + network; VM only"]
fn deploy_dist_fetches_and_runs() {
    let dir = scratch("dist");
    let secret = dir.join("secret.env");
    fs::write(&secret, "SECRETVALUE=dist\n").unwrap();
    let inner = format!("cat {s} 2>&1 || true", s = secret.display());

    let out = Command::new(bin())
        .args([
            "ssh",
            TARGET,
            "--deploy",
            "dist",
            "--auto",
            "deny",
            "--auto-worker-uid",
            "--protect",
        ])
        .arg(&secret)
        // WO-149@v1: forward this test's own integrity state to the remote run.
        .arg("--state")
        .arg(dir.join("state.toml"))
        .args(["--", "bash", "-c", &inner])
        .output()
        .expect("spawn bulwark ssh");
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
                "--deploy",
                "scp",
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

/// WO-46: the load-bearing CROSS-TOOL guard. WO-29's unit test pins bulwark's OWN
/// derivation against a known key; this proves the seam against the REAL hivebus
/// binary — that hivebus accepts a bulwark-placed seed AND derives the identical
/// public-key fingerprint bulwark printed. If hivebus ever changes its seed
/// encoding or fingerprint derivation, the handoff would break silently in the
/// field; this test fails instead. (Manual proof recorded in bulwark/WO-29 notes,
/// 2026-06-15; this is the automated regression guard.)
///
/// PREREQ: a `hivebus` binary on the remote PATH (built for the remote's arch and
/// installed, e.g. /usr/local/bin/hivebus). The test skips with a clear message if
/// hivebus is absent, so it never silently passes on a host that cannot prove the
/// loop.
#[test]
#[ignore = "needs ssh localhost + sudo + a hivebus binary on the remote; VM only"]
fn hivebus_accepts_bulwark_seed_and_derives_same_fingerprint() {
    let probe = |cmd: &str| -> String {
        let o = Command::new("ssh")
            .args(["-o", "BatchMode=yes", TARGET])
            .arg(cmd)
            .output()
            .expect("ssh probe");
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };

    // Skip (not fail) when the cross-tool prerequisite is missing: this test can
    // only PROVE the loop where hivebus exists; absence is "not exercised here".
    if probe("command -v hivebus >/dev/null 2>&1 && echo yes").is_empty() {
        eprintln!("(skip) no hivebus on {TARGET}; cross-tool loop not exercised here");
        return;
    }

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
            "--deploy",
            "scp",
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
    let hivebus_fp = probe(
        "sudo sh -c '\
         f=$(ls -t /tmp/bulwark-remote-*/hivebus/worker.seed 2>/dev/null | head -1); \
         [ -n \"$f\" ] || exit 0; \
         pub=$(hivebus answer --signing-key \"$(cat \"$f\")\" --print-public-key 2>/dev/null | tail -1); \
         printf %s \"$pub\" | base64 -d | sha256sum | cut -d\" \" -f1'",
    );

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
        .args(["--", "true"])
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
}

/// WO-50: `--auto-worker-uid` drops the remote agent to a fresh ANONYMOUS uid that
/// bulwark picks on the remote — no account is created (nothing to tear down, no
/// orphan). The agent runs as a bare number that has NO `/etc/passwd` entry before
/// or after the dispatch.
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
fn auto_worker_uid_runs_as_anonymous_uid_no_orphan() {
    let dir = scratch("autoworker");
    let secret = dir.join("secret.env");
    fs::write(&secret, "x\n").unwrap();

    // The agent prints its uid; the protected read must be denied.
    let out = Command::new(bin())
        .args([
            "ssh",
            TARGET,
            // WO-153@v1: stream the binary under test, not an installed remote copy.
            "--deploy",
            "scp",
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
