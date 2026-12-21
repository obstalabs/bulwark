//! WO-9 remote-gate integration test. Exercises the remote consent mode's
//! decision/prompt split through the real binary + FIFO lanes (no SSH needed —
//! SSH is only transport; this tests the enforcement + lane logic that runs on
//! the remote host). Requires Linux + root for fanotify, so `#[ignore]` + sudo.

use std::fs;
use std::io::Write;
// WO-225: stat the protected file for dev+ino and lock down scratch dir mode for receipts.
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
// WO-225: share the relay's grant timestamp and deny-witness flag with the test.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
// WO-225: bound the relay's wait for the deny receipt to become durable.
use std::time::{Duration, Instant};

// WO-9@v1: drive the built binary as the remote gate whose decisions are relayed.
fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bulwark"))
}

// WO-9@v1: give each remote-consent scenario its own lane FIFOs and protected file.
fn scratch(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bulwark-remote-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    // WO-225: enforce 0700 regardless of inherited umask so check_run_receipts_path
    // (src/main.rs) accepts this root-owned scratch directory as a receipts parent.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

// WO-9@v1: model the prompt and verdict lanes as owner-only FIFOs, as over SSH.
/// Make a FIFO at `path` via `mkfifo`.
fn mkfifo(path: &std::path::Path) {
    let ok = Command::new("mkfifo")
        .arg("-m")
        .arg("600")
        .arg(path)
        .status()
        .expect("mkfifo");
    assert!(ok.success(), "mkfifo failed for {}", path.display());
}

// WO-225: wall-clock milliseconds in the same unit as the receipts' ts_ms field
// (src/receipt.rs now_unix_millis), so grant and receipt times compare directly.
fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

// WO-225: select one protected inode's decision records from a receipts file
// (JSON lines, src/receipt.rs to_json_line). dev+ino is the gate's stable
// identity for the protected file; the summary line and other files' records
// carry no matching inode and are excluded.
fn records_for_inode(body: &str, dev: u64, ino: u64) -> Vec<serde_json::Value> {
    body.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|r| r["dev"].as_u64() == Some(dev) && r["ino"].as_u64() == Some(ino))
        .collect()
}

// WO-9@v1: the remote gate denies first, then serves the operator's allow-session grant from cache.
#[test]
#[ignore = "requires Linux + root for fanotify"]
fn remote_split_denies_then_caches_allow_session() {
    let dir = scratch("split");
    let secret = dir.join("secret.env");
    let agent_out = dir.join("agent.out");
    let prompts = dir.join("prompts");
    let verdicts = dir.join("verdicts");
    fs::write(&secret, "SECRETVALUE=remote\n").unwrap();
    mkfifo(&prompts);
    mkfifo(&verdicts);

    // WO-225: the gate writes its per-decision audit trail here (--receipts).
    // dev+ino from the local stat is the protected identity the receipts record
    // (src/gate.rs inode_of_fd); the atoms carry the relay's grant time and its
    // witness that the deny receipt was durable BEFORE the allow-session.
    let receipts = dir.join("receipts.jsonl");
    let meta = fs::metadata(&secret).unwrap();
    let (dev, ino) = (meta.dev(), meta.ino());
    let grant_ms = Arc::new(AtomicU64::new(0));
    let deny_witnessed = Arc::new(AtomicBool::new(false));

    // Relay thread: read each prompt, echo back an allow-session for its scoped
    // grant on the verdict lane. This stands in for the local operator.
    let prompts_r = prompts.clone();
    let verdicts_w = verdicts.clone();
    // WO-225: the relay witnesses the deny receipt in the file before granting.
    let receipts_r = receipts.clone();
    let grant_ms_w = Arc::clone(&grant_ms);
    let deny_witnessed_w = Arc::clone(&deny_witnessed);
    let relay = thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        let pf = std::fs::File::open(&prompts_r).expect("open prompts");
        // O_RDWR keeps the verdict FIFO writable without blocking.
        let mut vf = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&verdicts_w)
            .expect("open verdicts");
        for line in BufReader::new(pf).lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            if let Some(rest) = line.strip_prefix("CONSENT\t") {
                // WO-225: match the prompt's scoped grant and path to the protected
                // file (src/remote.rs emit_prompt wire format) before answering.
                let expected_grant_prefix = format!("{dev}:{ino}:");
                let grant = rest
                    .split('\t')
                    .find_map(|p| p.strip_prefix("grant="))
                    .unwrap_or("");
                let path = rest
                    .split('\t')
                    .find_map(|p| p.strip_prefix("path="))
                    .unwrap_or("");
                if !grant.starts_with(&expected_grant_prefix) || !path.ends_with("secret.env") {
                    continue;
                }
                // WO-225: grant only AFTER the deny receipt for the protected
                // inode is durable in the receipts file — "deny recorded before
                // the allow-session" becomes constructive, not a timestamp race
                // (the receipt is stamped off-loop, src/receipt.rs). Bounded to
                // 2s (< the agent's 3s sleep): if no deny record ever appears
                // (e.g. an allow-everything gate), grant anyway so the run
                // finishes and the receipt assertions fail loudly, not hang.
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    if let Ok(body) = fs::read_to_string(&receipts_r) {
                        if records_for_inode(&body, dev, ino)
                            .iter()
                            .any(|r| r["decision"] == "deny")
                        {
                            deny_witnessed_w.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                // WO-225: advance past the deny receipt's millisecond so deny_ts < grant
                // holds strictly even when receipt write and witness share a millisecond;
                // capture delivered_ms immediately before writing+flushing allow-session
                // so a premature cache allow before delivery always has ts_ms < grant.
                thread::sleep(Duration::from_millis(5));
                let delivered_ms = unix_ms();
                if writeln!(vf, "allow-session {grant}").is_ok() && vf.flush().is_ok() {
                    grant_ms_w.store(delivered_ms, Ordering::SeqCst);
                }
                break; // one grant is enough for this test
            }
        }
    });

    // The remote gate: first read denied, second read (after the relay's
    // allow-session lands) passes from cache.
    // WO-225: capture the FIRST read (text + cat exit) to its own file BEFORE the
    // sleep, so the pre-grant denial is witnessed — r1 previously went to
    // inherited stdout and was never asserted (an allow-everything gate passed).
    let first_out = dir.join("first.out");
    let inner = format!(
        "r1=$(cat {s} 2>&1); rc1=$?; echo \"r1=[$r1] rc1=$rc1\" > {out1} 2>&1; \
         sleep 3; echo r2=[$(cat {s} 2>&1)] > {out} 2>&1",
        s = secret.display(),
        out1 = first_out.display(),
        out = agent_out.display(),
    );
    let status = Command::new(bin())
        .args([
            "run",
            "--allow-user-writable-engine",
            "--allow-root",
            "--consent",
            "remote",
            "--host-label",
            "test",
        ])
        .arg("--prompt-out")
        .arg(&prompts)
        .arg("--verdict-in")
        .arg(&verdicts)
        .arg("--protect")
        .arg(&secret)
        // WO-225: record every gate decision so the assertions below can bind
        // the first read to a deny receipt and the second to a cache-allow.
        .arg("--receipts")
        .arg(&receipts)
        // WO-149@v1: isolate this test's integrity state from the host default.
        .arg("--state")
        .arg(dir.join("state.toml"))
        .arg("--")
        .args(["bash", "-c", &inner])
        .status()
        .expect("spawn remote gate");
    // WO-103: the gate exits with the child's status and the script ends in an
    // `echo ... > file` redirect, so a non-zero status means the remote gate did
    // not run the agent (no root/fanotify, lane open failure, child killed).
    assert!(
        status.success(),
        "remote gate did not run the agent: {status}"
    );
    let _ = relay.join();
    thread::sleep(Duration::from_millis(200));

    // WO-225: the FIRST read must have been DENIED before the allow-session
    // landed: first.out is written before `sleep 3`, and the relay only grants
    // after the prompt the first read emits — so this capture is pre-grant by
    // construction. fanotify denies with EPERM ("Operation not permitted",
    // src/gate.rs); "Permission denied" (EACCES) is accepted for surfaces that
    // deny with it. Neither string can appear on a successful read.
    let first = fs::read_to_string(&first_out)
        .expect("first.out missing: the supervised command never wrote its first read");
    let rc1: i32 = first
        .split("rc1=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("first read exit code not captured; got: {first:?}"));
    assert_ne!(
        rc1, 0,
        "the first read must exit non-zero (denied before the grant); got: {first:?}"
    );
    assert!(
        first.contains("Operation not permitted") || first.contains("Permission denied"),
        "the first read must show the kernel denial; got: {first:?}"
    );
    assert!(
        !first.contains("SECRETVALUE"),
        "the first read must not leak the secret before the grant; got: {first:?}"
    );

    // WO-103: a missing agent.out must fail here, not as an opaque content miss.
    let second = fs::read_to_string(&agent_out)
        .expect("agent.out missing: the supervised command never wrote its second read");
    assert!(
        second.contains("SECRETVALUE"),
        "the second read must pass from cache after allow-session; got: {second:?}"
    );

    // WO-225: the gate's own audit trail must record the FIRST read as a
    // decision:deny for the protected inode BEFORE the allow-session, and the
    // second read as an allow served from the session cache. The denied TEXT
    // alone could come from an unrelated read failure; only the gate's receipt
    // for this dev+ino proves the remote consent path made the decision.
    let body = fs::read_to_string(&receipts)
        .expect("receipts file missing: the remote gate wrote no audit trail (--receipts)");
    let recs = records_for_inode(&body, dev, ino);
    let deny = recs
        .iter()
        .find(|r| r["decision"] == "deny")
        .unwrap_or_else(|| {
            panic!(
                "no decision:deny receipt for the protected inode (dev={dev} ino={ino}); \
             the denied first read was not the gate's recorded decision. receipts:\n{body}"
            )
        });
    // WO-225: the remote provider denies uncached first touches immediately
    // (Verdict::Deny, Source::Timeout — src/remote.rs); an operator round-trip
    // or a teardown deny would carry a different source.
    assert_eq!(
        deny["source"], "timeout",
        "the first deny must be the remote immediate-deny; receipts:\n{body}"
    );
    assert!(
        deny["path"].as_str().unwrap_or("").ends_with("secret.env"),
        "the deny receipt must name the protected file; receipts:\n{body}"
    );
    // WO-225: the FIRST recorded decision for the inode must be the deny — a
    // cache pre-seeded with allow (or an allow-everything gate) shows allow first.
    assert_eq!(
        recs[0]["decision"], "deny",
        "the first recorded decision for the protected inode must be deny; receipts:\n{body}"
    );
    let grant = grant_ms.load(Ordering::SeqCst);
    assert_ne!(
        grant, 0,
        "the relay never sent allow-session (no consent prompt arrived)"
    );
    assert!(
        deny_witnessed.load(Ordering::SeqCst),
        "the deny receipt was not durable in the receipts file before the allow-session grant"
    );
    // WO-225: the deny receipt must be stamped strictly earlier than the relay's
    // allow-session grant delivery.
    let deny_ts = deny["ts_ms"]
        .as_u64()
        .unwrap_or_else(|| panic!("deny receipt missing ts_ms; receipts:\n{body}"));
    assert!(
        deny_ts < grant,
        "the deny receipt must be stamped earlier than the allow-session grant \
         (deny_ts={deny_ts}, grant={grant}); receipts:\n{body}"
    );
    let allow = recs
        .iter()
        .find(|r| r["decision"] == "allow")
        .unwrap_or_else(|| {
            panic!(
                "no allow receipt for the protected inode (dev={dev} ino={ino}) after the \
             grant; receipts:\n{body}"
            )
        });
    // WO-225: the second read must be served from the session cache the
    // allow-session populated (Source::Cache — src/remote.rs), not a static allow.
    assert_eq!(
        allow["source"], "cache",
        "the second read must pass from the session cache; receipts:\n{body}"
    );
    // WO-225: bind the cache-allow receipt (and every allow for this inode) to
    // the relay's grant delivery timestamp so a premature cache authorization
    // before allow-session fails.
    let allow_ts = allow["ts_ms"]
        .as_u64()
        .unwrap_or_else(|| panic!("allow receipt missing ts_ms; receipts:\n{body}"));
    assert!(
        allow_ts >= grant,
        "the cache-allow receipt must not be earlier than the allow-session grant \
         (allow_ts={allow_ts}, grant={grant}); receipts:\n{body}"
    );
    assert!(
        recs.iter()
            .filter(|r| r["decision"] == "allow")
            .all(|r| r["ts_ms"].as_u64().unwrap_or(0) >= grant),
        "no allow receipt for the protected inode may precede the allow-session grant \
         (grant={grant}); receipts:\n{body}"
    );
    assert!(
        allow_ts >= deny_ts,
        "the allow receipt must follow the deny receipt; receipts:\n{body}"
    );
}
