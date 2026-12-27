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

// WO-333@v1: exercise the real launcher and cleanup script without a remote kernel or sudo.
struct RemoteTeardown {
    root: PathBuf,
    cli: std::process::Child,
    reaped: bool,
}

// WO-333@v1: drive the launcher and observe its teardown.
impl RemoteTeardown {
    // WO-333@v1: use command doubles so the teardown regression runs on macOS and Linux.
    fn start(mode: &str, agent_code: &str) -> Self {
        use std::os::unix::process::CommandExt;

        let root = scratch(&format!("teardown-{mode}-{agent_code}"));
        mkfifo(&root.join("hold"));
        let ssh = r#"#!/bin/sh
set -eu
wait_reaped() {
  while [ ! -s "$WO333_ROOT/$1.pid" ]; do sleep 0.01; done
  pid=$(cat "$WO333_ROOT/$1.pid")
  while kill -0 "$pid" 2>/dev/null; do sleep 0.01; done
}
for command do :; done
case "$command" in
  'id -u') echo 0; exit 0 ;;
  *'getent passwd'*) echo 60001; exit 0 ;;
  'command -v bulwark') echo bulwark; exit 0 ;;
  *'run --consent remote'*)
    printf '%s\n' "$$" > "$WO333_ROOT/gate.pid"
    case "$WO333_MODE" in
      delayed|delayed_pipe|verdict_before_eof) ;;
      lane_then_result)
        touch "$WO333_ROOT/teardown"
        wait_reaped verdict
        exit "$WO333_CODE"
        ;;
      disconnect)
        touch "$WO333_ROOT/teardown"
        for lane in prompt verdict; do wait_reaped "$lane"; done
        exit 255
        ;;
      *)
        touch "$WO333_ROOT/teardown"
        exec /bin/cat "$WO333_ROOT/hold"
        ;;
    esac
    ;;
  *'exec cat '*|*'conv=nocreat status=none'*)
    case "$command" in *'exec cat '*) lane=prompt ;; *) lane=verdict ;; esac
    printf '%s\n' "$$" > "$WO333_ROOT/$lane.pid"
    while [ ! -f "$WO333_ROOT/teardown" ]; do sleep 0.01; done
    case "$WO333_MODE:$lane" in
      delayed_pipe:verdict) wait_reaped prompt; exit 141 ;;
      verdict_before_eof:verdict) exit 141 ;;
      verdict_before_eof:prompt) wait_reaped verdict ;;
      lane_then_result:prompt) exec /bin/cat "$WO333_ROOT/hold" ;;
      lane_then_result:verdict) exit 141 ;;
      grace:prompt|group_stop:*) exec /bin/cat "$WO333_ROOT/hold" ;;
      grace:verdict)
        while [ ! -f "$WO333_ROOT/release" ]; do sleep 0.01; done
        exit 141
        ;;
      verdict_first:prompt) wait_reaped verdict; exit 1 ;;
      absent:verdict|absent_prompt:prompt) exit 74 ;;
      disconnect:*) exit 255 ;;
    esac
    exit 0
    ;;
esac
command=$(printf '%s\n' "$command" | sed 's|/tmp/bulwark-remote-|./bulwark-remote-|g')
exec /bin/sh -c "$command"
"#;
        let sudo = r#"#!/bin/sh
set -eu
if [ "$1" = -n ]; then
  if [ ! -f "$WO333_ROOT/teardown" ]; then
    touch "$WO333_ROOT/teardown"
    for lane in prompt verdict; do
      while [ ! -s "$WO333_ROOT/$lane.pid" ]; do sleep 0.01; done
      pid=$(cat "$WO333_ROOT/$lane.pid")
      while kill -0 "$pid" 2>/dev/null; do sleep 0.01; done
    done
    sleep 5
  fi
  shift
  "$@"
  echo done >> "$WO333_ROOT/cleanup"
  exit 0
fi
while [ "$1" != --receipts ]; do shift; done
receipt=${2##*/}
while [ "$1" != -- ]; do shift; done
shift
rc=0
"$@" || rc=$?
printf '%s\n' '{"kind":"summary","file":{"state":"finished","dropped":0}}' > "$WO333_ROOT/$receipt"
exit "$rc"
"#;
        for (name, script) in [("ssh", ssh), ("sudo", sudo)] {
            fs::write(root.join(name), script).unwrap();
            fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cli = Command::new(bin())
            .args([
                "ssh",
                "fixture.invalid",
                "--deploy",
                "never",
                "--auto-worker-uid",
                "--protect",
                "/fixture/guarded",
                "--auto",
                "deny",
                "--",
                "/bin/sh",
                "-c",
                &format!("exit {agent_code}"),
            ])
            .env(
                "PATH",
                std::env::join_paths([
                    root.as_path(),
                    std::path::Path::new("/usr/bin"),
                    std::path::Path::new("/bin"),
                ])
                .unwrap(),
            )
            .env("WO333_ROOT", &root)
            .env("WO333_MODE", mode)
            .env("WO333_CODE", agent_code)
            .current_dir(&root)
            .stderr(fs::File::create(root.join("stderr")).unwrap())
            .process_group(0)
            .spawn()
            .unwrap();
        Self {
            root,
            cli,
            reaped: false,
        }
    }

    // WO-333@v1: bound fixture waits while polling an observable event.
    fn until<T>(&self, bound: Duration, mut observe: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + bound;
        loop {
            if let Some(value) = observe() {
                return value;
            }
            assert!(
                Instant::now() < deadline,
                "fixture timed out after {bound:?}\n{}",
                self.stderr()
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    // WO-333@v1: capture the actual launcher diagnostic for status and timeout assertions.
    fn stderr(&self) -> String {
        fs::read_to_string(self.root.join("stderr")).unwrap()
    }

    // WO-333@v1: bound how long the launcher takes to return its result.
    fn wait(&mut self, bound: Duration) -> i32 {
        let deadline = Instant::now() + bound;
        loop {
            if let Some(status) = self.cli.try_wait().unwrap() {
                self.reaped = true;
                return status.code().unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "launcher timed out after {bound:?}\n{}",
                self.stderr()
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

// WO-333@v1: release the fixture processes and files.
impl Drop for RemoteTeardown {
    // WO-333@v1: signal the process group only while its leader PID is still reserved.
    fn drop(&mut self) {
        if !self.reaped {
            unsafe { libc::kill(-(self.cli.id() as i32), libc::SIGKILL) };
            let _ = self.cli.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

// WO-333@v1: require the original agent result after a five-second cleanup.
#[test]
fn remote_teardown_preserves_agent_status_and_evidence() {
    let mut failures = Vec::new();
    for (mode, agent_code, expected) in [
        ("delayed", "0", 0),
        ("delayed", "23", 23),
        ("delayed_pipe", "0", 0),
        ("delayed_pipe", "23", 23),
    ] {
        let mut run = RemoteTeardown::start(mode, agent_code);
        let actual = run.wait(Duration::from_secs(12));
        if actual != expected || run.stderr().contains("lane closed before the gate") {
            failures.push(format!(
                "{mode}: expected {expected}, got {actual}\n{}",
                run.stderr()
            ));
            continue;
        }
        // WO-348@v1: the second cleanup pass finds the directory gone and has nothing to remove.
        assert_eq!(
            fs::read_to_string(run.root.join("cleanup")).unwrap(),
            "done\n"
        );
        assert!(!fs::read_dir(&run.root).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("bulwark-remote-")
        }));
        let stderr = run.stderr();
        let receipt = stderr
            .lines()
            .find_map(|line| {
                line.strip_prefix("[bulwark] remote receipts (exit): /var/lib/bulwark/ssh/")
            })
            .unwrap();
        let summary: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(run.root.join(receipt)).unwrap()).unwrap();
        assert_eq!(summary["file"]["state"], "finished");
        assert_eq!(summary["file"]["dropped"], 0);
        assert!(
            !stderr.contains("remote record may be incomplete"),
            "{stderr}"
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// WO-333@v1: the absence sentinel fails immediately on either lane.
#[test]
fn remote_teardown_absent_controls_are_immediate() {
    for (mode, lane) in [("absent", "verdict"), ("absent_prompt", "prompt")] {
        let mut run = RemoteTeardown::start(mode, "0");
        run.until(Duration::from_secs(5), || {
            run.root.join("teardown").exists().then_some(())
        });
        assert_eq!(run.wait(Duration::from_millis(1500)), 1);
        let stderr = run.stderr();
        assert!(
            stderr.contains(&format!(
                "remote {lane} lane closed before the gate (status exit status: 74)"
            )),
            "{stderr}"
        );
    }
}

// WO-333@v1: a verdict exit gets the two-second grace while the prompt stays open.
#[test]
fn remote_teardown_failed_verdict_waits_and_reaps() {
    let mut run = RemoteTeardown::start("grace", "0");
    let pids: Vec<libc::pid_t> = ["gate", "prompt", "verdict"]
        .into_iter()
        .map(|lane| {
            run.until(Duration::from_secs(5), || {
                fs::read_to_string(run.root.join(format!("{lane}.pid")))
                    .ok()?
                    .trim()
                    .parse()
                    .ok()
            })
        })
        .collect();

    let started = Instant::now();
    fs::write(run.root.join("release"), "").unwrap();
    assert_eq!(run.wait(Duration::from_secs(5)), 1);
    let stderr = run.stderr();
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "lane failed after {:?}\n{stderr}",
        started.elapsed()
    );
    assert!(
        stderr.contains("remote verdict lane closed before the gate (status exit status: 141)"),
        "{stderr}"
    );
    for pid in pids {
        assert_eq!(
            unsafe { libc::kill(pid, 0) },
            -1,
            "transport {pid} survived"
        );
    }
}

// WO-333@v1: clean verdict EOF cannot extend the grace for a prompt failure.
#[test]
fn remote_teardown_clean_verdict_does_not_mask_prompt_failure() {
    let started = Instant::now();
    let mut run = RemoteTeardown::start("verdict_first", "0");
    assert_eq!(run.wait(Duration::from_secs(5)), 1);
    let stderr = run.stderr();
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "lane failed after {:?}\n{stderr}",
        started.elapsed()
    );
    assert!(stderr.contains("lane closed before the gate"), "{stderr}");
}

// WO-333@v1: release the main disconnect only after the launcher reaps both lanes.
#[test]
fn remote_teardown_disconnect_after_lanes_preserves_status() {
    let mut run = RemoteTeardown::start("disconnect", "0");
    assert_eq!(run.wait(Duration::from_secs(5)), 255, "{}", run.stderr());
}

// WO-333@v1: signal the launcher and its three active transports together.
#[test]
fn remote_teardown_process_group_stop_wins() {
    let mut run = RemoteTeardown::start("group_stop", "0");
    for lane in ["gate", "prompt", "verdict"] {
        run.until(Duration::from_secs(5), || {
            run.root.join(format!("{lane}.pid")).exists().then_some(())
        });
    }
    assert_eq!(
        unsafe { libc::kill(-(run.cli.id() as i32), libc::SIGTERM) },
        0
    );
    assert_eq!(
        run.wait(Duration::from_millis(1500)),
        128 + libc::SIGTERM,
        "{}",
        run.stderr()
    );
    let stderr = run.stderr();
    assert!(!stderr.contains("lane closed before the gate"), "{stderr}");
}

// WO-333@v1: keep the main result wait bounded after clean EOF.
#[test]
fn remote_teardown_without_result_times_out() {
    let started = Instant::now();
    let mut run = RemoteTeardown::start("unanswered", "0");
    assert_eq!(run.wait(Duration::from_secs(35)), 1);
    let stderr = run.stderr();
    assert!(
        stderr.contains("remote run ended but its result was not received within 30 seconds"),
        "{stderr}"
    );
    assert!(!stderr.contains("lane closed before the gate"), "{stderr}");
    assert!(started.elapsed() >= Duration::from_secs(30));
}

// WO-333@v1: keep a pending remote result interruptible.
#[test]
fn remote_teardown_wait_is_interruptible() {
    let mut run = RemoteTeardown::start("unanswered", "0");
    run.until(Duration::from_secs(5), || {
        let pid: libc::pid_t = fs::read_to_string(run.root.join("prompt.pid"))
            .ok()?
            .trim()
            .parse()
            .ok()?;
        (unsafe { libc::kill(pid, 0) } != 0).then_some(())
    });
    assert_eq!(unsafe { libc::kill(run.cli.id() as i32, libc::SIGTERM) }, 0);
    assert_eq!(run.wait(Duration::from_millis(1500)), 128 + libc::SIGTERM);
}

// WO-333@v1: a verdict lane that dies before prompt EOF must not shorten the result wait.
#[test]
fn remote_teardown_verdict_failure_before_prompt_eof_keeps_the_result() {
    // WO-333@v1: the cleanup double outlasts the short grace, so only the EOF rule can pass.
    for (agent_code, expected) in [("0", 0), ("23", 23)] {
        let mut run = RemoteTeardown::start("verdict_before_eof", agent_code);
        let actual = run.wait(Duration::from_secs(12));
        assert_eq!(actual, expected, "{}", run.stderr());
        assert!(
            !run.stderr().contains("lane closed before the gate"),
            "{}",
            run.stderr()
        );
    }
}

// WO-333@v1: a result that follows an earlier failed lane inside the grace is still reported.
#[test]
fn remote_teardown_result_after_failed_lane_is_reported() {
    // WO-333@v1: the main session exits only once the failed lane has been reaped.
    for (agent_code, expected) in [("0", 0), ("23", 23)] {
        let mut run = RemoteTeardown::start("lane_then_result", agent_code);
        let actual = run.wait(Duration::from_secs(12));
        assert_eq!(actual, expected, "{}", run.stderr());
        assert!(
            !run.stderr().contains("lane closed before the gate"),
            "{}",
            run.stderr()
        );
    }
}
