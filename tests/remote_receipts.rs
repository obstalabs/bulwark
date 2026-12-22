//! WO-317: localhost SSH proof of remote receipts against the guest's open() results.
#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::Value;

// WO-317: reuse the root-owned engine fixture from the localhost SSH suites.
#[allow(dead_code)]
mod common;

// WO-317: own fixture files even when an assertion fails.
struct Scratch(PathBuf);

// WO-317: keep fixture cleanup tied to the local harness lifetime.
impl Drop for Scratch {
    // WO-317: remove the test executable, integrity state, and protected file.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// WO-317: run the actual open syscall twice in the supervised guest.
fn guest_opens(path: &Path) {
    // WO-317: pass the fixture path verbatim to libc.
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    println!(
        "\nwo317-run-dir {}",
        std::env::var("HOME").expect("remote worker home")
    );
    // WO-317: leave the first denial on record while the operator's grant goes back.
    for attempt in 1..=2 {
        // WO-317: report the return value before closing a successful open.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
        // WO-317: capture errno immediately so the denied open can be verified.
        let errno = if fd == -1 {
            std::io::Error::last_os_error().raw_os_error().unwrap()
        } else {
            0
        };
        println!("wo317-open {attempt} {fd} {errno}");
        if fd >= 0 {
            unsafe { libc::close(fd) };
        }
        if attempt == 1 {
            std::thread::sleep(Duration::from_secs(3));
        }
    }
}

// WO-317: match both guest decisions to the persisted records for the exact inode.
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
fn records_first_denial_and_cached_allow() {
    // WO-317: invoke this same test binary as the probe without extra guest tooling.
    if let Some(path) = std::env::var_os("WO317_GUEST_PROBE") {
        guest_opens(Path::new(&path));
        return;
    }

    // WO-317: run a root-owned test-built engine through the production deployment lane.
    let _engine = common::RootEngine::install();
    // WO-317: allocate unique guest-readable fixtures on the shared localhost filesystem.
    let scratch = Command::new("mktemp")
        .args(["-d", "/var/tmp/bulwark-wo317.XXXXXXXX"])
        .output()
        .expect("create receipt test fixtures");
    assert!(scratch.status.success());
    // WO-317: scope cleanup to the directory mktemp allocated.
    let scratch = Scratch(PathBuf::from(
        String::from_utf8(scratch.stdout).unwrap().trim(),
    ));
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o755)).unwrap();
    // WO-317: make the protected file readable by DAC so an EPERM comes from the gate.
    let protected = scratch.0.join("protected");
    fs::write(&protected, "receipt fixture\n").unwrap();
    fs::set_permissions(&protected, fs::Permissions::from_mode(0o644)).unwrap();
    // WO-317: select the exact dev+ino the engine should record.
    let inode = fs::metadata(&protected).unwrap();
    // WO-317: expose the probe to the dropped worker without requiring access to Cargo's tree.
    let probe = scratch.0.join("open-probe");
    fs::copy(std::env::current_exe().unwrap(), &probe).unwrap();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o755)).unwrap();

    // WO-317: have the local operator relay answer allow-session after the first open.
    let output = Command::new(env!("CARGO_BIN_EXE_bulwark"))
        .args([
            "ssh",
            "nullbot@localhost",
            "--deploy",
            "never",
            "--auto-worker-uid",
            "--auto",
            "allow-session",
            "--protect",
        ])
        .arg(&protected)
        .arg("--state")
        .arg(scratch.0.join("state.toml"))
        .args(["--", "/usr/bin/env"])
        .arg(format!("WO317_GUEST_PROBE={}", protected.display()))
        .arg(&probe)
        .args([
            "--ignored",
            "--exact",
            "records_first_denial_and_cached_allow",
            "--nocapture",
        ])
        .env_remove("WO317_GUEST_PROBE")
        .output()
        .expect("run bulwark ssh receipt probe");
    // WO-317: preserve both SSH streams in the VM evidence log.
    let stdout = String::from_utf8_lossy(&output.stdout);
    // WO-317: local path notices are sent on stderr, separately from the guest probe.
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("{stdout}{stderr}");
    assert!(
        output.status.success(),
        "bulwark ssh failed: {}",
        output.status
    );

    // WO-317: the operator saw one prompt before the cache served the second open.
    assert_eq!(
        stderr
            .lines()
            .filter(|line| line.starts_with("[bulwark] consent needed on nullbot@localhost: "))
            .count(),
        1
    );

    // WO-317: verify the receipt location is announced at both ends of the run.
    let receipt_path = stderr
        .lines()
        .find_map(|line| line.strip_prefix("[bulwark] remote receipts (start): "))
        .expect("client did not announce the remote receipt path at start");
    assert!(stderr
        .lines()
        .any(|line| line.strip_prefix("[bulwark] remote receipts (exit): ") == Some(receipt_path)));
    // WO-317: confirm the transient run directory is gone before reading the durable evidence.
    let run_dir = stdout
        .lines()
        .find_map(|line| line.strip_prefix("wo317-run-dir "))
        .expect("guest did not report its run directory");
    assert!(
        !Path::new(run_dir).try_exists().unwrap(),
        "remote run directory still exists: {run_dir}"
    );
    // WO-317: check the persistent path independently of the client and directory cleanup.
    let path = Path::new(receipt_path);
    assert_eq!(path.parent(), Some(Path::new("/var/lib/bulwark/ssh")));
    // WO-317: read back the records where the remote engine wrote them.
    let contents = fs::read_to_string(path).unwrap_or_else(|error| {
        panic!("missing decision records for first open (deny) and second open (cache allow) at {receipt_path}: {error}")
    });
    assert_eq!(
        fs::symlink_metadata(path)
            .expect("stat remote receipts")
            .uid(),
        0
    );
    println!("{receipt_path}\n{contents}");
    // WO-317: keep inode decisions in the order they appear in the JSONL file.
    let records: Vec<Value> = contents
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("valid remote receipt JSON"))
        .filter(|record| record["dev"] == inode.dev() && record["ino"] == inode.ino())
        .collect();
    // WO-317: compare against the host where localhost executed the gate.
    let uname = Command::new("uname")
        .arg("-n")
        .output()
        .expect("read guest nodename");
    assert!(uname.status.success());
    // WO-317: use the same nodename and filename identity for both decisions.
    let host = String::from_utf8_lossy(&uname.stdout);
    // WO-317: derive the expected run identifier directly from the announced file.
    let run_id = path.file_stem().unwrap().to_str().unwrap();

    // WO-317: require a matching, loss-free closing summary and no client warning on a healthy run.
    let summary: Value = serde_json::from_str(contents.lines().last().unwrap()).unwrap();
    assert_eq!(summary["kind"], "summary");
    assert_eq!(summary["host"], host.trim_end_matches('\n'));
    assert_eq!(summary["run_id"], run_id);
    assert_eq!(summary["file"]["dropped"], 0);
    assert_eq!(summary["file"]["written"], summary["file"]["submitted"]);
    // WO-317: the engine's line comes back on stdout under -tt, the client's on stderr.
    assert!(!stdout.contains("[bulwark] remote record"));
    assert!(!stderr.contains("[bulwark] remote record"));

    // WO-317: name a missing or mismatched decision using its guest open attempt.
    for (index, (decision, source)) in [("deny", "timeout"), ("allow", "cache")]
        .into_iter()
        .enumerate()
    {
        // WO-317: match each syscall observation to its numbered attempt.
        let attempt = index + 1;
        // WO-317: isolate the guest observation from shell and engine diagnostics.
        let prefix = format!("wo317-open {attempt} ");
        // WO-317: collect the syscall return and errno without interpreting shell status.
        let results: Vec<i32> = stdout
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("missing guest observation for open {attempt} ({decision})"))
            .split_whitespace()
            .map(|part| part.parse().unwrap())
            .collect();
        assert_eq!(results.len(), 2);
        if decision == "deny" {
            assert_eq!(results, [-1, libc::EPERM], "guest open {attempt}");
        } else {
            assert!(
                results[0] >= 0 && results[1] == 0,
                "guest open {attempt}: {results:?}"
            );
        }
        // WO-317: fail with the missing attempt and outcome if the log loses a record.
        let record = records.get(index).unwrap_or_else(|| {
            panic!(
                "missing decision receipt for guest open {attempt} ({decision}), dev={} ino={}",
                inode.dev(),
                inode.ino()
            )
        });
        assert_eq!(
            record["decision"], decision,
            "guest open {attempt} receipt: {record}"
        );
        assert_eq!(record["source"], source);
        assert_eq!(record["host"], host.trim_end_matches('\n'));
        assert_eq!(record["run_id"], run_id);
        assert_eq!(record["path"], protected.to_str().unwrap());
        assert!(record["pid"].as_i64().is_some_and(|pid| pid > 0));
        assert!(record["ancestry"]
            .as_str()
            .is_some_and(|chain| !chain.is_empty()));
        assert!(record.get("kind").is_none());
    }
    assert_eq!(
        records.len(),
        2,
        "unexpected extra records for the two guest opens: {records:?}"
    );
}

// WO-317: overflow the parked writer's queue through the real SSH launcher in both stall cases.
#[cfg(feature = "fault-injection")]
fn spawn_stalled_dispatch(
    scratch: &Path,
    protected: &Path,
    allowed: &Path,
    after_burst: &str,
) -> common::HardKillScopeGuard {
    // WO-317: retain both streams and observe a marker after more than 4096 opens.
    let output = fs::File::create(scratch.join("transcript")).unwrap();
    // WO-317: use a single guest shell; the caller decides how it ends after the burst.
    let guest = format!(
        r#"
        printf '\nwo317-stall-dir %s\n' "$HOME"
        i=0
        while [ "$i" -lt 4200 ]; do
            : < "$1" || exit 10
            i=$((i + 1))
        done
        printf '\nwo317-queue-saturated\n'
        {after_burst}
    "#
    );
    // WO-317: drive the real SSH launcher with the debug-only writer stall on the guest.
    common::HardKillScopeGuard::new(
        Command::new(env!("CARGO_BIN_EXE_bulwark"))
            .args([
                "ssh",
                "nullbot@localhost",
                "--deploy",
                "never",
                "--auto-worker-uid",
                "--auto",
                "deny",
                "--protect",
            ])
            .arg(protected)
            .arg("--state")
            .arg(scratch.join("state.toml"))
            .args(["--", "/bin/sh", "-c", &guest, "wo317"])
            .arg(allowed)
            .env("BULWARK_TEST_LOG_WRITER_BLOCK", "1")
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .expect("start SSH receipt stall probe"),
    )
}

// WO-317: verify host-wide permission service and remote stop under a saturated file queue.
#[cfg(feature = "fault-injection")]
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
fn stalled_writer_preserves_outside_opens_and_remote_stop() {
    use std::process::Stdio;
    use std::time::Instant;

    // WO-317: isolate the filesystem mark so a regression cannot wedge the VM's root filesystem.
    let mount = common::TestFs::new("wo317-stall");
    // WO-317: keep SSH diagnostics and engine state outside the marked filesystem.
    let scratch = Scratch(mount.root.with_extension("scratch"));
    fs::create_dir(&scratch.0).unwrap();
    // WO-317: install the fault-injection build through the same root-owned test fixture.
    let _engine = common::RootEngine::install();
    // WO-317: protect the inode opened by the outside process.
    let protected = mount.path("protected");
    // WO-317: use a separate inode for the supervised burst of receipt-producing allows.
    let allowed = mount.path("allowed");
    fs::write(&protected, "outside open\n").unwrap();
    fs::write(&allowed, "supervised burst\n").unwrap();
    // WO-317: redirect the flood of human messages away from the harness pipe.
    let transcript = scratch.0.join("transcript");
    // WO-317: preserve the remote bound from WO-209 when stopping the real launcher.
    let stop_bound = Duration::from_secs(25);
    // WO-317: keep the guest alive after the saturated burst so the stop has a tree to end.
    let mut cli = spawn_stalled_dispatch(&scratch.0, &protected, &allowed, "exec /bin/sleep 120");

    // WO-317: establish the file queue has overflowed before testing the outside open.
    let startup_deadline = Instant::now() + Duration::from_secs(30);
    // WO-317: retain the transient path so a local SSH exit alone cannot satisfy the stop test.
    let run_dir = loop {
        // WO-317: read the guest's marker on an unmarked filesystem.
        let log = fs::read_to_string(&transcript).unwrap();
        if log.lines().any(|line| line == "wo317-queue-saturated") {
            break PathBuf::from(
                log.lines()
                    .find_map(|line| line.strip_prefix("wo317-stall-dir "))
                    .unwrap(),
            );
        }
        assert!(
            cli.try_wait().unwrap().is_none(),
            "SSH exited before guest saturated the queue: {log}"
        );
        assert!(
            Instant::now() < startup_deadline,
            "guest could not finish the receipt burst"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(run_dir.is_dir(), "guest run directory missing before stop");
    // WO-317: this process belongs to the test harness, outside the supervised guest tree.
    let mut outside = common::HardKillScopeGuard::new(
        Command::new("/bin/cat")
            .arg(&protected)
            .stdout(Stdio::null())
            .spawn()
            .expect("start unrelated open on the marked filesystem"),
    );
    // WO-317: fail promptly if the permission loop cannot service an unrelated open.
    let outside_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = outside.try_wait().unwrap() {
            assert!(status.success(), "out-of-tree open failed: {status}");
            break;
        }
        assert!(
            Instant::now() < outside_deadline,
            "out-of-tree open stalled"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        cli.try_wait().unwrap().is_none(),
        "guest exited before stop"
    );

    // WO-317: trigger the production shutdown path while the file writer is still parked.
    let stop_deadline = Instant::now() + stop_bound;
    assert_eq!(unsafe { libc::kill(cli.id() as i32, libc::SIGTERM) }, 0);
    // WO-317: wait for both the launcher and the remote shell cleanup.
    let status = loop {
        if let Some(status) = cli.try_wait().unwrap() {
            // WO-317: the engine records a clean shutdown only after the receipt drain returns.
            let clean = fs::read_to_string(scratch.0.join("state.toml"))
                .is_ok_and(|state| state.contains("clean_shutdown = true"));
            if clean && !run_dir.try_exists().unwrap() {
                break status;
            }
        }
        assert!(
            Instant::now() < stop_deadline,
            "remote run did not stop within {stop_bound:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(128 + libc::SIGTERM));
    // WO-317: a stopped run cannot hear the engine, so the client warns once and names the path.
    let log = fs::read_to_string(&transcript).unwrap();
    let path = log
        .lines()
        .find_map(|line| line.strip_prefix("[bulwark] remote receipts (start): "))
        .expect("client did not announce the remote receipt path at start");
    let warning = format!("[bulwark] remote record may be incomplete: {path}");
    assert_eq!(log.lines().filter(|line| *line == warning).count(), 1);
    assert!(log.contains("[bulwark] remote receipts (exit): "));
}

// WO-317: a run that ends normally with a stalled writer hears the loss from the engine itself.
#[cfg(feature = "fault-injection")]
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
fn stalled_writer_reports_loss_over_the_session() {
    // WO-317: keep the filesystem mark and the parked writer away from the VM's root filesystem.
    let mount = common::TestFs::new("wo317-loss");
    let scratch = Scratch(mount.root.with_extension("scratch"));
    fs::create_dir(&scratch.0).unwrap();
    let _engine = common::RootEngine::install();
    // WO-317: one protected inode starts the gate; the other produces the burst of records.
    let protected = mount.path("protected");
    let allowed = mount.path("allowed");
    fs::write(&protected, "outside open\n").unwrap();
    fs::write(&allowed, "supervised burst\n").unwrap();
    // WO-317: let the guest exit on its own so the session is still there for the notice.
    let mut cli = spawn_stalled_dispatch(&scratch.0, &protected, &allowed, "exit 0");

    // WO-317: bound the whole run, including the engine's drain of the parked writer.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = cli.try_wait().unwrap() {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "stalled writer held the run"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let log = fs::read_to_string(scratch.0.join("transcript")).unwrap();
    assert!(status.success(), "bulwark ssh failed: {status}: {log}");
    let path = log
        .lines()
        .find_map(|line| line.strip_prefix("[bulwark] remote receipts (start): "))
        .expect("client did not announce the remote receipt path at start");

    // WO-317: exactly one engine line, carrying balanced counts and the announced path.
    let notices: Vec<&str> = log
        .lines()
        .filter_map(|line| line.strip_prefix("[bulwark] remote record is incomplete: "))
        .collect();
    assert_eq!(notices.len(), 1, "{notices:?}");
    let fields: Vec<&str> = notices[0].split_whitespace().collect();
    let submitted: u64 = fields[0]
        .strip_prefix("submitted=")
        .unwrap()
        .parse()
        .unwrap();
    assert!(submitted >= 4200, "{notices:?}");
    let expected =
        format!("submitted={submitted} written=0 dropped={submitted} summary=missing path={path}");
    assert_eq!(notices[0], expected);
    assert!(!log.contains("[bulwark] remote record may be incomplete"));
}

// WO-317: a root allow-list run must not reach the reserved directory under any spelling.
#[test]
#[ignore = "needs root; VM only"]
fn allow_list_run_cannot_write_reserved_receipts() {
    // WO-317: a root engine must be root-owned, or a different guard would refuse first.
    let _engine = common::RootEngine::install();
    let scratch = Command::new("mktemp")
        .args(["-d", "/var/tmp/bulwark-wo317.XXXXXXXX"])
        .output()
        .expect("create receipt test fixtures");
    assert!(scratch.status.success());
    let scratch = Scratch(PathBuf::from(
        String::from_utf8(scratch.stdout).unwrap().trim(),
    ));
    // WO-317: the symlink spelling needs an existing target.
    let reserved = Path::new("/var/lib/bulwark/ssh");
    fs::create_dir_all(reserved).unwrap();
    let alias = scratch.0.join("alias");
    std::os::unix::fs::symlink(reserved, &alias).unwrap();
    // WO-317: a well-formed filename, so only the run shape is left to refuse.
    let name = format!("{:032x}.jsonl", std::process::id());

    for dir in [
        reserved.to_path_buf(),
        reserved.join("."),
        reserved.join("../ssh"),
        alias,
    ] {
        let path = dir.join(&name);
        let output = Command::new("/usr/local/bin/bulwark")
            .args(["run", "--deny-all", "--consent", "remote", "--state"])
            .arg(scratch.0.join("state.toml"))
            .arg("--receipts")
            .arg(&path)
            .args(["--", "/bin/true"])
            .output()
            .expect("run the allow-list gate");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{}: {stderr}", path.display());
        assert!(
            stderr.contains("SSH receipts require a privileged remote consent run"),
            "{}: {stderr}",
            path.display()
        );
        assert!(!reserved.join(&name).exists(), "{}", path.display());
    }
}
