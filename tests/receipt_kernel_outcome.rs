//! WO-314: exercise receipt delivery order against real fanotify permission events.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

// WO-314: keep the receipts in a trusted directory outside the marked filesystem.
struct EvidenceDir(PathBuf);

// WO-314: clean up isolated receipt and state files even if a test fails.
impl Drop for EvidenceDir {
    // WO-314: remove only the private directory created for this invocation.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// WO-314: capture the gated process result, the response diagnostic and its matching receipt.
struct Outcome {
    // WO-314: check a successful kernel denial separately from fatal gate exit.
    status: ExitStatus,
    // WO-314: use the shared logging queue to compare warning and receipt order.
    stderr: String,
    // WO-314: verify the fixture's protected bytes never reached the reader.
    stdout: String,
    // WO-314: verify the JSON outcome for the specific protected open.
    receipt: Value,
    // WO-314: locate the same event within the human stderr output.
    #[cfg(feature = "fault-injection")]
    protected: PathBuf,
}

// WO-314: drive either the deferred path or a protected inline deny during teardown.
fn run_open(inline: bool, response_failures: u8) -> Outcome {
    // WO-314: this harness requires a mount and fanotify permission events.
    assert_eq!(unsafe { libc::geteuid() }, 0, "requires Linux + root");
    // WO-314: isolate fanotify marks from the host filesystem.
    let mount = common::TestFs::new("wo314");
    // WO-314: use a unique trusted directory for receipt output and integrity state.
    let path = PathBuf::from("/var/tmp").join(format!(
        "bulwark-wo314-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    // WO-314: tie cleanup to the evidence directory lifetime.
    let evidence = EvidenceDir(path);
    // WO-314: select the record using the exact protected fixture path.
    let protected = mount.path("receipt-canary");
    fs::write(&protected, "WO314_PROTECTED_BYTES\n").unwrap();
    // WO-314: the ready marker proves the signal handler and shell trap are installed.
    let ready = evidence.0.join("ready");
    // WO-314: keep all receipts until the bounded process exit drains the log.
    let receipts = evidence.0.join("receipts.jsonl");
    // WO-314: read output from files so the test cannot stall the logger with a full pipe.
    let stdout = evidence.0.join("stdout");
    // WO-314: the response warning and human receipt use this same ordered sink.
    let stderr = evidence.0.join("stderr");

    // WO-314: exercise the CLI's normal gate and consent worker entry points.
    let mut command = Command::new(env!("CARGO_BIN_EXE_bulwark"));
    command
        .args([
            "run",
            "--allow-user-writable-engine",
            "--allow-root",
            "--consent",
            "static",
        ])
        .arg("--protect")
        .arg(&protected)
        .arg("--state")
        .arg(evidence.0.join("state.toml"))
        .arg("--receipts")
        .arg(&receipts)
        .arg("--")
        .stdout(Stdio::from(fs::File::create(&stdout).unwrap()))
        .stderr(Stdio::from(fs::File::create(&stderr).unwrap()));
    // WO-314: only the feature-enabled caller can request a rejected response.
    #[cfg(feature = "fault-injection")]
    command
        .env(
            "BULWARK_TEST_RESPONSE_WRITE_FAILURES",
            response_failures.to_string(),
        )
        .env("BULWARK_TEST_RESPONSE_DENY_ONLY", "1");
    #[cfg(not(feature = "fault-injection"))]
    assert_eq!(response_failures, 0);
    if inline {
        // WO-314: forwarded SIGTERM arrives after the loop entered draining mode.
        command
            .args(["sh", "-c", "trap 'cat \"$1\"; echo read_rc=$?; exit 0' TERM; : > \"$2\"; while :; do sleep 0.05; done", "wo314"])
            .arg(&protected)
            .arg(&ready);
    } else {
        // WO-314: keep the opener alive until the deferred response releases the read.
        command
            .args(["sh", "-c", "cat \"$1\"; echo read_rc=$?", "wo314"])
            .arg(&protected);
    }

    // WO-314: bound waits and clean up the gate's scope on any assertion failure.
    let mut gate = common::HardKillScopeGuard::new(command.spawn().expect("spawn gate"));
    // WO-314: use a single deadline for startup, response and teardown.
    let deadline = Instant::now() + Duration::from_secs(15);
    if inline {
        while !ready.exists() {
            assert!(
                Instant::now() < deadline && gate.try_wait().unwrap().is_none(),
                "worker did not reach its signal trap: {}",
                fs::read_to_string(&stderr).unwrap()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(unsafe { libc::kill(gate.id() as i32, libc::SIGTERM) }, 0);
    }
    // WO-314: wait for the receipt writer to drain on both normal and fatal exit.
    let status = loop {
        if let Some(status) = gate.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "gate failed to exit");
        std::thread::sleep(Duration::from_millis(10));
    };

    // WO-314: identify the protected open independently of receipt decisions and sources.
    let body = fs::read_to_string(&receipts).unwrap();
    // WO-314: require a single receipt for the protected open driven by the test.
    let mut matching = body
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|record| record["path"] == protected.to_str().unwrap());
    // WO-314: fail explicitly if a fatal response dropped the open's receipt.
    let receipt = matching
        .next()
        .unwrap_or_else(|| panic!("missing receipt: {body}"));
    assert!(
        matching.next().is_none(),
        "duplicate protected receipt: {body}"
    );
    // WO-314: keep stderr available to assert ordering, and stdout to verify the read result.
    Outcome {
        status,
        stderr: fs::read_to_string(stderr).unwrap(),
        stdout: fs::read_to_string(stdout).unwrap(),
        receipt,
        // WO-314: retain the path for matching the human line under fault injection.
        #[cfg(feature = "fault-injection")]
        protected,
    }
}

// WO-314: require both the denied syscall and its matching delivered decision.
fn assert_delivered_deny(outcome: &Outcome, source: &str) {
    assert_eq!(outcome.receipt["decision"], "deny");
    assert_eq!(outcome.receipt["source"], source);
    assert!(outcome.stdout.contains("read_rc=1"), "{}", outcome.stdout);
    assert!(!outcome.stdout.contains("WO314_PROTECTED_BYTES"));
}

// WO-314: pin the inline teardown receipt to the actual denied open.
#[test]
#[ignore = "requires Linux + root"]
fn inline_teardown_receipt_records_kernel_deny() {
    // WO-314: the gate forwards SIGTERM and returns its graceful shutdown status.
    let outcome = run_open(true, 0);
    assert_eq!(outcome.status.code(), Some(130), "{}", outcome.stderr);
    assert_delivered_deny(&outcome, "shutdown");
    assert_eq!(outcome.receipt["reason"], "denied on supervisor teardown");
}

// WO-314: pin a consent worker receipt to its delivered response.
#[test]
#[ignore = "requires Linux + root"]
fn deferred_receipt_records_kernel_deny() {
    // WO-314: the default static verdict lets the shell report the failed open and exit.
    let outcome = run_open(false, 0);
    assert!(outcome.status.success(), "{}", outcome.stderr);
    assert_delivered_deny(&outcome, "static");
}

// WO-314: force both writes to fail and prove the response diagnostic precedes recording.
#[cfg(feature = "fault-injection")]
#[test]
#[ignore = "requires Linux + root"]
fn rejected_responses_are_recorded_after_both_writes() {
    for (inline, source) in [(true, "shutdown"), (false, "static")] {
        // WO-314: target both response attempts for this open with the existing fault counter.
        let outcome = run_open(inline, 2);
        assert!(!outcome.status.success(), "{}", outcome.stderr);
        assert!(!outcome.stdout.contains("WO314_PROTECTED_BYTES"));
        // WO-314: the stderr writer receives warnings and receipts in submission order.
        let warning = outcome.stderr.find("failed to write fanotify response: fanotify response write failed after 2 attempts")
            .expect("missing two-attempt failure warning");
        // WO-314: match the protected open's human receipt in that same stream.
        let receipt_line = outcome
            .stderr
            .find(&format!(" path={} ancestry=", outcome.protected.display()))
            .expect("missing protected open's human receipt");
        assert!(
            warning < receipt_line,
            "receipt preceded response failure: {}",
            outcome.stderr
        );
        assert_eq!(outcome.receipt["source"], "response-fail");
        assert_eq!(outcome.receipt.get("decision"), Some(&Value::Null));
        assert_eq!(
            outcome.receipt["reason"],
            format!("intended deny ({source}); fanotify response failed; gate teardown")
        );
    }
}
