//! Local dispatch receipt integration test for the WO-311 VM setup.

// WO-315: use the Linux localhost SSH and fanotify environment.
#![cfg(target_os = "linux")]

// WO-315: reuse the WO-311 production-lane engine fixture.
#[allow(dead_code)]
mod common;

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

// WO-315: own the files shared by the local dispatcher and localhost gate.
struct Scratch(PathBuf);

// WO-315: clean up state and receipt files even when an assertion fails.
impl Drop for Scratch {
    // WO-315: remove only the test-owned scratch tree.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// WO-315: prove the real CLI persists one dispatch record at the explicit local path.
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
fn ssh_appends_one_dispatch_receipt() {
    // WO-315: have --deploy never run the current test-built engine on localhost.
    let _engine = common::RootEngine::install();
    // WO-315: a unique path keeps both integrity state and receipts isolated.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    // WO-315: use a root-owned sticky ancestor with a private fixture directory.
    let root = PathBuf::from(format!(
        "/var/tmp/bulwark-wo315-{}-{nanos}",
        std::process::id()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    // WO-315: clean this directory only after the test has successfully created it.
    let scratch = Scratch(root);
    // WO-315: the remote gate requires an existing protected file.
    let protected = scratch.0.join("protected");
    fs::write(&protected, "fixture\n").unwrap();
    // WO-315: use a fresh local destination so duplicates are observable.
    let receipts = scratch.0.join("dispatch.jsonl");
    // WO-315: compare identical localhost runs with and without the dispatch flag.
    let run = |dispatch_flags: &[&str]| {
        // WO-315: require both real CLI invocations to succeed before inspecting receipts.
        let output = Command::new(env!("CARGO_BIN_EXE_bulwark"))
            .args([
                "ssh",
                "nullbot@localhost",
                "--deploy",
                "never",
                "--auto",
                "deny",
                "--auto-worker-uid",
                "--protect",
            ])
            .arg(&protected)
            .arg("--state")
            .arg(scratch.0.join("state.toml"))
            .arg("--receipts")
            .arg(&receipts)
            .args(dispatch_flags)
            .args(["--", "/bin/true"])
            .stdin(Stdio::null())
            .output()
            .expect("run localhost SSH dispatch");
        assert!(
            output.status.success(),
            "dispatch with {dispatch_flags:?} exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(&[]);
    assert!(
        matches!(receipts.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
        "no dispatch flags should leave the receipts path absent"
    );
    run(&["--hivebus-worker-seed-generate"]);

    // WO-315: read the explicit local file to prove the dispatch was persisted.
    let body = fs::read_to_string(receipts).expect("read local dispatch receipts");
    // WO-315: count dispatch records independently of the receipt log's summary.
    let dispatch_count = body
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("valid receipt JSON"))
        .filter(|receipt| receipt["kind"] == "hivebus_dispatch")
        .count();
    assert_eq!(dispatch_count, 1, "{body}");
}
