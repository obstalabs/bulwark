//! Local dispatch receipt integration test for the WO-311 VM setup.

// WO-315: use the Linux localhost SSH and fanotify environment.
#![cfg(target_os = "linux")]

// WO-315: reuse the WO-311 production-lane engine fixture.
#[allow(dead_code)]
mod common;

use std::fs;
// WO-315: verify the ownership of the fixture home and the resulting default receipt.
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};

// WO-315: both ignored tests install the engine at the same localhost path.
static ENGINE_INSTALL: std::sync::Mutex<()> = std::sync::Mutex::new(());

// WO-315: own the files shared by the local dispatcher and localhost gate.
struct Scratch(PathBuf);

// WO-315: clean up state and receipt files even when an assertion fails.
impl Drop for Scratch {
    // WO-315: remove only the test-owned scratch tree.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// WO-315: give each dispatch test a private scratch tree for remote state and local fixtures.
impl Scratch {
    // WO-315: provision the protected file under a root-owned sticky ancestor.
    fn new() -> Self {
        // WO-315: keep concurrent dispatches from sharing integrity state or fixtures.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // WO-315: the explicit receipts test needs a trusted directory chain.
        let root = PathBuf::from(format!(
            "/var/tmp/bulwark-wo315-{}-{nanos}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        // WO-315: clean this directory only after the test has successfully created it.
        let scratch = Self(root);
        fs::write(scratch.0.join("protected"), "fixture\n").unwrap();
        scratch
    }

    // WO-315: use the same installed localhost engine for explicit and default receipts.
    fn dispatch(&self) -> Command {
        // WO-315: callers choose the local receipt options before supplying the agent command.
        let mut command = Command::new(env!("CARGO_BIN_EXE_bulwark"));
        command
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
            .arg(self.0.join("protected"))
            .arg("--state")
            .arg(self.0.join("state.toml"))
            .stdin(Stdio::null());
        command
    }
}

// WO-315: prove the real CLI persists one dispatch record at the explicit local path.
#[test]
#[ignore = "needs ssh localhost + sudo; VM only"]
fn ssh_appends_one_dispatch_receipt() {
    // WO-315: keep the localhost engine installed for only one dispatch test at a time.
    let _install = ENGINE_INSTALL
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    // WO-315: have --deploy never run the current test-built engine on localhost.
    let _engine = common::RootEngine::install();
    // WO-315: provision the isolated dispatch fixture.
    let scratch = Scratch::new();
    // WO-315: use a fresh local destination so duplicates are observable.
    let receipts = scratch.0.join("dispatch.jsonl");
    // WO-315: compare identical localhost runs with and without the dispatch flag.
    let run = |dispatch_flags: &[&str]| {
        // WO-315: require both real CLI invocations to succeed before inspecting receipts.
        let output = scratch
            .dispatch()
            .arg("--receipts")
            .arg(&receipts)
            .args(dispatch_flags)
            .args(["--", "/bin/true"])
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
    assert_eq!(dispatch_count(&body), 1, "{body}");
}

// WO-315: count dispatch records independently of the receipt log's summary.
fn dispatch_count(body: &str) -> usize {
    body.lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("valid receipt JSON"))
        .filter(|receipt| receipt["kind"] == "hivebus_dispatch")
        .count()
}

// WO-315: reproduce the root dispatch regression with a preserved unprivileged home.
#[test]
#[ignore = "requires root and localhost SSH with sudo and fanotify on the Linux VM"]
fn root_ssh_dispatch_receipt_ignores_user_owned_home() {
    // WO-315: release the shared engine path only after this test's fixture drops.
    let _install = ENGINE_INSTALL
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    // WO-315: install the test-built engine and require real effective uid 0.
    let _engine = common::RootEngine::install();
    // WO-315: keep integrity state and HOME isolated from concurrent tests.
    let scratch = Scratch::new();
    // WO-315: reproduce the inherited HOME ownership that the old default refused.
    let home = scratch.0.join("home");
    fs::create_dir(&home).unwrap();
    std::os::unix::fs::chown(&home, Some(65534), Some(65534)).unwrap();
    assert_eq!(fs::metadata(&home).unwrap().uid(), 65534);

    // WO-325: snapshot the shared state directory before dispatch creates a receipt.
    let dir = PathBuf::from("/var/lib/bulwark/watch");
    // WO-325: an absent directory means there are no preexisting receipts to exclude.
    let before = match fs::read_dir(&dir) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("read {} before dispatch: {error}", dir.display()),
    };

    // WO-315: record the child's PID to locate its receipt among other root runs.
    let child = scratch
        .dispatch()
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .args(["--hivebus-worker-seed-generate", "--", "/bin/true"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start root localhost SSH dispatch");
    // WO-315: the SSH default includes the dispatcher's PID in its basename.
    let suffix = format!("-{}.jsonl", child.id());
    // WO-315: verify dispatch succeeds with the user-owned home inherited.
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "root dispatch exited {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    // WO-315: check the expected Linux system state directory and its ownership.
    assert_eq!(fs::symlink_metadata(&dir).unwrap().uid(), 0);
    // WO-315: look for this dispatch's receipt with the SSH-specific prefix.
    // WO-325: exclude preexisting files even if they match this child's recycled PID.
    let receipts: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| !before.contains(path))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("ssh-") && name.ends_with(&suffix))
        })
        .collect();
    assert_eq!(receipts.len(), 1, "{receipts:?}");
    // WO-315: verify and remove this dispatch's root-owned receipt.
    let receipt = &receipts[0];
    // WO-315: read ownership before cleaning up the generated state file.
    let owner = fs::symlink_metadata(receipt).unwrap().uid();
    // WO-315: verify the file contains the dispatch record and not just a log header.
    let body = fs::read_to_string(receipt).unwrap();
    fs::remove_file(receipt).unwrap();
    assert_eq!(owner, 0);
    assert_eq!(dispatch_count(&body), 1, "{body}");
    assert!(fs::read_dir(home).unwrap().next().is_none());
}
