//! WO-325: exercise the Linux root launch default through the shipped CLI.
#![cfg(target_os = "linux")]

// WO-325: reuse the isolated fanotify mount and its cleanup from the root suites.
#[allow(dead_code)]
mod common;

use std::fs;
// WO-325: set fixture modes independently of the runner's umask.
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

// WO-325: prove audited launch can start from a user-owned cwd and log a real decision.
#[test]
#[ignore = "requires Linux root with fanotify, tmpfs mounts, and access to /var/lib/bulwark"]
fn audited_launch_writes_receipts_outside_the_user_owned_project() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "run this test as root");
    // WO-325: use a non-root owner even when the runner itself has no sudo origin.
    const WORKER_ID: u32 = 65534;
    // WO-325: keep the protected file, project directory, and integrity state on the test mount.
    let fixture = common::TestFs::new("wo325");
    // WO-325: allow the dropped worker to traverse the test mount under umask 0077.
    fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o755)).unwrap();
    // WO-325: the released default points into this deliberately user-owned directory.
    let project = fixture.path("project");
    fs::create_dir(&project).unwrap();
    // WO-325: make the project traversable with an explicit fixture mode.
    fs::set_permissions(&project, fs::Permissions::from_mode(0o755)).unwrap();
    chown(&project, Some(WORKER_ID), Some(WORKER_ID)).unwrap();
    assert_eq!(fs::metadata(&project).unwrap().uid(), WORKER_ID);

    // WO-325: cause a known denied open so an empty receipt file cannot pass.
    let secret = project.join("secret.txt");
    fs::write(&secret, "wo325 protected fixture\n").unwrap();
    // WO-325: let the worker reach the gate rather than fail ordinary file permissions.
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
    // WO-325: use an auditing profile whose command must observe the denial to exit successfully.
    let policy = project.join("Bulwark.toml");
    fs::write(
        &policy,
        format!(
            "[agents.probe]\n\
             command = [\"/bin/sh\", \"-c\", \"! /bin/cat secret.txt\"]\n\
             protect = [{:?}]\ndecision = \"deny\"\naudit = true\n",
            secret.to_str().unwrap()
        ),
    )
    .unwrap();
    // WO-325: keep the policy readable by the root launcher under any fixture umask.
    fs::set_permissions(&policy, fs::Permissions::from_mode(0o644)).unwrap();

    // WO-325: vary only --receipts, and let root drop the agent to the project owner.
    let launch = || {
        // WO-325: use the built CLI and the test-only waiver for a user-owned build tree.
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bulwark"));
        cmd.args([
            "launch",
            "probe",
            "--allow-user-writable-engine",
            "--policy",
        ])
        .arg(&policy)
        .arg("--state")
        .arg(fixture.path("state.toml"))
        .env("SUDO_UID", WORKER_ID.to_string())
        .env("SUDO_GID", WORKER_ID.to_string())
        .current_dir(&project);
        cmd
    };

    // WO-325: an explicit path in this same user-owned directory must still be refused.
    let refused = launch()
        .args(["--receipts", "explicit.jsonl"])
        .output()
        .unwrap();
    // WO-325: require the existing receipts guard to be the reason for failure.
    let refusal = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "{refusal}");
    assert!(
        refusal.contains("refusing --receipts explicit.jsonl before starting the agent"),
        "{refusal}"
    );
    assert!(!project.join("explicit.jsonl").exists());

    // WO-325: remember existing file names so cleanup cannot remove a preexisting receipt.
    let state_dir = Path::new("/var/lib/bulwark/watch");
    // WO-325: the first root launch may create the state directory itself.
    let before = match fs::read_dir(state_dir) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("read {} before launch: {error}", state_dir.display()),
    };

    // WO-325: omit --receipts to exercise the default; 0.12.0 fails here on the cwd.
    let output = launch().output().unwrap();
    // WO-325: locate the session file via the operator-visible startup line.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{}: {stderr}", output.status);
    // WO-325: only accept a launch-specific JSONL file in the shared root directory.
    let receipts = Path::new(
        stderr
            .lines()
            .find_map(|line| line.strip_prefix("[bulwark] launch receipts: "))
            .unwrap_or_else(|| panic!("launch did not print its receipts path: {stderr}")),
    );
    // WO-325: verify the reported file lives under the expected protected state root.
    let parent = receipts.parent().unwrap();
    // WO-325: require the printed path to be in the directory that was snapshotted.
    assert_eq!(parent, state_dir);
    // WO-325: check that the default has the launch-specific name rather than watch's prefix.
    let name = receipts.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("launch-") && name.ends_with(".jsonl"));
    // WO-325: do not adopt or delete a receipt that existed before this launch.
    assert!(!before.iter().any(|entry| entry == name), "{receipts:?}");

    // WO-325: verify the directory ownership and write bits required by the receipts guard.
    let directory = fs::symlink_metadata(parent).unwrap();
    assert!(directory.is_dir());
    assert_eq!(directory.uid(), 0);
    assert_eq!(directory.mode() & 0o022, 0);
    // WO-325: read the printed file and clean up this run's receipt without touching shared state.
    let body = fs::read_to_string(receipts).unwrap();
    assert!(
        body.lines()
            .any(|line| line.contains(r#""decision":"deny""#)
                && line.contains(secret.to_str().unwrap())),
        "missing deny receipt for {}: {body}",
        secret.display()
    );
    // WO-325: remove only the new receipt containing this fixture's denied open.
    fs::remove_file(receipts).unwrap();
}
