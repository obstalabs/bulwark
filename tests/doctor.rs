// WO-334@v1: exercise Linux doctor against the same kernel as the gate.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// WO-334@v1: pin the JSON field names and types while allowing additional checks.
fn doctor_json(stdout: &[u8], healthy: bool) -> Value {
    // WO-334: parse the public CLI output as an ordinary JSON consumer.
    let document: Value = serde_json::from_slice(stdout).expect("valid doctor JSON");
    assert_eq!(document["ok"], healthy);
    assert_eq!(
        document["status"],
        if healthy { "healthy" } else { "unhealthy" }
    );
    assert!(document["version"].is_string());
    assert!(document["source"]["repo"].is_string());
    // WO-334: verify legacy field types for each check, including new checks.
    let checks = document["checks"].as_array().expect("array of checks");
    for check in checks {
        assert!(check["name"].is_string());
        assert!(matches!(
            check["status"].as_str(),
            Some("pass" | "warn" | "fail")
        ));
        assert!(check["ok"].is_boolean());
        assert!(check["required"].is_boolean());
        assert!(check["detail"].is_string());
    }
    document
}

// WO-334@v1: the VM's unprivileged gate run exercises the sudo diagnostic.
#[test]
fn unprivileged_doctor_points_to_sudo() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    // WO-334: check the real process exit status and machine-readable diagnostic.
    let output = Command::new(env!("CARGO_BIN_EXE_bulwark"))
        .args(["doctor", "--format", "json"])
        .output()
        .expect("run doctor as an unprivileged user");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    // WO-334: the original required check remains the place to find privilege advice.
    let document = doctor_json(&output.stdout, false);
    // WO-334: find the check by its stable name rather than by position.
    let probe = document["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "root-or-cap")
        .expect("root-or-cap check");
    assert_eq!(probe["status"], "fail");
    assert_eq!(probe["required"], true);
    // WO-334: report the failed operation and how to retry.
    let detail = probe["detail"].as_str().unwrap();
    assert!(detail.contains("fanotify_init"), "{detail}");
    assert!(detail.contains("sudo"), "{detail}");
}

// WO-334@v1: reproduce a container's missing capability without a runtime.
#[test]
#[ignore = "requires Linux root and setpriv"]
fn root_without_sys_admin_fails_fanotify_probe() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "requires root");
    // WO-334: remove CAP_SYS_ADMIN from the child while retaining UID 0.
    let output = Command::new("setpriv")
        .args(["--bounding-set=-sys_admin", "--inh-caps=-sys_admin", "--"])
        .arg(env!("CARGO_BIN_EXE_bulwark"))
        .arg("doctor")
        .output()
        .expect("run doctor through setpriv");
    // WO-334: preserve diagnostics in the regression failure.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{stdout}\n{:?}",
        output.stderr
    );
    assert!(stdout.contains("fanotify probe"), "{stdout}");
    assert!(stdout.contains("fanotify_init"), "{stdout}");
    assert!(stdout.contains("CAP_SYS_ADMIN"), "{stdout}");
    assert!(stdout.contains("container"), "{stdout}");
}

#[cfg(feature = "fault-injection")]
// WO-334@v1: exercise the cgroup refusal even on a fully capable VM.
#[test]
#[ignore = "requires Linux root with fanotify"]
fn root_doctor_reports_unavailable_cgroup() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "requires root");
    // WO-334: use the gate's existing fault injection to make scope creation fail.
    let output = Command::new(env!("CARGO_BIN_EXE_bulwark"))
        .arg("doctor")
        .env("BULWARK_TEST_NO_SCOPE", "1")
        .output()
        .expect("run doctor without a cgroup scope");
    // WO-334: check the advisory action even though the permission mark succeeds.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("fanotify probe passed"), "{stdout}");
    assert!(stdout.contains("[FAIL] cgroup-v2"), "{stdout}");
    assert!(stdout.contains("default run refuses to start"), "{stdout}");
    assert!(
        stdout.contains("--hardened for per-process Landlock"),
        "{stdout}"
    );
}

#[cfg(feature = "fault-injection")]
// WO-334@v1: verify doctor fails when a reapable scope's watcher files cannot be opened.
#[test]
#[ignore = "requires Linux root with fanotify and writable cgroup v2"]
fn root_doctor_reports_unreadable_watcher_files() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "requires root");
    // WO-334@v1: use the watcher's existing file-open fault without starting a gate.
    let output = Command::new(env!("CARGO_BIN_EXE_bulwark"))
        .arg("doctor")
        .env("BULWARK_TEST_NO_PROCS_EVENTS", "1")
        .output()
        .expect("run doctor without readable watcher files");
    // WO-334@v1: distinguish unreadable watcher files from a failed fanotify or scope probe.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("fanotify probe passed"), "{stdout}");
    assert!(stdout.contains("[FAIL] cgroup-v2"), "{stdout}");
    assert!(
        stdout.contains("cannot open cgroup.procs and cgroup.events for reading"),
        "{stdout}"
    );
}

// WO-334@v1: verify doctor refuses when only the OOM capability is dropped.
#[test]
#[ignore = "requires Linux root with fanotify, writable cgroup v2, and setpriv"]
fn root_without_sys_resource_fails_oom_probe() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "requires root");
    // WO-334@v1: retain root and all other capabilities so only OOM protection fails.
    let output = Command::new("setpriv")
        .args([
            "--bounding-set=-sys_resource",
            "--inh-caps=-sys_resource",
            "--",
        ])
        .arg(env!("CARGO_BIN_EXE_bulwark"))
        .args(["doctor", "--format", "json"])
        .output()
        .expect("run doctor without CAP_SYS_RESOURCE");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    // WO-334@v1: require the existing host probes to pass independently of the OOM check.
    let document = doctor_json(&output.stdout, false);
    // WO-334@v1: identify the failed check by its public name.
    let checks = document["checks"].as_array().unwrap();
    for name in ["root-or-cap", "cgroup-v2"] {
        assert!(
            checks
                .iter()
                .any(|check| check["name"] == name && check["status"] == "pass"),
            "{document}"
        );
    }
    // WO-334@v1: pin the actionable failure in the required OOM check.
    let oom = checks
        .iter()
        .find(|check| check["name"] == "oom-protection")
        .unwrap();
    assert_eq!(oom["status"], "fail");
    assert_eq!(oom["required"], true);
    assert!(
        oom["detail"].as_str().unwrap().contains("CAP_SYS_RESOURCE"),
        "{oom}"
    );
}

// WO-334@v1: run doctor and enforcement under a deadline that also kills the detached watcher.
fn run_doctor_test_in_namespaces() {
    // WO-334@v1: let the outer test own the empty mountpoint so it can remove it after a timeout.
    let mountpoint = Command::new("mktemp")
        .args(["-d", "/var/tmp/bulwark-doctor-test.XXXXXXXX"])
        .output()
        .expect("create a doctor test mountpoint");
    assert!(mountpoint.status.success(), "{mountpoint:?}");
    // WO-334@v1: the fixed ASCII template lets the child receive the path verbatim.
    let scratch = PathBuf::from(std::str::from_utf8(&mountpoint.stdout).unwrap().trim_end());
    // WO-334@v1: the child checks that its mount namespace differs from this one.
    let mount_namespace = fs::read_link("/proc/self/ns/mnt").expect("read parent mount namespace");
    // WO-334@v1: killing unshare kills namespace PID 1 and therefore the gate and its watcher.
    let status = Command::new("timeout")
        .args([
            "--signal=KILL",
            "30s",
            "unshare",
            "--mount",
            "--propagation=private",
            "--pid",
            "--fork",
            "--kill-child=KILL",
            "--mount-proc",
            "--",
        ])
        .arg(std::env::current_exe().expect("locate doctor test executable"))
        .args([
            "--ignored",
            "--exact",
            "root_doctor_releases_probes_and_run_enforces",
        ])
        .env("BULWARK_TEST_DOCTOR_MOUNTPOINT", &scratch)
        .env("BULWARK_TEST_DOCTOR_PARENT_MNT", mount_namespace)
        .status();
    fs::remove_dir(&scratch).expect("remove the outer doctor test mountpoint");
    assert!(
        status.as_ref().is_ok_and(|status| status.success()),
        "isolated doctor test failed: {status:?}"
    );
}

// WO-334@v1: verify a successful probe leaves the host ready for immediate enforcement.
#[test]
#[ignore = "requires Linux root with fanotify and writable cgroup v2"]
fn root_doctor_releases_probes_and_run_enforces() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "requires root");
    // WO-334: isolate probe artifacts and the subsequent run's test files.
    let Some(mountpoint) = std::env::var_os("BULWARK_TEST_DOCTOR_MOUNTPOINT") else {
        run_doctor_test_in_namespaces();
        return;
    };
    // WO-334@v1: refuse to mount or start a gate outside the bounded private namespaces.
    assert_eq!(std::process::id(), 1, "test must be namespace init");
    assert_ne!(
        fs::read_link("/proc/self/ns/mnt").unwrap(),
        PathBuf::from(std::env::var_os("BULWARK_TEST_DOCTOR_PARENT_MNT").unwrap()),
        "test needs a private mount namespace"
    );
    // WO-334@v1: put every fixture on a fresh tmpfs that the dropped worker can traverse.
    let scratch = PathBuf::from(mountpoint);
    // WO-334@v1: treat any tmpfs setup failure as fatal before invoking either probe or gate.
    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "-o", "mode=0755,size=16m", "tmpfs"])
        .arg(&scratch)
        .status()
        .expect("mount the private doctor test tmpfs");
    assert!(mounted.success(), "tmpfs mount failed: {mounted}");
    // WO-334: provide a protected file on the same filesystem as the probe.
    let protected = scratch.join("protected");
    fs::write(&protected, b"protected contents\n").unwrap();
    // WO-334@v1: the gate marks this file's entire filesystem, so require a distinct device.
    assert_ne!(
        fs::metadata(&protected).unwrap().dev(),
        fs::metadata("/").unwrap().dev(),
        "protected file must be off the root filesystem"
    );
    // WO-334: capture the doctor PID so its exact scope can be checked after exit.
    let mut child = Command::new(env!("CARGO_BIN_EXE_bulwark"))
        .args(["doctor", "--format", "json"])
        .env("TMPDIR", &scratch)
        .stdout(Stdio::piped())
        .spawn()
        .expect("start privileged doctor");
    // WO-334: bound a hung probe even if it accidentally intercepts opens.
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().ok();
            child.wait().ok();
            panic!("doctor did not release its probe");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    // WO-334: check the scope name and its collision suffixes for leaks.
    let scope_name = format!("bulwark.run-{}", child.id());
    // WO-334: collect the completed process's JSON without losing its exit code.
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    // WO-334: prove the successful check describes the active attribution mode.
    let document = doctor_json(&output.stdout, true);
    assert!(document["checks"].as_array().unwrap().iter().any(|check| {
        check["name"] == "cgroup-v2" && check["required"] == true && check["status"] == "pass"
    }));
    for entry in fs::read_dir("/sys/fs/cgroup").unwrap() {
        // WO-334: avoid matching an unrelated PID sharing a numeric prefix.
        let name = entry.unwrap().file_name();
        assert!(!name
            .to_string_lossy()
            .strip_prefix(&scope_name)
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('-')));
    }
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 1);
    assert_eq!(fs::read(&protected).unwrap(), b"protected contents\n");

    // WO-334@v1: reproduce the corresponding run refusal only on the bounded private tmpfs.
    let refused = Command::new("setpriv")
        .args([
            "--bounding-set=-sys_resource",
            "--inh-caps=-sys_resource",
            "--",
        ])
        .arg(env!("CARGO_BIN_EXE_bulwark"))
        .args(["run", "--allow-user-writable-engine", "--protect"])
        .arg(&protected)
        .arg("--state")
        .arg(scratch.join("missing-resource-state.toml"))
        .args(["--", "/bin/true"])
        .output()
        .expect("start isolated gate without CAP_SYS_RESOURCE");
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("cannot lower the gate OOM score"),
        "{refused:?}"
    );

    // WO-334: a real run must deny the open that just succeeded outside the gate.
    let output = Command::new(env!("CARGO_BIN_EXE_bulwark"))
        .args(["run", "--allow-user-writable-engine", "--protect"])
        .arg(&protected)
        .arg("--state")
        .arg(scratch.join("state.toml"))
        .arg("--receipts")
        .arg(scratch.join("receipts.jsonl"))
        .args(["--", "/bin/cat"])
        .arg(&protected)
        .output()
        .expect("start gate after doctor");
    // WO-334: distinguish a gate denial from an unrelated command failure.
    let receipts = fs::read_to_string(scratch.join("receipts.jsonl")).unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(receipts.contains(r#""decision":"deny""#), "{receipts}");
}
