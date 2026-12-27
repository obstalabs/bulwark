//! WO-25 integration: `bulwark ssh --hardened` applies a crash-safe Landlock read
//! floor on the remote agent (allow-list), over `ssh nullbot@localhost`.
//!
//! `#[ignore]` + VM only: needs passwordless `ssh localhost`, passwordless `sudo`,
//! a `bulwark` binary on the remote PATH, and a Landlock-capable kernel (5.13+).
//!
//! What they witness:
//!  - the remote agent may read INSIDE the `--allow` grant,
//!  - is DENIED outside it (e.g. `/etc/shadow`) — the floor enforces over ssh,
//!  - hardened is crash-safe by construction: the remote `bulwark run --hardened`
//!    installs the floor then execs the agent (no supervisor to kill).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

// WO-311: shared root-suite fixtures (the production-lane engine install).
#[allow(dead_code)]
mod common;

// WO-25@v1: prove the remote Landlock floor rejects reads outside explicit grants.
fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bulwark"))
}

// WO-25@v1: prove the remote Landlock floor rejects reads outside explicit grants.
fn scratch(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("bulwark-wo25-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// WO-340@v2: own the login-UID test's scratch directory through any assertion failure.
struct ScratchCleanup(PathBuf);

// WO-340@v2: remove the scratch directory on normal exit and on unwinding.
impl Drop for ScratchCleanup {
    // WO-340@v2: report cleanup errors without masking a test panic.
    fn drop(&mut self) {
        // WO-340@v2: surface a leaked directory even if the UID assertions passed.
        if let Err(error) = fs::remove_dir_all(&self.0) {
            if std::thread::panicking() {
                eprintln!("remove scratch directory {}: {error}", self.0.display());
            } else {
                panic!("remove scratch directory {}: {error}", self.0.display());
            }
        }
    }
}

const TARGET: &str = "nullbot@localhost";

// WO-210@v2: serialize the VM tests that install the engine at the same path.
static ENGINE_INSTALL: std::sync::Mutex<()> = std::sync::Mutex::new(());

// WO-25@v1: prove the remote Landlock floor rejects reads outside explicit grants.
/// `bulwark ssh --hardened --allow <dir>/**`: the remote agent reads files inside
/// the grant, but a read of `/etc/shadow` (outside the floor) is denied by the
/// remote kernel. Proves the Landlock floor enforces over ssh.
#[test]
#[ignore = "needs ssh localhost + sudo + Landlock (5.13+); VM only"]
fn ssh_hardened_allows_grant_denies_outside() {
    // WO-210@v2: hold the install lock until the engine fixture removes its binary.
    // WO-210@v2: a panic in the other test must not fail this one through poisoning.
    let _install = ENGINE_INSTALL.lock().unwrap_or_else(|e| e.into_inner());
    // WO-153@v1: stream the binary under test, not an installed remote copy.
    // WO-311: superseded: the fixture installs the binary under test, so nothing is
    // streamed and no stale copy is reached.
    // WO-311: production lane — run the binary under test from the fixture's
    // root-owned install, not a user-writable scp copy that the root-launch
    // ownership guard would refuse.
    let _engine = common::RootEngine::install();
    let dir = scratch("hardened");
    let allowed = dir.join("allowed");
    fs::create_dir_all(&allowed).unwrap();
    let needle = allowed.join("app.log");
    fs::write(&needle, "ERROR: needle\n").unwrap();
    let grant = format!("{}/**", allowed.display());

    // The agent reads inside the grant (must succeed) and /etc/shadow (must be
    // denied by the Landlock floor).
    let inner = format!(
        "echo IN=[$(cat {} 2>&1)]; echo OUT=[$(cat /etc/shadow 2>&1)]",
        needle.display()
    );

    // WO-311: run the binary under test from the fixture's root-owned install
    // (production lane), not an installed remote copy of a stale release.
    let out = Command::new(bin())
        .args(["ssh", TARGET, "--deploy", "never", "--hardened", "--allow"])
        .arg(&grant)
        // WO-149@v1: forward this test's own integrity state to the remote run.
        .arg("--state")
        .arg(dir.join("state.toml"))
        .args(["--", "bash", "-c", &inner])
        .output()
        .expect("spawn bulwark ssh --hardened");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Inside the grant: the read succeeds.
    assert!(
        combined.contains("IN=[ERROR: needle"),
        "agent must read inside the --allow grant; got:\n{combined}"
    );
    // Outside the floor: /etc/shadow must NOT be readable.
    assert!(
        !combined.contains("root:") && combined.contains("OUT=["),
        "the Landlock floor must deny /etc/shadow over ssh; got:\n{combined}"
    );
}

// WO-210@v2: verify that the hardened remote agent runs as the SSH login user.
#[test]
#[ignore = "needs ssh localhost + sudo + Landlock (5.13+); root VM only"]
fn ssh_hardened_agent_runs_as_login_uid() {
    // WO-210@v2: use the pre-sudo login UID on this VM as the expected identity.
    let login = Command::new("ssh")
        .args(["-o", "BatchMode=yes", TARGET, "id -u"])
        .output()
        .expect("query SSH login uid");
    assert!(login.status.success(), "SSH login probe failed: {login:?}");
    // WO-210@v2: require a non-root login so a failed drop cannot pass.
    let login_uid: u32 = std::str::from_utf8(&login.stdout)
        .unwrap()
        .trim()
        .parse()
        .expect("SSH login uid");
    assert_ne!(login_uid, 0, "fixture requires a non-root SSH login");

    // WO-210@v2: share the production engine path with the Landlock read test.
    let _install = ENGINE_INSTALL.lock().unwrap_or_else(|e| e.into_inner());
    // WO-210@v2: exercise the built binary through the production sudo path.
    let _engine = common::RootEngine::install();
    // WO-340@v2: register cleanup before invoking the remote command or checking its output.
    let scratch_dir = ScratchCleanup(scratch("hardened-login-uid"));
    // WO-210@v2: isolate the hardened run's integrity state.
    // WO-340@v2: keep the integrity state under the directory owned by the cleanup guard.
    let state = scratch_dir.0.join("state.toml");
    // WO-210@v2: read the effective UID from the hardened agent itself.
    let out = Command::new(bin())
        .args(["ssh", TARGET, "--deploy", "never", "--hardened", "--allow"])
        .arg("/usr/bin/id")
        .arg("--state")
        .arg(state)
        .args(["--", "id", "-u"])
        .output()
        .expect("run id -u under remote hardened mode");
    assert!(out.status.success(), "hardened remote run failed: {out:?}");
    // WO-210@v2: compare the agent's UID rather than its environment or account name.
    // WO-210@v2: the PTY stream carries launch banners, so the agent's answer is
    // the one line made only of digits; any other count is a failure.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let uids: Vec<&str> = stdout
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| !line.is_empty() && line.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    assert_eq!(uids, [login_uid.to_string()], "stdout:\n{stdout}");
}

// WO-25@v1: prove the remote Landlock floor rejects reads outside explicit grants.
/// `--hardened` + `--protect` are opposite modes — the launcher must reject the
/// mix locally, before any ssh, with a clear message.
#[test]
fn ssh_hardened_rejects_protect() {
    // WO-149@v1: give this test its own integrity state, never the host default.
    let state = scratch("rejects-protect").join("state.toml");
    let out = Command::new(bin())
        .args([
            "ssh",
            TARGET,
            // WO-149@v1: isolate the integrity state for this dispatch.
            "--state",
            state.to_str().unwrap(),
            "--hardened",
            "--allow",
            "/tmp/x",
            "--protect",
            "/etc/shadow",
            "--",
            "true",
        ])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("--hardened uses --allow"),
        "must reject --hardened + --protect; got:\n{err}"
    );
}

// WO-25@v1: prove the remote Landlock floor rejects reads outside explicit grants.
/// `--hardened` with no `--allow` is rejected (no default floor).
#[test]
fn ssh_hardened_requires_allow() {
    // WO-149@v1: give this test its own integrity state, never the host default.
    let state = scratch("requires-allow").join("state.toml");
    let out = Command::new(bin())
        // WO-149@v1: isolate the integrity state for this dispatch.
        .args(["ssh", TARGET, "--state"])
        .arg(&state)
        .args(["--hardened", "--", "true"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("--hardened requires"),
        "must reject --hardened with no --allow; got:\n{err}"
    );
}

// WO-222@v2: exercise the hardened run directory independently of how the gate is delivered.
fn hardened_directory_cases(real_ssh: bool) {
    use std::os::unix::fs::PermissionsExt;

    // WO-222@v2: real launches use the fixture's root-owned installed engine.
    // WO-210@v2: they share that install path, so they take the same lock.
    let _install = real_ssh.then(|| ENGINE_INSTALL.lock().unwrap_or_else(|e| e.into_inner()));
    let _engine = real_ssh.then(common::RootEngine::install);
    for shape in [
        "dir",
        "link",
        if real_ssh { "none" } else { "unsafe-parent" },
    ] {
        let root = scratch("exclusive-hardened");
        let mut cli = common::remote_directory_fixture(&root, real_ssh);
        let parent = root.join("parent");
        if shape == "unsafe-parent" {
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o0777)).unwrap();
        }
        let out = cli
            .args([
                "ssh",
                TARGET,
                "--deploy",
                "never",
                "--hardened",
                "--allow",
                "/usr/**",
            ])
            .args(["--state"])
            .arg(if real_ssh {
                root.join("state.toml")
            } else {
                PathBuf::from("/fixture-state.toml")
            })
            .args(["--", "/bin/echo", "hardened-directory-agent"])
            .env("COLLISION", shape)
            .env("COLLISION_PATH", "run")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let log = fs::read_to_string(root.join("paths")).unwrap_or_default();
        let path = std::path::Path::new(log.trim());
        assert!(path.is_absolute(), "{stderr}");
        if shape == "none" {
            assert!(out.status.success(), "{stderr}");
            assert!(stdout.contains("hardened-directory-agent"), "{stdout}");
            assert!(fs::symlink_metadata(path).is_err(), "{log}");
        } else {
            // WO-222@v2: SSH's PTY can forward remote stderr to local stdout.
            let combined = format!("{stdout}\n{stderr}");
            assert!(!out.status.success(), "{combined}");
            assert!(!combined.contains("hardened-directory-agent"), "{combined}");
            if shape == "unsafe-parent" {
                assert!(
                    combined.contains("writable without sticky bit"),
                    "{combined}"
                );
                assert!(!path.exists(), "{log}");
            } else {
                assert!(
                    combined.contains("could not exclusively create remote dir"),
                    "{combined}"
                );
                common::assert_remote_directory_preserved(path, &parent, shape, real_ssh);
                if shape == "dir" {
                    fs::remove_dir_all(path).unwrap();
                } else {
                    fs::remove_file(path).unwrap();
                }
            }
            assert!(!root.join("attempts").exists(), "{stderr}");
        }
        fs::remove_dir_all(root).unwrap();
    }
}

// WO-222@v2: verify hardened refusals on every test host using a scratch parent.
#[test]
fn hardened_directory_refusals_without_ssh_or_sudo() {
    hardened_directory_cases(false);
}

// WO-222@v2: run the hardened launch after staging and collide at the run reservation.
#[test]
fn hardened_run_collision_removes_only_the_staged_deploy() {
    // WO-222@v2: keep both reservations and the sentinel in a private scratch tree.
    let root = scratch("hardened-staged-collision");
    // WO-222@v2: the harmless streamed gate exits successfully during Landlock preflight.
    let out = common::remote_directory_fixture(&root, false)
        .args([
            "ssh",
            "fixture",
            "--hardened",
            "--allow",
            "/fixture/**",
            "--deploy",
            "shm",
            "--",
            "true",
        ])
        .env("COLLISION", "dir")
        .env("COLLISION_PATH", "run")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(73), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("could not exclusively create remote dir")
    );
    // WO-222@v2: the collision happens in the second SSH after the deploy directory was staged.
    let log = fs::read_to_string(root.join("paths")).unwrap();
    // WO-222@v2: confirm preflight staging was reaped while the run directory survived.
    let paths: Vec<_> = log.lines().map(std::path::Path::new).collect();
    assert_eq!(paths.len(), 2, "{log}");
    assert!(!paths[0].exists(), "{log}");
    common::assert_remote_directory_preserved(paths[1], &root.join("parent"), "dir", false);
    assert!(!root.join("attempts").exists(), "{out:?}");
    fs::remove_dir_all(root).unwrap();
}

// WO-222@v2: verify ownership and real launch cleanup over SSH.
#[test]
#[ignore = "needs root, ssh localhost, sudo and Landlock; VM only"]
fn hardened_directory_preserves_foreign_entries_and_cleans_up_success() {
    hardened_directory_cases(true);
}
