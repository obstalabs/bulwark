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
    // WO-348@v1: superseded: the preflight's directory is gone by then, the launch has none yet.
    let log = fs::read_to_string(root.join("paths")).unwrap();
    // WO-222@v2: confirm preflight staging was reaped while the run directory survived.
    let paths: Vec<_> = log.lines().map(std::path::Path::new).collect();
    // WO-348@v1: the third path is the directory that this launch would have staged in.
    assert_eq!(paths.len(), 3, "{log}");
    assert!(!paths[0].exists() && !paths[2].exists(), "{log}");
    common::assert_remote_directory_preserved(paths[1], &root.join("parent"), "dir", false);
    assert!(!root.join("attempts").exists(), "{out:?}");
    fs::remove_dir_all(root).unwrap();
}

// WO-348@v1: name each mode by the text of its launch command, the doubles look for the same text.
const HARDENED: &str = "run --hardened";
// WO-348@v1: the consent launch takes its staged gate from the same delivery code.
const CONSENT: &str = "run --consent";
// WO-348@v1: these rungs stream the gate into the connection that starts it.
const STREAMED_RUNGS: &[&str] = &["memfd", "shm"];
// WO-348@v1: these rungs stage it in an earlier connection, which the doubles can do on Linux.
const EARLIER_RUNGS: &[&str] = if cfg!(target_os = "linux") {
    &["scp", "dist"]
} else {
    &[]
};

// WO-348@v1: compare all that one launch has started and left behind in a single step.
#[derive(Debug, Default, PartialEq)]
struct StagedLaunch {
    // WO-348@v1: a refusal on the login host has an exit code of its own.
    code: Option<i32>,
    // WO-348@v1: a program that took the place of a staged gate must never start.
    replacement_ran: bool,
    // WO-348@v1: the gate that this launch delivered has started the agent command.
    gate_ran: bool,
    // WO-348@v1: a refusal has to say so where the user sees it.
    refused: bool,
    // WO-348@v1: count the replacements that are still there, they belong to someone else.
    replacements: usize,
    // WO-348@v1: list everything else that is still there.
    left: Vec<PathBuf>,
}

// WO-348@v1: launch through the command doubles, with staged gates replaced before one command.
fn staged_launch(mode: &str, rung: &str, replace_before: &str) -> (StagedLaunch, String) {
    let root = scratch("staged-launch");
    let mut cli = common::remote_directory_fixture(&root, false);
    cli.args(["ssh", "fixture", "--deploy", rung]);
    if mode == HARDENED {
        cli.args(["--hardened", "--allow", "/fixture/**"]);
    } else {
        cli.args(["--auto-worker-uid", "--auto", "deny"]);
        cli.args(["--protect", "/fixture-secret"]);
    }
    let out = cli
        .args(["--", "true"])
        .env("RUN_STAGED", "yes")
        .env("REPLACE_BEFORE", replace_before)
        .output()
        .unwrap();
    let mut output = String::from_utf8_lossy(&out.stdout).into_owned();
    output.push_str(&String::from_utf8_lossy(&out.stderr));

    // WO-348@v1: the doubles log each replacement, and the gate logs each of its starts.
    let log = |name: &str| fs::read_to_string(root.join(name)).unwrap_or_default();
    let replaced: Vec<_> = log("replaced").lines().map(PathBuf::from).collect();
    let parent = root.join("parent");
    // WO-348@v1: the fixture itself owns these two entries.
    let fixture = [parent.join("foreign"), parent.join("canary-ran")];
    let launch = StagedLaunch {
        code: out.status.code(),
        replacement_ran: fixture[1].exists(),
        gate_ran: log("gate-runs").lines().any(|run| run.contains(mode)),
        refused: output.contains("[bulwark] staged gate refused: "),
        replacements: replaced
            .iter()
            .filter(|dir| dir.join("sentinel").exists())
            .count(),
        left: fs::read_dir(&parent)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| !fixture.contains(path) && !replaced.contains(path))
            .collect(),
    };
    fs::remove_dir_all(root).unwrap();
    (launch, output)
}

// WO-348@v1: an ordinary launch works in both modes on every rung and leaves nothing behind.
#[test]
fn staged_gate_runs_and_leaves_nothing() {
    for mode in [HARDENED, CONSENT] {
        for rung in STREAMED_RUNGS.iter().chain(EARLIER_RUNGS) {
            let (launch, output) = staged_launch(mode, rung, "");
            let expected = StagedLaunch {
                code: Some(0),
                gate_ran: true,
                ..StagedLaunch::default()
            };
            assert_eq!(launch, expected, "{mode} {rung}: {output}");
        }
    }
}

// WO-348@v1: what replaces a staged gate between two connections is neither started nor removed.
#[test]
fn launch_never_starts_a_replaced_gate() {
    // WO-348@v1: report every rung and mode that is wrong instead of only the first one.
    let mut wrong = Vec::new();
    for mode in [HARDENED, CONSENT] {
        for rung in STREAMED_RUNGS.iter().chain(EARLIER_RUNGS) {
            let (launch, output) = staged_launch(mode, rung, mode);
            // WO-348@v1: only a hardened streamed launch had an earlier directory, its preflight's.
            let expected = if STREAMED_RUNGS.contains(rung) {
                StagedLaunch {
                    code: Some(0),
                    gate_ran: true,
                    replacements: usize::from(mode == HARDENED),
                    ..StagedLaunch::default()
                }
            } else {
                StagedLaunch {
                    code: Some(73),
                    refused: true,
                    replacements: 1,
                    ..StagedLaunch::default()
                }
            };
            if launch != expected {
                wrong.push(format!(
                    "{mode} {rung}: {launch:?}, expected {expected:?}\n{output}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// WO-348@v1: the preflight starts an earlier gate as the login user, so it checks that gate too.
#[test]
fn preflight_never_starts_a_replaced_gate() {
    for rung in EARLIER_RUNGS {
        let (launch, output) = staged_launch(HARDENED, rung, "landlock-check");
        // WO-348@v1: the client reports a refused preflight as its own failure.
        let expected = StagedLaunch {
            code: Some(1),
            refused: true,
            replacements: 1,
            ..StagedLaunch::default()
        };
        assert_eq!(launch, expected, "{rung}: {output}");
    }
}

// WO-348@v1: this rung starts the gate that is installed on the login host.
const INSTALLED_RUNG: &[&str] = &["never"];
// WO-348@v1: a consent dispatch with key files sends three commands more than one without.
const WITH_KEYS: &str = "with hivebus keys";
// WO-348@v1: hardened mode accepts no key files, so this is its only form.
const WITHOUT_KEYS: &str = "without hivebus keys";
// WO-348@v1: which dispatches send a command, its name in a report, and text that only it contains.
const SENT_COMMANDS: &[(&str, &str, &str)] = &[
    ("memfd", "memfd probe", "__memfd-probe"),
    ("shm", "shm probe", "\"$d/probe\""),
    ("scp", "chmod of the copied gate", "chmod +x "),
    ("dist", "dist fetch", "sha256sum -c "),
    (
        "never",
        "lookup of the installed gate",
        "command -v bulwark",
    ),
    (WITH_KEYS, "hivebus directory", "sudo mkdir "),
    (WITH_KEYS, "architect key file", "/architect.pub"),
    (WITH_KEYS, "worker key file", "/worker.seed"),
    (CONSENT, "consent gate", CONSENT),
    (CONSENT, "prompt lane", "existing prompt FIFO"),
    (CONSENT, "verdict lane", "conv=nocreat"),
    (HARDENED, "hardened preflight", "landlock-check"),
    (HARDENED, "hardened launch", HARDENED),
];
// WO-348@v1: the launcher stops both lanes once the gate has ended, so this gate lets them connect.
const PATIENT_GATE: &str = r#"#!/bin/sh
case "$*" in *'run --consent'*)
    i=0
    until grep -q 'existing prompt FIFO' "$DIR_FIXTURE"/sent/* &&
        grep -q 'conv=nocreat' "$DIR_FIXTURE"/sent/*; do
        i=$((i + 1))
        [ "$i" -lt 100 ] || exit 1
        sleep 0.1
    done;;
esac
"#;

// WO-348@v1: send one whole dispatch through the command doubles and return every remote command.
fn sent_commands(mode: &str, rung: &str, keys: &str) -> Vec<String> {
    use base64::Engine;
    use std::os::unix::fs::PermissionsExt;

    let root = scratch("sent-commands");
    let mut cli = common::remote_directory_fixture(&root, false);
    // WO-348@v1: the doubles deliver the first file, and the second is the only gate on the path.
    let installed = root.join("bulwark");
    fs::write(root.join("gate"), PATIENT_GATE).unwrap();
    fs::write(&installed, PATIENT_GATE).unwrap();
    fs::set_permissions(installed, fs::Permissions::from_mode(0o755)).unwrap();

    cli.args(["ssh", "fixture", "--deploy", rung]);
    if mode == HARDENED {
        cli.args(["--hardened", "--allow", "/fixture/**"]);
    } else {
        cli.args(["--auto", "deny", "--protect", "/fixture-secret"]);
    }
    if keys == WITH_KEYS {
        // WO-348@v1: any well-formed public key will do, the launch only passes it on.
        let architect = root.join("architect.pub");
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        let key = base64::engine::general_purpose::STANDARD.encode(key.as_bytes());
        fs::write(&architect, key).unwrap();
        // WO-348@v1: without root this user can give a directory to no other, so it is the worker.
        let own_uid = unsafe { libc::geteuid() };
        let worker_uid = if own_uid == 0 { 60000 } else { own_uid };
        cli.args(["--worker-uid", &worker_uid.to_string()])
            .args(["--hivebus-worker-seed-generate", "--hivebus-architect-pub"])
            .arg(architect)
            // WO-348@v1: keep the local record of this dispatch in the scratch directory.
            .arg("--receipts")
            .arg(root.join("dispatch.jsonl"))
            // WO-348@v1: the launcher accepts a worker only if it is not the login user.
            .env("LOGIN_UID", (worker_uid + 1).to_string());
    } else if mode == CONSENT {
        cli.arg("--auto-worker-uid");
    }
    let out = cli
        .args(["--", "true"])
        .env("RUN_STAGED", "yes")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{mode} {rung} {keys}: {out:?}");

    let mut commands: Vec<_> = fs::read_dir(root.join("sent"))
        .unwrap()
        .map(|file| fs::read_to_string(file.unwrap().path()).unwrap())
        .collect();
    // WO-348@v1: the files have random names, so give every report the same order.
    commands.sort_unstable();
    fs::remove_dir_all(root).unwrap();
    commands
}

// WO-348@v1: the check starts with these lines; the definition that they open ends with a brace.
const CHECK_START: &str = "login_uid=$(id -u)\nprivate_dir() {\n";

// WO-348@v1: list each directory of ours that a command names but neither creates nor first checks.
fn unguarded_dirs(command: &str) -> Vec<&str> {
    // WO-348@v1: accept one absolute path only, neither an option before it nor a command after it.
    fn dir_name(path: &str) -> Option<&str> {
        if path.starts_with('/') && !path.contains(char::is_whitespace) {
            return path.rsplit('/').next();
        }
        None
    }

    // WO-348@v1: one command is nothing but its mkdir, any other one tests whether that failed.
    let alone = command.strip_prefix("mkdir -m 700 ").map(str::trim_end);
    let mut guarded: Vec<_> = command
        .lines()
        .filter_map(|line| {
            line.strip_prefix("if ! mkdir -m 700 ")?
                .strip_suffix("; then")
        })
        .chain(alone)
        .filter_map(dir_name)
        .collect();

    // WO-348@v1: a check counts only at the very start, and only if its refusal ends the command.
    let mut rest = command
        .strip_prefix(CHECK_START)
        .and_then(|rest| rest.split_once("\n}\n"))
        .map_or("", |(_, rest)| rest);
    while let Some((block, after)) = rest.split_once("\nfi\n") {
        let check = block.strip_prefix("if ! private_dir ");
        let Some(check) = check.and_then(|check| check.strip_suffix("\n  exit 73")) else {
            break;
        };
        // WO-348@v1: a directory of ours belongs to the login user; one of the worker is not ours.
        let checked = check.split_once(" \"$login_uid\"; then");
        guarded.extend(checked.and_then(|(path, _)| dir_name(path)));
        rest = after;
    }

    // WO-348@v1: look for the name alone, so no other spelling of the path hides a directory.
    let mut dirs: Vec<_> = command
        .split(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c))
        .filter(|word| word.starts_with("bulwark-remote-") || word.starts_with("bulwark-deploy-"))
        .filter(|word| !guarded.contains(word))
        .collect();
    dirs.sort_unstable();
    dirs.dedup();
    dirs
}

// WO-348@v1: a remote command that names a directory of ours creates it or starts with its check.
#[test]
fn every_remote_command_creates_or_first_checks_its_directories() {
    // WO-348@v1: first make sure that the rule itself finds each way to leave the check out.
    let dir = "/tmp/bulwark-remote-1-ab";
    let mkdir = format!("if ! mkdir -m 700 {dir}; then\n  exit 73\nfi\n");
    let check = format!(
        "{CHECK_START}  :\n}}\nif ! private_dir {dir} \"$login_uid\"; then\n  exit 73\nfi\n"
    );
    for (command, guarded) in [
        (format!("mkdir -m 700 {dir}\n"), true),
        (format!("{mkdir}ls {dir}\n"), true),
        (format!("{check}ls {dir}\n"), true),
        (format!("ls {dir}\n"), false),
        (format!("ls {dir}\n{check}"), false),
        (format!("mkdir -m 700 {dir}\nls {dir}\n"), false),
        (mkdir.replace("-m 700", "-p"), false),
        (mkdir.replace("-m 700", "-m 700 -p"), false),
        (check.replace("exit 73", ":"), false),
        (check.replace("\"$login_uid\";", "0;"), false),
    ] {
        assert_eq!(unguarded_dirs(&command).is_empty(), guarded, "{command}");
    }

    // WO-348@v1: report every command that breaks the rule instead of only the first one.
    let mut wrong = Vec::new();
    for (mode, keys) in [
        (CONSENT, WITHOUT_KEYS),
        (CONSENT, WITH_KEYS),
        (HARDENED, WITHOUT_KEYS),
    ] {
        for rung in [STREAMED_RUNGS, EARLIER_RUNGS, INSTALLED_RUNG].concat() {
            let commands = sent_commands(mode, rung, keys);
            // WO-348@v1: a dispatch that has not sent all its commands would prove nothing.
            for (option, name, text) in SENT_COMMANDS {
                let sent = commands.iter().filter(|sent| sent.contains(text)).count();
                let expected = usize::from([mode, rung, keys].contains(option));
                assert_eq!(sent, expected, "{mode} {rung} {keys}: {name}");
            }
            for command in &commands {
                let name = SENT_COMMANDS
                    .iter()
                    .find(|(_, _, text)| command.contains(text))
                    .map_or("unlisted command", |(_, name, _)| *name);
                for dir in unguarded_dirs(command) {
                    wrong.push(format!(
                        "{mode} {rung} {keys}: {name} uses {dir} without its check:\n{command}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// WO-222@v2: verify ownership and real launch cleanup over SSH.
#[test]
#[ignore = "needs root, ssh localhost, sudo and Landlock; VM only"]
fn hardened_directory_preserves_foreign_entries_and_cleans_up_success() {
    hardened_directory_cases(true);
}
