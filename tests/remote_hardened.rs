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

const TARGET: &str = "nullbot@localhost";

// WO-25@v1: prove the remote Landlock floor rejects reads outside explicit grants.
/// `bulwark ssh --hardened --allow <dir>/**`: the remote agent reads files inside
/// the grant, but a read of `/etc/shadow` (outside the floor) is denied by the
/// remote kernel. Proves the Landlock floor enforces over ssh.
#[test]
#[ignore = "needs ssh localhost + sudo + Landlock (5.13+); VM only"]
fn ssh_hardened_allows_grant_denies_outside() {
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
