//! Integrity circuit-breaker integration tests (WO-13), over the real binary.
//!
//! These run `bulwark run` (which needs root for the fanotify gate) with a
//! per-test `--state` file, so they are `#[ignore]` and run under `sudo` on
//! Linux only. Each scenario runs under an external watchdog. They witness the
//! taint lifecycle end-to-end: a clean run does not taint; an unclean restart
//! and object-identity drift both taint; and `bulwark reset` clears it.

// WO-178@v1: reuse the hard-kill scope guard; this suite needs no other helper.
#[allow(dead_code)]
mod common;

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
// WO-328@v2: bound waits for explicit file and process conditions.
use std::time::Instant;

// WO-13@v1: drive the built binary so taint detection is tested across real restarts.
fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bulwark"))
}

// WO-328@v2: enter the bounded namespaces before touching any scenario fixture.
macro_rules! isolate {
    ($test:ident) => {
        if !common::isolated_integrity_test(concat!(module_path!(), "::", stringify!($test))) {
            return;
        }
    };
}

// WO-13@v1: give each restart scenario its own protected file and state record.
// WO-328@v2: keep state and synchronization files on the runner's unmarked workspace tmpfs.
fn scratch(tag: &str) -> PathBuf {
    // WO-328@v2: allocate only inside the private workspace mounted by the watchdog.
    let dir = Path::new("/dev/shm").join(tag);
    fs::create_dir(&dir).unwrap();
    dir
}

// WO-328@v2: give each set of protected paths its own superblock within the private namespace.
fn protected_fs(tag: &str) -> PathBuf {
    // WO-328@v2: place the markable mount under the test workspace for namespace teardown.
    let dir = scratch(tag);
    // WO-328@v2: stop before writing the protected fixture if the tmpfs mount fails.
    let status = Command::new("mount")
        .args(["-t", "tmpfs", "-o", "size=16m", "tmpfs"])
        .arg(&dir)
        .status()
        .expect("start private tmpfs mount");
    assert!(
        status.success(),
        "mount tmpfs at {}: {status}",
        dir.display()
    );
    dir
}

// WO-328@v2: give the inode-reuse scenario generation support on a private mount.
fn protected_ext4(workspace: &Path) -> PathBuf {
    // WO-328@v2: keep the sparse backing image on the namespace's unmarked workspace.
    let image = workspace.join("protected.ext4");
    fs::File::create(&image)
        .expect("create private ext4 image")
        .set_len(8 * 1024 * 1024)
        .expect("size private ext4 image");
    // WO-328@v2: format a small inode pool so ext4 quickly reuses freed inode numbers.
    let mkfs = Command::new("mkfs.ext4")
        .args(["-q", "-F", "-N", "64"])
        .arg(&image)
        .status()
        .expect("start mkfs.ext4 for private image");
    assert!(mkfs.success(), "format private ext4 image: {mkfs}");

    // WO-328@v2: use the existing protected mount point and let mount set loop autoclear.
    let dir = scratch("protected");
    // WO-328@v2: mount only the new image in the watchdog's private mount namespace.
    let mount = Command::new("mount")
        .args(["-t", "ext4", "-o", "loop"])
        .arg(&image)
        .arg(&dir)
        .status()
        .expect("start private ext4 mount");
    assert!(mount.success(), "mount private ext4 image: {mount}");
    assert_protected(&dir);

    // WO-328@v2: require autoclear so namespace teardown releases the loop even on timeout.
    let loop_status = Command::new("losetup")
        .args([
            "--list",
            "--noheadings",
            "--output",
            "AUTOCLEAR",
            "--associated",
        ])
        .arg(&image)
        .output()
        .expect("inspect private ext4 loop device");
    assert!(
        loop_status.status.success() && String::from_utf8_lossy(&loop_status.stdout).trim() == "1",
        "private ext4 image must have one autoclearing loop device: {loop_status:?}"
    );
    dir
}

// WO-328@v2: reject paths outside the test's marked tmpfs before any gate command is started.
fn assert_protected(path: &Path) {
    // WO-328@v2: resolve the actual object, including symlink targets, before comparing devices.
    let path = fs::canonicalize(path).expect("resolve protected path");
    // WO-328@v2: use the resolved object's device for the fail-closed checks.
    let dev = fs::metadata(&path).expect("stat protected path").dev();
    assert_ne!(
        dev,
        fs::metadata("/").unwrap().dev(),
        "root filesystem: {path:?}"
    );
    // WO-328@v2: reject an unmounted fixture directory on the shared state workspace.
    assert_ne!(
        dev,
        fs::metadata("/dev/shm").unwrap().dev(),
        "unmounted protection fixture: {path:?}"
    );
    // WO-328@v2: verify membership in one of the two test-created marked mounts.
    assert!(
        ["protected", "watcher-protected"].iter().any(|tag| {
            // WO-328@v2: match the mount root as well as its device to reject fixture escapes.
            let mount = Path::new("/dev/shm").join(tag);
            path.starts_with(&mount) && fs::metadata(mount).is_ok_and(|meta| meta.dev() == dev)
        }),
        // WO-328@v2: report fixture escapes for either private filesystem type.
        "protected path escaped its private mount: {path:?}"
    );
}

// WO-328@v2: enforce the same preflight for every concrete protected path in a test policy.
fn assert_policy_protected(policy: &Path) {
    // WO-328@v2: validate the policy currently on disk, including after a supervised rewrite.
    let data: toml::Value = fs::read_to_string(policy).unwrap().parse().unwrap();
    for path in data["protected"]["prompt"].as_array().unwrap() {
        // WO-328@v2: accept only concrete absolute paths so the CLI cannot expand additional marks.
        let path = path.as_str().unwrap();
        assert!(path.starts_with('/') && !path.contains(['*', '?', '[', ']']));
        assert_protected(Path::new(path));
    }
}

/// Run `bulwark run --protect <secret> --state <state> -- <cmd>` to completion
/// and return its combined stderr (where taint notices and receipts are
/// printed). The supervised command is trivial — taint evaluation happens at
/// startup, before the gate forks, so it does not matter what the agent does.
// WO-13@v1: run one gate with a per-test state file so the taint lifecycle is observable.
fn run_gate(secret: &Path, state: &Path, cmd: &[&str]) -> String {
    // WO-328@v2: verify the protected object before launching this gate.
    assert_protected(secret);
    let out = Command::new(bin())
        .args([
            "run",
            "--allow-user-writable-engine",
            "--allow-root",
            "--protect",
        ])
        .arg(secret)
        .arg("--state")
        .arg(state)
        .arg("--")
        .args(cmd)
        .output()
        .expect("spawn gate");
    // WO-328@v2: a refused run must not satisfy an assertion that expects a clean restart.
    assert!(out.status.success(), "gate failed: {out:?}");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// WO-328@v2: wait for observable readiness or exit without assuming the gate's launch speed.
fn wait_for<T>(label: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    // WO-328@v2: let a broken readiness or exit condition fail instead of hanging.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(value) = probe() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {label}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

// WO-328@v2: wait for the worker to confirm that gate startup finished before killing it.
fn kill_started_gate(secret: &Path, state: &Path, ready: &Path) {
    // WO-328@v2: verify the protected object before launching a gate that will be killed.
    assert_protected(secret);
    // WO-328@v2: keep the cgroup cleanup guard active across the hard kill.
    let mut gate = common::HardKillScopeGuard::new(
        Command::new(bin())
            .args([
                "run",
                "--allow-user-writable-engine",
                "--allow-root",
                "--protect",
            ])
            .arg(secret)
            .arg("--state")
            .arg(state)
            // WO-328@v2: after confirming readiness, remain live until the test kills the gate.
            .args([
                "--",
                "sh",
                "-c",
                r#"touch "$1"; while :; do sleep 1; done"#,
                "sh",
            ])
            .arg(ready)
            .spawn()
            .unwrap(),
    );
    wait_for("worker readiness", || {
        assert!(
            gate.try_wait().unwrap().is_none(),
            "gate exited before the worker was ready"
        );
        ready.exists().then_some(())
    });
    gate.kill().unwrap();
    assert!(!gate.wait().unwrap().success());
}

const TAINT_MARK: &str = "INTEGRITY TAINTED";

// WO-13@v1: a clean shutdown and unchanged identity must not raise a false taint.
#[test]
#[ignore = "needs root (fanotify); run under sudo on Linux"]
fn clean_restart_is_not_tainted() {
    // WO-328@v2: run this scenario only inside the bounded private namespaces.
    isolate!(clean_restart_is_not_tainted);
    // AC4: a clean shutdown then a restart with unchanged identity is NOT tainted.
    let dir = scratch("clean");
    // WO-328@v2: mark a fresh tmpfs while retaining shared state on the unmarked workspace.
    let secret = protected_fs("protected").join("secret.env");
    let state = dir.join("state.toml");
    fs::write(&secret, "SECRET=1\n").unwrap();

    let first = run_gate(&secret, &state, &["true"]);
    assert!(
        !first.contains(TAINT_MARK),
        "first run must not be tainted; stderr:\n{first}"
    );
    let second = run_gate(&secret, &state, &["true"]);
    assert!(
        !second.contains(TAINT_MARK),
        "clean restart must not be tainted; stderr:\n{second}"
    );
}

// WO-13@v1: an unclean restart taints the next run until the operator resets it.
// WO-328@v2: check both observed taint and reset of a directly abandoned record.
#[test]
#[ignore = "needs root (fanotify); run under sudo on Linux"]
fn unclean_restart_taints_then_reset_clears() {
    // WO-328@v2: run this scenario only inside the bounded private namespaces.
    isolate!(unclean_restart_taints_then_reset_clears);
    // AC1 + reset: a hard-killed supervisor leaves no clean marker, so the next
    // run is tainted; `bulwark reset` clears it and the following run is clean.
    let dir = scratch("unclean");
    // WO-328@v2: mark a fresh tmpfs while retaining shared state on the unmarked workspace.
    let secret = protected_fs("protected").join("secret.env");
    let state = dir.join("state.toml");
    fs::write(&secret, "SECRET=1\n").unwrap();

    // WO-328@v2: kill only after the worker has confirmed startup.
    // WO-178@v1: the SIGKILLed gate never removes its own cgroup scope.
    kill_started_gate(&secret, &state, &dir.join("ready"));

    // Run 2: detects the unclean restart.
    let tainted = run_gate(&secret, &state, &["true"]);
    assert!(
        tainted.contains(TAINT_MARK) && tainted.contains("unclean restart"),
        "run after SIGKILL must be tainted as unclean restart; stderr:\n{tainted}"
    );

    // Operator acknowledges.
    let reset = Command::new(bin())
        .args(["reset", "--state"])
        .arg(&state)
        .output()
        .expect("spawn reset");
    let reset_out = String::from_utf8_lossy(&reset.stdout);
    assert!(
        reset_out.contains("taint cleared"),
        "reset should report cleared; stdout:\n{reset_out}"
    );

    // Run 3: clean again.
    let after = run_gate(&secret, &state, &["true"]);
    assert!(
        !after.contains(TAINT_MARK),
        "after reset the run must be clean; stderr:\n{after}"
    );

    // WO-328@v2: reset can also remove an abandoned record before any run observes it.
    kill_started_gate(&secret, &state, &dir.join("ready-before-reset"));
    // WO-328@v2: use the real reset command without an intervening start to reap the record.
    let reset = Command::new(bin())
        .args(["reset", "--state"])
        .arg(&state)
        .output()
        .unwrap();
    assert!(reset.status.success(), "{reset:?}");
    assert_eq!(
        fs::read_dir(state.with_extension("toml.runs"))
            .unwrap()
            .count(),
        0
    );
    assert!(!run_gate(&secret, &state, &["true"]).contains(TAINT_MARK));
}

// WO-13@v1: a protected path that resolves to a different inode taints as object drift.
#[test]
#[ignore = "needs root (fanotify); run under sudo on Linux"]
fn object_identity_drift_taints() {
    // WO-328@v2: run this scenario only inside the bounded private namespaces.
    isolate!(object_identity_drift_taints);
    // AC2: a protected path that resolves to a different inode between runs is
    // tainted as object-identity drift.
    let dir = scratch("drift");
    // WO-328@v2: mark a fresh tmpfs while retaining shared state on the unmarked workspace.
    let secret = protected_fs("protected").join("secret.env");
    let state = dir.join("state.toml");
    fs::write(&secret, "SECRET=1\n").unwrap();

    // Run 1: clean, records the original inode.
    let first = run_gate(&secret, &state, &["true"]);
    assert!(
        !first.contains(TAINT_MARK),
        "first run clean; stderr:\n{first}"
    );

    // Swap the file for a brand-new inode at the same path. The replacement is
    // created BEFORE the original is gone and renamed over it, so its inode is
    // guaranteed to differ: delete-then-create lets ext4 hand back the freed
    // inode number, which (dev, ino) cannot tell apart.
    let old_ino = fs::metadata(&secret).unwrap().ino();
    // WO-328@v2: create the replacement on the same isolated filesystem for rename.
    let replacement = secret.with_file_name("secret.env.new");
    fs::write(&replacement, "SECRET=2\n").unwrap();
    fs::rename(&replacement, &secret).unwrap();
    let new_ino = fs::metadata(&secret).unwrap().ino();
    assert_ne!(old_ino, new_ino, "the swap must produce a different inode");

    // Run 2: the path now resolves to a different inode -> drift.
    let drifted = run_gate(&secret, &state, &["true"]);
    assert!(
        drifted.contains(TAINT_MARK) && drifted.contains("drift"),
        "inode swap must taint as object drift; stderr:\n{drifted}"
    );
}

// WO-341@v1: a run on another file must not make Bulwark forget an earlier one.
#[test]
#[ignore = "needs root (fanotify); run under sudo on Linux"]
fn replaced_file_taints_after_a_run_on_another_file() {
    // WO-341@v1: run this scenario only inside the bounded private namespaces.
    isolate!(replaced_file_taints_after_a_run_on_another_file);
    let dir = scratch("remembered");
    // WO-341@v1: both protected files live on the private tmpfs, never the root filesystem.
    let protected = protected_fs("protected");
    let x = protected.join("x.env");
    let y = protected.join("y.env");
    let state = dir.join("state.toml");
    fs::write(&x, "X=1\n").unwrap();
    fs::write(&y, "Y=1\n").unwrap();

    // WO-341@v1: one run protects x, the next one only y.
    for secret in [&x, &y] {
        let stderr = run_gate(secret, &state, &["true"]);
        assert!(!stderr.contains(TAINT_MARK), "stderr:\n{stderr}");
    }

    // WO-341@v1: rename a new file over x, so its inode is certain to differ.
    let replacement = x.with_file_name("x.env.new");
    fs::write(&replacement, "X=2\n").unwrap();
    fs::rename(&replacement, &x).unwrap();

    let drifted = run_gate(&x, &state, &["true"]);
    assert!(
        drifted.contains(TAINT_MARK) && drifted.contains("object-identity drift"),
        "a replaced file must taint after a run on another file; stderr:\n{drifted}"
    );
}

// WO-341@v1: the unit tests use a tiny limit, so only the real binary shows the shipped one.
#[test]
#[ignore = "needs root (fanotify); run under sudo on Linux"]
fn full_remembered_list_is_announced_without_taint() {
    // WO-341@v1: run this scenario only inside the bounded private namespaces.
    isolate!(full_remembered_list_is_announced_without_taint);
    let dir = scratch("limit");
    // WO-341@v1: the gated file lives on the private tmpfs, never the root filesystem.
    let secret = protected_fs("protected").join("secret.env");
    fs::write(&secret, "SECRET=1\n").unwrap();

    // WO-341@v1: a fresh state file per run, so none inherits what another remembered.
    let timed_run = |remembered: usize| {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let state = dir.join(format!("state-{remembered}.toml"));
        // WO-341@v1: absent paths in the private workspace fill the list without real files.
        let objects = (0..remembered)
            .map(|n| format!("{{ path = \"/dev/shm/gone/{n}\", dev = 1, ino = 1 }},\n"))
            .collect::<Vec<_>>()
            .concat();
        let body = format!(
            "generation = 1\nclean_shutdown = true\nliveness = \"records\"\n\
             objects = [\n{objects}]\n"
        );
        // WO-341@v1: the gate keeps its state private, so this file is created 0600 as well.
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&state)
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        let started = Instant::now();
        let stderr = run_gate(&secret, &state, &["true"]);
        let took_ms = started.elapsed().as_millis();
        assert!(
            !stderr.contains(TAINT_MARK),
            "{remembered} remembered paths must not taint; stderr:\n{stderr}"
        );
        (stderr, took_ms)
    };

    // WO-341@v1: print what a long list costs at start; no bound would hold on every machine.
    let (_, empty_ms) = timed_run(0);
    let (full, full_ms) = timed_run(65536);
    let (one_below, one_below_ms) = timed_run(65535);
    eprintln!("start timing: empty={empty_ms}ms full={full_ms}ms one_below={one_below_ms}ms");

    // WO-341@v1: the new path does not fit a full list; a lost notice or another limit fails here.
    assert_eq!(full.matches("not remembered").count(), 1, "stderr:\n{full}");
    assert!(
        full.contains(" 1 protected path(s) not remembered (limit 65536)"),
        "the notice must name the count and the limit; stderr:\n{full}"
    );
    // WO-341@v1: one path fewer leaves room for the new one, so there is nothing to announce.
    assert!(
        !one_below.contains("not remembered"),
        "a path that still fits must not be announced; stderr:\n{one_below}"
    );
}

// WO-13@v1: a taint writes an audit receipt with source "integrity".
// WO-328@v2: reach worker readiness before deliberately abandoning the record.
#[test]
#[ignore = "needs root (fanotify); run under sudo on Linux"]
fn taint_receipt_is_recorded() {
    // WO-328@v2: run this scenario only inside the bounded private namespaces.
    isolate!(taint_receipt_is_recorded);
    // AC3: the taint emits an audit receipt with source "integrity".
    let dir = scratch("receipt");
    // WO-328@v2: mark a fresh tmpfs while retaining shared state on the unmarked workspace.
    let secret = protected_fs("protected").join("secret.env");
    let state = dir.join("state.toml");
    let receipts = dir.join("r.jsonl");
    fs::write(&secret, "SECRET=1\n").unwrap();

    // WO-328@v2: wait for the worker before forcing an unclean restart.
    // WO-178@v1: the SIGKILLed gate never removes its own cgroup scope.
    kill_started_gate(&secret, &state, &dir.join("ready"));

    // Next run writes a taint receipt to the receipts file.
    // WO-328@v2: preflight the receipt-producing launch as well as the killed one.
    assert_protected(&secret);
    Command::new(bin())
        .args([
            "run",
            "--allow-user-writable-engine",
            "--allow-root",
            "--protect",
        ])
        .arg(&secret)
        .arg("--state")
        .arg(&state)
        .arg("--receipts")
        .arg(&receipts)
        .arg("--")
        .args(["true"])
        .output()
        .expect("spawn gate");

    let body = fs::read_to_string(&receipts).unwrap_or_default();
    assert!(
        body.contains("\"source\":\"integrity\""),
        "receipts must contain an integrity taint record; got:\n{body}"
    );
}

// WO-117: an agent inside the gated tree rewrites the policy file; the next
// launch of that same policy must report PolicyChanged, and `bulwark reset`
// must clear it. Every invocation must succeed, so a gate that never started
// cannot satisfy a "not tainted" check by printing nothing.
#[test]
#[ignore = "needs root (fanotify); run under sudo on Linux"]
fn in_tree_policy_rewrite_taints_next_run() {
    // WO-328@v2: run this scenario only inside the bounded private namespaces.
    isolate!(in_tree_policy_rewrite_taints_next_run);
    let dir = scratch("policy");
    // WO-328@v2: mark a fresh tmpfs while retaining shared state on the unmarked workspace.
    let secret = protected_fs("protected").join("secret.env");
    let state = dir.join("state.toml");
    // WO-328@v2: keep the in-tree policy beside its protected object.
    let policy = secret.with_file_name("Bulwark.toml");
    fs::write(&secret, "SECRET=1\n").unwrap();

    // WO-117: seed a policy that protects only this test's secret. Seeding it
    // with `bulwark deny` would copy in the whole default profile, whose home
    // paths (~/.ssh, ...) need not be markable on the host running the test.
    fs::write(
        &policy,
        format!("[protected]\nprompt = [\"{}\"]\n", secret.display()),
    )
    .unwrap();

    // WO-117: run the gate under the policy file and require a successful exit;
    // the gate exits with the child's status and every child here succeeds.
    let run_policy = |cmd: &[&str]| -> String {
        // WO-328@v2: revalidate the rewritten policy before starting the next gate.
        assert_policy_protected(&policy);
        let out = Command::new(bin())
            .args([
                "run",
                "--allow-user-writable-engine",
                "--allow-root",
                "--policy",
            ])
            .arg(&policy)
            .arg("--state")
            .arg(&state)
            .arg("--")
            .args(cmd)
            .output()
            .expect("spawn gate");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            out.status.success(),
            "gate run {cmd:?} failed ({}); stderr:\n{stderr}",
            out.status
        );
        stderr
    };

    let first = run_policy(&["true"]);
    assert!(
        !first.contains(TAINT_MARK),
        "first run must be clean; stderr:\n{first}"
    );

    // The supervised child rewrites the policy it is running under.
    let mutate = format!(
        "{} allow '/tmp/wo117-agent-chosen/**' --policy {}",
        bin().display(),
        policy.display()
    );
    let second = run_policy(&["bash", "-c", &mutate]);
    assert!(
        !second.contains(TAINT_MARK),
        "the rewriting run loaded the old policy and must be clean; stderr:\n{second}"
    );
    let rewritten = fs::read_to_string(&policy).expect("Bulwark.toml missing after rewrite");
    assert!(
        rewritten.contains("wo117-agent-chosen"),
        "the in-tree rewrite did not land; policy:\n{rewritten}"
    );

    let third = run_policy(&["true"]);
    assert!(
        third.contains(TAINT_MARK) && third.contains("policy changed"),
        "the rewritten policy must taint as PolicyChanged; stderr:\n{third}"
    );

    let reset = Command::new(bin())
        .args(["reset", "--state"])
        .arg(&state)
        .output()
        .expect("spawn reset");
    let reset_out = String::from_utf8_lossy(&reset.stdout);
    assert!(
        reset.status.success() && reset_out.contains("taint cleared"),
        "reset must succeed and report cleared ({}); stdout:\n{reset_out}",
        reset.status
    );

    let fourth = run_policy(&["true"]);
    assert!(
        !fourth.contains(TAINT_MARK),
        "after reset the run must be clean; stderr:\n{fourth}"
    );
}

// WO-130@v1: the swap (dev, ino) cannot see. Deleting the protected file and
// creating a new one at the same path routinely gets the freed inode number
// back on ext4, so the record looked unchanged and no drift was reported (the
// first CI run of this suite failed exactly so). The inode generation now
// tells the two apart. The precondition is asserted, not assumed: the
// recreated file must carry the OLD inode number, otherwise the test would
// pass on the number alone. Needs an ext4-style filesystem under the scratch
// directory: tmpfs never reuses a number and reports no generation, so on a
// host whose temp dir is tmpfs point TMPDIR at a disk filesystem.
// WO-328@v2: require generation support on isolated tmpfs before starting either run.
// WO-328@v2: supply inode generations from a private ext4 image within the watchdog namespace.
#[test]
#[ignore = "needs root (fanotify); run under sudo on Linux"]
fn object_identity_drift_after_delete_and_recreate_reusing_the_inode() {
    // WO-328@v2: run this scenario only inside the bounded private namespaces.
    isolate!(object_identity_drift_after_delete_and_recreate_reusing_the_inode);
    let dir = scratch("reuse");
    // WO-328@v2: mark a fresh tmpfs while retaining shared state on the unmarked workspace.
    // WO-328@v2: put only the protected object on ext4 so the same inode can be reused.
    let secret = protected_ext4(&dir).join("secret.env");
    let state = dir.join("state.toml");
    fs::write(&secret, "SECRET=1\n").unwrap();

    // WO-328@v2: require inode generations before launch because a disk-backed mark is unsafe.
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // WO-328@v2: probe the same generation ioctl used by the gate on supported Linux targets.
        const FS_IOC_GETVERSION: libc::c_ulong = 0x8008_7601;
        // WO-328@v2: read the actual isolated fixture's inode generation.
        let file = fs::File::open(&secret).unwrap();
        // WO-328@v2: provide the ioctl with a writable generation value.
        let mut generation: libc::c_long = 0;
        assert_eq!(
            unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETVERSION as _, &mut generation) },
            0,
            // WO-328@v2: fail before gate startup if the private ext4 image lacks generations.
            "the same-inode drift scenario requires inode generations on private ext4"
        );
    }

    let first = run_gate(&secret, &state, &["true"]);
    assert!(
        !first.contains(TAINT_MARK),
        "first run clean; stderr:\n{first}"
    );

    // Delete and recreate until the filesystem hands the number back (ext4 does
    // so on the first try as a rule; a few retries cover a concurrent allocation).
    let old_ino = fs::metadata(&secret).unwrap().ino();
    let mut new_ino = 0;
    for _ in 0..50 {
        fs::remove_file(&secret).unwrap();
        fs::write(&secret, "SECRET=2\n").unwrap();
        new_ino = fs::metadata(&secret).unwrap().ino();
        if new_ino == old_ino {
            break;
        }
    }
    // WO-328@v2: report the precondition without directing the test to a disk-backed mark.
    assert_eq!(
        old_ino, new_ino,
        "precondition: the recreated file must reuse the inode number; this filesystem \
         did not in 50 attempts"
    );

    // Same path, same device, same inode number: only the generation moved.
    let drifted = run_gate(&secret, &state, &["true"]);
    assert!(
        drifted.contains(TAINT_MARK) && drifted.contains("drift"),
        "a delete-and-recreate that reuses the inode number must taint as object drift; \
         stderr:\n{drifted}"
    );
    assert!(
        drifted.contains(&format!(":{old_ino}:")),
        "the drift line must show the unchanged inode number with its generations; \
         stderr:\n{drifted}"
    );
}

// WO-328@v2: exercise the real supervisor while the workers are held at known points.
mod liveness {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
    use std::process::{Child, ExitStatus, Output};

    // WO-328@v2: keep related runs on one state file and remove their fixtures on exit.
    struct Fixture {
        // WO-328@v2: own all synchronization files and state sidecars until test cleanup.
        dir: PathBuf,
        // WO-328@v2: share one state path across the scenario’s supervisors.
        state: PathBuf,
        // WO-328@v2: provide a stable default protected path for liveness runs.
        secret: PathBuf,
    }

    // WO-328@v2: centralize command setup so live and completed runs use the same gate.
    impl Fixture {
        // WO-328@v2: isolate state and protected objects from other tests.
        fn new(tag: &str) -> Self {
            // WO-328@v2: isolate each scenario from stale records and parallel tests.
            let dir = scratch(tag);
            // WO-328@v2: exercise the regular state path and its adjacent lock and records directory.
            let state = dir.join("state.toml");
            // WO-328@v2: seed one inode before either of the overlapping runs starts.
            let secret = protected_fs("protected").join("secret");
            fs::write(&secret, "first inode").unwrap();
            Self { dir, state, secret }
        }

        // WO-328@v2: select the shared state and either a policy or an explicit protect path.
        fn gate(&self, policy: Option<&Path>) -> Command {
            // WO-328@v2: drive the compiled binary through the regular CLI.
            let mut command = Command::new(bin());
            command.args(["run", "--allow-user-writable-engine", "--allow-root"]);
            // WO-328@v2: validate each path the gate will mark before returning the command.
            match policy {
                Some(policy) => {
                    assert_policy_protected(policy);
                    command.arg("--policy").arg(policy);
                }
                None => {
                    assert_protected(&self.secret);
                    command.arg("--protect").arg(&self.secret);
                }
            }
            command.arg("--state").arg(&self.state);
            command
        }

        // WO-328@v2: require actual successful supervision for each taint assertion.
        fn run(&self, policy: Option<&Path>) -> String {
            checked(self.gate(policy).args(["--", "true"]).output().unwrap())
        }

        // WO-328@v2: read the persisted values to detect stale shutdown writes.
        fn state(&self) -> toml::Value {
            fs::read_to_string(&self.state).unwrap().parse().unwrap()
        }

        // WO-328@v2: acknowledge the shared state through the normal CLI.
        fn reset(&self) {
            // WO-328@v2: perform acknowledgement as a separate process while the gate may still be active.
            let out = Command::new(bin())
                .args(["reset", "--state"])
                .arg(&self.state)
                .output()
                .unwrap();
            // WO-328@v2: retain the acknowledgement message after checking the command status.
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            checked(out);
            assert!(stdout.contains("taint cleared"), "{stdout}");
        }
    }

    // WO-328@v2: delete sidecars and synchronization files after the children are reaped.
    impl Drop for Fixture {
        // WO-328@v2: clean fixtures even when a regression assertion panics.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    // WO-328@v2: surface startup errors even in tests that only inspect stderr.
    fn checked(output: Output) -> String {
        // WO-328@v2: report the CLI diagnostics when supervision unexpectedly refuses the run.
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{}: {stderr}", output.status);
        stderr
    }

    // WO-328@v2: keep assertions for clean runs consistent across the overlap cases.
    fn clean(stderr: &str) {
        assert!(!stderr.contains(TAINT_MARK), "{stderr}");
    }

    // WO-328@v2: ensure the lock timeout test cannot itself hang on a blocking regression.
    fn wait_for_exit(gate: &mut Child) -> ExitStatus {
        wait_for("gate exit", || gate.try_wait().unwrap())
    }

    // WO-328@v2: hold worker execution until the test explicitly releases the gate.
    struct LiveRun {
        // WO-328@v2: reap the supervisor and any abandoned cgroup after the test.
        gate: common::HardKillScopeGuard,
        // WO-328@v2: signal the worker to exit normally without a timing assumption.
        release: PathBuf,
        // WO-328@v2: inspect output without waiting for a forked watcher to close its copy.
        stderr: PathBuf,
    }

    // WO-328@v2: synchronize through worker files and retain stderr after hard kills.
    impl LiveRun {
        // WO-328@v2: the ready file proves startup, watcher fork and worker exec completed.
        fn start(fixture: &Fixture, tag: &str, mut command: Command) -> Self {
            // WO-328@v2: key readiness to this worker’s own file.
            let ready = fixture.dir.join(format!("{tag}.ready"));
            // WO-328@v2: allow the test to end this run independently of its peers.
            let release = fixture.dir.join(format!("{tag}.release"));
            // WO-328@v2: capture each gate’s startup verdict independently.
            let stderr = fixture.dir.join(format!("{tag}.stderr"));
            // WO-328@v2: ensure a failed readiness assertion still reaps the test gate.
            let gate = common::HardKillScopeGuard::new(
                command
                    .args([
                        "--",
                        "sh",
                        "-c",
                        "touch \"$1\"; while [ ! -e \"$2\" ]; do sleep 0.02; done",
                        "sh",
                    ])
                    .args([&ready, &release])
                    .stderr(fs::File::create(&stderr).unwrap())
                    .spawn()
                    .unwrap(),
            );
            // WO-328@v2: take cleanup ownership before checking worker readiness.
            let mut run = Self {
                gate,
                release,
                stderr,
            };
            wait_for("worker readiness", || {
                assert!(run.gate.try_wait().unwrap().is_none(), "{}", run.stderr());
                ready.exists().then_some(())
            });
            run
        }

        // WO-328@v2: inspect startup taint even after killing the gate.
        fn stderr(&self) -> String {
            fs::read_to_string(&self.stderr).unwrap()
        }

        // WO-328@v2: force departure through the ordinary end-of-run path.
        fn finish(mut self) -> String {
            fs::write(&self.release, "").unwrap();
            // WO-328@v2: wait for the state update as well as for the worker’s exit.
            let status = wait_for_exit(&mut self.gate);
            // WO-328@v2: preserve the gate’s warning output for assertions after exit.
            let stderr = self.stderr();
            assert!(status.success(), "{status}: {stderr}");
            stderr
        }

        // WO-328@v2: abandon the run record without executing normal cleanup.
        fn kill(&mut self) {
            self.gate.kill().unwrap();
            assert!(!self.gate.wait().unwrap().success());
        }
    }

    // WO-328@v2: overlapping healthy runs and their next restart all stay clean.
    #[test]
    #[ignore = "needs root (fanotify); run under sudo on Linux"]
    fn overlapping_runs_stay_clean() {
        // WO-328@v2: run this scenario only inside the bounded private namespaces.
        isolate!(overlapping_runs_stay_clean);
        // WO-328@v2: give all three healthy runs one shared baseline.
        let fixture = Fixture::new("overlap");
        // WO-328@v2: keep the first supervisor alive while its peer starts.
        let a = LiveRun::start(&fixture, "a", fixture.gate(None));
        // WO-328@v2: confirm the second startup finishes while the first still owns its record.
        let b = LiveRun::start(&fixture, "b", fixture.gate(None));
        clean(&a.stderr());
        clean(&b.stderr());
        clean(&a.finish());
        clean(&b.finish());
        clean(&fixture.run(None));
    }

    // WO-328@v2: distinguish an abandoned record from a second run still holding its lock.
    #[test]
    #[ignore = "needs root (fanotify); run under sudo on Linux"]
    fn killed_overlapping_run_taints_next_start() {
        // WO-328@v2: run this scenario only inside the bounded private namespaces.
        isolate!(killed_overlapping_run_taints_next_start);
        // WO-328@v2: distinguish a departed peer from a still-live run on the same state.
        let fixture = Fixture::new("killed-overlap");
        // WO-328@v2: keep a healthy supervisor alive while the second one dies.
        let a = LiveRun::start(&fixture, "a", fixture.gate(None));
        // WO-328@v2: check the second startup before killing the supervisor.
        let mut b = LiveRun::start(&fixture, "b", fixture.gate(None));
        clean(&b.stderr());
        b.kill();
        // WO-328@v2: check crash detection while the first record remains locked.
        let stderr = fixture.run(None);
        assert!(
            stderr.contains(TAINT_MARK) && stderr.contains("unclean restart"),
            "{stderr}"
        );
        a.finish();
    }

    // WO-328@v2: a stale end must preserve the newer taint, generation and object baseline.
    #[test]
    #[ignore = "needs root (fanotify); run under sudo on Linux"]
    fn drift_and_generation_survive_older_run_ending() {
        // WO-328@v2: run this scenario only inside the bounded private namespaces.
        isolate!(drift_and_generation_survive_older_run_ending);
        // WO-328@v2: begin with the inode later replaced while the owner remains active.
        let fixture = Fixture::new("overlapping-drift");
        // WO-328@v2: retain an older supervisor across the object replacement and newer run.
        let a = LiveRun::start(&fixture, "a", fixture.gate(None));
        // WO-328@v2: allocate the new inode before replacing the protected path.
        let replacement = fixture.secret.with_file_name("replacement");
        fs::write(&replacement, "new inode").unwrap();
        fs::rename(replacement, &fixture.secret).unwrap();
        // WO-328@v2: trigger drift in a new generation while the older run is held.
        let stderr = fixture.run(None);
        // WO-328@v2: capture the new generation, object identities and taint before the older exit.
        let before = fixture.state();
        assert!(stderr.contains(TAINT_MARK), "{stderr}");
        assert_eq!(before["generation"].as_integer(), Some(2));
        assert!(before.get("tainted").is_some());
        a.finish();
        // WO-328@v2: read the final persisted state after the older supervisor exits.
        let after = fixture.state();
        // WO-328@v2: report both the taint and generation if a stale state is written.
        assert_eq!(
            (after.get("tainted"), after.get("generation")),
            (before.get("tainted"), before.get("generation")),
            "{after}"
        );
        assert_eq!(after["objects"], before["objects"], "{after}");
        assert!(stderr.contains("object-identity drift"), "{stderr}");
    }

    // WO-328@v2: hold a specific watcher alive across a supervisor hard kill.
    #[cfg(target_os = "linux")]
    struct StoppedWatcher(std::os::fd::OwnedFd);

    // WO-328@v2: signal the identified watcher through a pinned process descriptor.
    #[cfg(target_os = "linux")]
    impl StoppedWatcher {
        // WO-328@v2: resume even during unwinding so the watcher can reap its cgroup.
        fn signal(&self, signal: libc::c_int) -> std::io::Result<()> {
            // WO-328@v2: address only the pinned watcher when stopping or resuming it.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.0.as_raw_fd(),
                    signal,
                    0usize,
                    0u32,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }

        // WO-328@v2: confirm the actual forked watcher has stopped before killing its parent.
        fn for_gate(gate: u32) -> Self {
            use std::os::fd::FromRawFd;

            // WO-328@v2: enumerate the supervisor’s direct children after worker exec.
            let children =
                fs::read_to_string(format!("/proc/{gate}/task/{gate}/children")).unwrap();
            // WO-328@v2: identify the watcher among the supervisor’s children.
            let pid = children
                .split_whitespace()
                .find(|pid| {
                    fs::read_to_string(format!("/proc/{pid}/comm"))
                        .is_ok_and(|name| name.trim() == "bulwark")
                })
                .expect("crash watcher must exist once the worker is ready");
            // WO-328@v2: pin the watcher before sending signals to it.
            let raw =
                unsafe { libc::syscall(libc::SYS_pidfd_open, pid.parse::<i32>().unwrap(), 0u32) };
            assert!(raw >= 0, "{}", std::io::Error::last_os_error());
            // WO-328@v2: install the resume guard before stopping the watcher.
            let watcher = Self(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as i32) });
            watcher.signal(libc::SIGSTOP).unwrap();
            wait_for("watcher stop", || {
                fs::read_to_string(format!("/proc/{pid}/status"))
                    .unwrap()
                    .lines()
                    .any(|line| line.starts_with("State:") && line.contains("(stopped)"))
                    .then_some(())
            });
            watcher
        }
    }

    // WO-328@v2: always release the watcher before the cgroup cleanup guard runs.
    #[cfg(target_os = "linux")]
    impl Drop for StoppedWatcher {
        // WO-328@v2: let the orphan resume its reaping work.
        fn drop(&mut self) {
            let _ = self.signal(libc::SIGCONT);
        }
    }

    // WO-328@v2: a forked watcher cannot keep a dead gate's record locked.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root (fanotify); run under sudo on Linux"]
    fn dead_gate_taints_while_watcher_is_alive() {
        // WO-328@v2: run this scenario only inside the bounded private namespaces.
        isolate!(dead_gate_taints_while_watcher_is_alive);
        // WO-328@v2: keep shared state outside the killed gate’s isolated fanotify filesystem.
        let fixture = Fixture::new("dead-with-watcher");
        // WO-328@v2: isolate the stopped watcher's fanotify marks from the VM and the next run.
        let marked = protected_fs("watcher-protected");
        // WO-328@v2: place only the killed run's protected file on the isolated filesystem.
        let secret = marked.join("secret");
        fs::write(&secret, "protected during the killed run").unwrap();
        // WO-328@v2: check the stopped watcher will hold a mark only on its separate tmpfs.
        assert_protected(&secret);
        // WO-328@v2: keep shared state outside the isolated mark so a second run can inspect it.
        let mut command = Command::new(bin());
        command
            .args([
                "run",
                "--allow-user-writable-engine",
                "--allow-root",
                "--protect",
            ])
            .arg(secret)
            .arg("--state")
            .arg(&fixture.state);
        command.env("BULWARK_TEST_KILL_WRITE_FAIL", "1");
        // WO-328@v2: wait for supervision to begin before identifying the forked watcher.
        let mut run = LiveRun::start(&fixture, "a", command);
        // WO-328@v2: hold the watcher across the hard kill and the next start.
        let watcher = StoppedWatcher::for_gate(run.gate.id());
        run.kill();
        // WO-328@v2: run the next supervisor before releasing the stopped watcher.
        let stderr = fixture.run(None);
        assert!(
            stderr.contains(TAINT_MARK) && stderr.contains("unclean restart"),
            "{stderr}"
        );
        drop(watcher);
    }

    // WO-328@v2: an old unclean marker is consumed once when the file is upgraded.
    #[test]
    #[ignore = "needs root (fanotify); run under sudo on Linux"]
    fn legacy_unclean_marker_migrates_once() {
        // WO-328@v2: run this scenario only inside the bounded private namespaces.
        isolate!(legacy_unclean_marker_migrates_once);
        // WO-328@v2: seed an old state file without a run ledger.
        let fixture = Fixture::new("legacy");
        fs::write(
            &fixture.state,
            "generation = 4\nclean_shutdown = false\nobjects = []\n",
        )
        .unwrap();
        // WO-328@v2: observe the original legacy marker at the first upgraded start.
        let stderr = fixture.run(None);
        assert!(
            stderr.contains(TAINT_MARK) && stderr.contains("unclean restart"),
            "{stderr}"
        );
        assert_eq!(fixture.state()["liveness"].as_str(), Some("records"));
        // WO-328@v2: confirm later starts report the sticky taint rather than the old marker.
        let stderr = fixture.run(None);
        assert!(
            stderr.contains(TAINT_MARK) && stderr.contains("prior taint"),
            "{stderr}"
        );
        fixture.reset();
        clean(&fixture.run(None));
    }

    // WO-328@v2: finish in reverse start order and require both policy baselines to survive.
    #[test]
    #[ignore = "needs root (fanotify); run under sudo on Linux"]
    fn overlapping_policies_keep_both_baselines() {
        // WO-328@v2: run this scenario only inside the bounded private namespaces.
        isolate!(overlapping_policies_keep_both_baselines);
        // WO-328@v2: share state across two distinct policies and protected paths.
        let fixture = Fixture::new("overlapping-policies");
        // WO-328@v2: give the second policy an independent protected inode.
        let other = fixture.secret.with_file_name("other-secret");
        fs::write(&other, "other file").unwrap();
        // WO-328@v2: give the first policy a stable key.
        let first = fixture.dir.join("first.toml");
        // WO-328@v2: give the second policy a different key in the same state.
        let second = fixture.dir.join("second.toml");
        for (policy, file) in [(&first, &fixture.secret), (&second, &other)] {
            fs::write(
                policy,
                format!("[protected]\nprompt = [\"{}\"]\n", file.display()),
            )
            .unwrap();
        }
        // WO-328@v2: record the first baseline before the second start.
        let a = LiveRun::start(&fixture, "a", fixture.gate(Some(&first)));
        // WO-328@v2: record the newer baseline while the first gate is still live.
        let b = LiveRun::start(&fixture, "b", fixture.gate(Some(&second)));
        clean(&b.finish());
        clean(&a.finish());
        assert_eq!(fixture.state()["policies"].as_array().unwrap().len(), 2);
        clean(&fixture.run(Some(&first)));
        clean(&fixture.run(Some(&second)));
    }

    // WO-328@v2: preserve live records across acknowledgement and prevent stale taint resurrection.
    #[test]
    #[ignore = "needs root (fanotify); run under sudo on Linux"]
    fn reset_during_live_run_stays_cleared() {
        // WO-328@v2: run this scenario only inside the bounded private namespaces.
        isolate!(reset_during_live_run_stays_cleared);
        // WO-328@v2: seed a sticky taint for the still-running gate to observe.
        let fixture = Fixture::new("live-reset");
        fs::write(
            &fixture.state,
            "generation = 4\nclean_shutdown = false\nobjects = []\n",
        )
        .unwrap();
        // WO-328@v2: make the supervisor remember taint before acknowledging it in another process.
        let a = LiveRun::start(&fixture, "a", fixture.gate(None));
        assert!(a.stderr().contains(TAINT_MARK));
        fixture.reset();
        assert_eq!(
            fs::read_dir(fixture.state.with_extension("toml.runs"))
                .unwrap()
                .count(),
            1
        );
        assert_eq!(fixture.state()["clean_shutdown"].as_bool(), Some(false));
        clean(&fixture.run(None));
        a.finish();
        clean(&fixture.run(None));
    }

    // WO-328@v2: contention is bounded at both start and finish, with a named warning on finish.
    #[test]
    #[ignore = "needs root (fanotify); run under sudo on Linux"]
    fn held_state_lock_times_out() {
        // WO-328@v2: run this scenario only inside the bounded private namespaces.
        isolate!(held_state_lock_times_out);
        // WO-328@v2: hold contention on the same lock used at start and shutdown.
        let fixture = Fixture::new("lock-timeout");
        // WO-328@v2: start the run before taking the state lock so only its shutdown is blocked.
        let a = LiveRun::start(&fixture, "a", fixture.gate(None));
        // WO-328@v2: contend on the stable sidecar rather than the replaced state inode.
        let path = fixture.state.with_extension("toml.lock");
        // WO-328@v2: use a separate open file description to hold an exclusive test lock.
        let lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        // WO-328@v2: capture the start refusal without waiting on a stderr pipe.
        let error = fixture.dir.join("blocked.stderr");
        // WO-328@v2: measure refusal against the three-second bound with process-launch headroom.
        let start = Instant::now();
        // WO-328@v2: reap the refused run even if the state lock wait regresses.
        let mut blocked = common::HardKillScopeGuard::new(
            fixture
                .gate(None)
                .args(["--", "true"])
                .stderr(fs::File::create(&error).unwrap())
                .spawn()
                .unwrap(),
        );
        assert!(!wait_for_exit(&mut blocked).success());
        assert!(start.elapsed() < Duration::from_secs(6));
        // WO-328@v2: verify that the refusal reports the blocked lock path.
        let stderr = fs::read_to_string(error).unwrap();
        assert!(
            stderr.contains("timed out") && stderr.contains(path.to_str().unwrap()),
            "{stderr}"
        );
        // WO-328@v2: keep contention in place until the existing gate finishes.
        let stderr = a.finish();
        assert!(
            stderr.contains("warn:")
                && stderr.contains("timed out")
                && stderr.contains(path.to_str().unwrap()),
            "{stderr}"
        );
        drop(lock);
        // WO-328@v2: verify the shutdown timeout left an abandoned record.
        let stderr = fixture.run(None);
        assert!(
            stderr.contains(TAINT_MARK) && stderr.contains("unclean restart"),
            "{stderr}"
        );
    }

    // WO-328@v2: refuse a symlinked lock and taint an unreadable or untrusted run ledger.
    #[test]
    #[ignore = "needs root (fanotify); run under sudo on Linux"]
    fn symlinked_lock_and_run_record_are_never_followed() {
        // WO-328@v2: run this scenario only inside the bounded private namespaces.
        isolate!(symlinked_lock_and_run_record_are_never_followed);
        // WO-328@v2: introduce untrusted entries without touching a real state directory.
        let fixture = Fixture::new("symlinks");
        // WO-328@v2: use a regular owner-only target to detect accidental symlink following.
        let target = fixture.dir.join("target");
        fs::write(&target, "unchanged").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        // WO-328@v2: place the symlink exactly where state acquisition opens its lock.
        let lock = fixture.state.with_extension("toml.lock");
        symlink(&target, &lock).unwrap();
        // WO-328@v2: require lock acquisition to refuse before persisting a run.
        let out = fixture.gate(None).args(["--", "true"]).output().unwrap();
        assert!(!out.status.success());
        // WO-328@v2: require the lock path to appear in the refusal.
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(lock.to_str().unwrap()), "{stderr}");
        assert!(!fixture.state.exists());
        fs::remove_file(lock).unwrap();

        clean(&fixture.run(None));
        // WO-328@v2: insert an untrusted record into the real ledger.
        let record = fixture.state.with_extension("toml.runs").join("symlink");
        symlink(&target, &record).unwrap();
        // WO-328@v2: verify an invalid record causes taint even with a valid state lock.
        let stderr = fixture.run(None);
        assert!(
            stderr.contains(TAINT_MARK) && stderr.contains("symlink"),
            "{stderr}"
        );
        assert!(fs::symlink_metadata(&record).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(target).unwrap(), "unchanged");
        // WO-328@v2: clear the prior record taint before testing the directory independently.
        fs::remove_file(record).unwrap();
        fixture.reset();

        // WO-328@v2: a directory symlink also refuses supervision and records taint.
        let ledger = fixture.state.with_extension("toml.runs");
        // WO-328@v2: retain the original directory to verify it is never opened through its symlink.
        let original = fixture.dir.join("original-runs");
        fs::rename(&ledger, &original).unwrap();
        symlink(&original, &ledger).unwrap();
        // WO-328@v2: require a symlinked directory to block the start.
        let out = fixture.gate(None).args(["--", "true"]).output().unwrap();
        assert!(!out.status.success());
        // WO-328@v2: require the refusal to identify untrusted run evidence.
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("cannot verify run records"), "{stderr}");
        assert!(fixture.state().get("tainted").is_some());
        assert_eq!(fs::read_dir(original).unwrap().count(), 0);
    }

    // WO-328@v2: preserve which refused starts reach cleanup and which leave crash evidence.
    #[test]
    #[ignore = "needs root (fanotify); run under sudo on Linux"]
    fn refused_starts_keep_existing_cleanup_paths() {
        // WO-328@v2: run this scenario only inside the bounded private namespaces.
        isolate!(refused_starts_keep_existing_cleanup_paths);
        // WO-328@v2: observe all refusal paths through a single state file.
        let fixture = Fixture::new("refused-starts");
        // WO-328@v2: an empty policy reaches the static gate and refuses before worker exec.
        let empty = fixture.dir.join("empty.toml");
        fs::write(&empty, "[protected]\nprompt = []\n").unwrap();
        // WO-328@v2: require the refusal to come from the gate's empty protection check.
        let refused = fixture
            .gate(Some(&empty))
            .args(["--", "true"])
            .output()
            .unwrap();
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("no protected inodes"));
        assert!(fixture.state()["clean_shutdown"].as_bool().unwrap());
        clean(&fixture.run(None));

        // WO-328@v2: missing remote lanes fail inside remote setup.
        let refused = fixture
            .gate(None)
            .args(["--consent", "remote", "--", "true"])
            .output()
            .unwrap();
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("requires --prompt-out"));
        clean(&fixture.run(None));

        // WO-328@v2: an invalid socket parent returns before the cleanup path.
        let refused = fixture
            .gate(None)
            .args(["--consent", "socket", "--consent-socket"])
            .arg(fixture.secret.join("consent.sock"))
            .args(["--", "true"])
            .output()
            .unwrap();
        assert!(!refused.status.success());
        assert_eq!(fixture.state()["clean_shutdown"].as_bool(), Some(false));
        // WO-328@v2: the next run must observe the record left by the bind refusal.
        let stderr = fixture.run(None);
        assert!(
            stderr.contains(TAINT_MARK) && stderr.contains("unclean restart"),
            "{stderr}"
        );
    }
}
