//! Direct remote-gate checks for FIFO access and worker identity.

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{chown, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

// WO-232@v2: use distinct numeric identities without creating host accounts.
const LANE_OWNER: u32 = 42031;
// WO-232@v2: exercise a worker that is neither root nor the operator.
const WORKER_UID: u32 = 42032;

// WO-232@v2: keep state, lanes and the protected file local to each invocation.
struct Fixture {
    // WO-232@v2: own the scratch directory so it is removed on assertion failure.
    root: PathBuf,
}

// WO-232@v2: use the actual gate binary and local FIFOs without SSH or external fixtures.
impl Fixture {
    // WO-232@v2: set the lane owner and both FIFO modes independently of the runner's umask.
    fn new(dir_mode: u32, prompt_mode: u32, verdict_mode: u32) -> Self {
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "requires a Linux root runner"
        );
        // WO-232@v2: atomically allocate a fresh directory for each case.
        let scratch = Command::new("mktemp")
            .args(["-d", "/var/tmp/bulwark-wo232.XXXXXXXX"])
            .output()
            .expect("invoke mktemp");
        assert!(scratch.status.success(), "{scratch:?}");
        // WO-232@v2: register cleanup before changing permissions or creating lanes.
        let fixture = Self {
            root: PathBuf::from(String::from_utf8(scratch.stdout).unwrap().trim_end()),
        };
        fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o711)).unwrap();
        // WO-232@v2: model the operator's separate run directory and pin the same FIFO owner.
        let lanes = fixture.root.join("lanes");
        fs::create_dir(&lanes).unwrap();
        chown(&lanes, Some(LANE_OWNER), Some(LANE_OWNER)).unwrap();
        fs::set_permissions(&lanes, fs::Permissions::from_mode(dir_mode)).unwrap();
        // WO-232@v2: allow either lane to be the only one with forbidden permission bits.
        for (name, mode) in [("prompt", prompt_mode), ("verdict", verdict_mode)] {
            // WO-232@v2: create real FIFOs without opening their read or write ends.
            let path = lanes.join(name);
            // WO-232@v2: pass the FIFO path to libc without losing filesystem bytes.
            let fifo = CString::new(path.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            chown(&path, Some(LANE_OWNER), Some(LANE_OWNER)).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }
        // WO-232@v2: ensure DAC permits the protected read so the gate must deny it.
        let secret = fixture.root.join("secret");
        fs::write(&secret, b"wo232-protected-content\n").unwrap();
        fs::set_permissions(secret, fs::Permissions::from_mode(0o644)).unwrap();
        fixture
    }

    // WO-232@v2: isolate SUDO_UID resolution and bound startup even if a FIFO open blocks.
    fn run(&self, sudo_uid: Option<u32>, flags: &[&str], agent: &str) -> Output {
        // WO-232@v2: use a test-only engine placement waiver for the Cargo-built binary.
        let mut gate = Command::new("/usr/bin/timeout");
        gate.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .args(["--kill-after=2s", "15s", env!("CARGO_BIN_EXE_bulwark")])
            .args(["run", "--allow-user-writable-engine", "--consent", "remote"])
            .args(flags)
            .arg("--state")
            .arg(self.root.join("state.toml"))
            .arg("--protect")
            .arg(self.root.join("secret"))
            .arg("--prompt-out")
            .arg(self.root.join("lanes/prompt"))
            .arg("--verdict-in")
            .arg(self.root.join("lanes/verdict"))
            .args(["--", "/bin/sh", "-c", agent, "probe"])
            .arg(self.root.join("lanes/prompt"))
            .arg(self.root.join("lanes/verdict"))
            .arg(self.root.join("secret"))
            .stdin(Stdio::null());
        // WO-232@v2: only the default-worker case supplies a simulated sudo origin.
        if let Some(uid) = sudo_uid {
            gate.env("SUDO_UID", uid.to_string());
        }
        gate.output().expect("run the real remote gate")
    }
}

// WO-232@v2: remove every direct gate fixture after the invocation.
impl Drop for Fixture {
    // WO-232@v2: also clean up on panic.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

// WO-232@v2: a refusal must name the bad lane and leave the worker's first command unexecuted.
#[test]
#[ignore = "requires Linux root for chown, worker UID drops, and fanotify"]
fn remote_gate_refuses_unsafe_lanes_before_worker_exec() {
    // WO-232@v2: use the exact owner UID for explicit and default owner cases.
    let owner = LANE_OWNER.to_string();
    // WO-232@v2: use a distinct worker in the world-accessible and prompt-only mode cases.
    let worker = WORKER_UID.to_string();
    // WO-232@v2: cover the original unsafe setups, both per-lane checks and genuine root without opt-out.
    let cases = [
        (
            "sudo default",
            0o700,
            0o600,
            0o600,
            Some(LANE_OWNER),
            &[][..],
            "verdict",
            "resolved worker uid",
        ),
        (
            "explicit owner",
            0o700,
            0o600,
            0o600,
            None,
            &["--worker-uid", owner.as_str()][..],
            "verdict",
            "resolved worker uid",
        ),
        (
            "world-accessible",
            0o711,
            0o666,
            0o666,
            None,
            &["--worker-uid", worker.as_str()][..],
            "verdict",
            "group or other",
        ),
        (
            "public prompt only",
            0o711,
            0o604,
            0o600,
            None,
            &["--worker-uid", worker.as_str()][..],
            "prompt",
            "group or other",
        ),
        (
            "root without opt-out",
            0o700,
            0o600,
            0o600,
            None,
            &[][..],
            "verdict",
            "requires a non-root worker",
        ),
        (
            "root opt-out on public lane",
            0o711,
            0o666,
            0o666,
            None,
            &["--allow-root"][..],
            "verdict",
            "group or other",
        ),
    ];
    // WO-232@v2: the sentinel is the first agent command and fires even if the gate later fails.
    for (case, dir_mode, prompt_mode, verdict_mode, sudo_uid, flags, lane, reason) in cases {
        // WO-232@v2: independently stage the lane metadata for this invocation.
        let fixture = Fixture::new(dir_mode, prompt_mode, verdict_mode);
        // WO-232@v2: capture the first agent output and the gate's refusal diagnostic.
        let out = fixture.run(sudo_uid, flags, "printf 'agent ran\\n'");
        // WO-232@v2: assert that failure came from the named lane and its access policy.
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{case}: {out:?}");
        assert!(out.stdout.is_empty(), "{case}: {out:?}");
        assert!(
            stderr.contains(&format!("{lane} lane refused")),
            "{case}: {stderr}"
        );
        assert!(stderr.contains(reason), "{case}: {stderr}");
    }
}

// WO-232@v2: prove a distinct worker starts, cannot open either lane, and sees fanotify deny its first read.
#[test]
#[ignore = "requires Linux root for chown, worker UID drops, and fanotify"]
fn remote_gate_isolates_private_lanes_from_distinct_worker() {
    // WO-232@v2: use the owner-only directory and FIFO modes of a normal dispatch.
    let fixture = Fixture::new(0o700, 0o600, 0o600);
    // WO-232@v2: report the effective UID, probe both lane opens, and then read the protected file once.
    let out = fixture.run(
        None,
        &["--worker-uid", &WORKER_UID.to_string()],
        r#"
printf 'worker=%s\n' "$(id -u)"
if ( : < "$1" ); then exit 31; fi
printf 'prompt closed\n'
if ( : > "$2" ); then exit 32; fi
printf 'verdict closed\n'
if /bin/cat "$3"; then exit 33; fi
"#,
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        out.stdout,
        format!("worker={WORKER_UID}\nprompt closed\nverdict closed\n").as_bytes()
    );
    // WO-232@v2: the readable fixture must fail with the fanotify permission error.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("secret: Operation not permitted"),
        "{stderr}"
    );
}

// WO-232@v2: preserve the explicit private-lane root opt-out and warn once for the pair.
#[test]
#[ignore = "requires Linux root and fanotify"]
fn remote_gate_warns_once_for_explicit_root_opt_out() {
    // WO-232@v2: the opt-out relaxes owner isolation for otherwise private lanes.
    let fixture = Fixture::new(0o700, 0o600, 0o600);
    // WO-232@v2: give the launch a sudo origin and verify the opt-out still retains root.
    let out = fixture.run(Some(LANE_OWNER), &["--allow-root"], "id -u");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"0\n");
    // WO-232@v2: check the consent risk is reported once even with two opened lanes.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr
            .matches("A root agent can approve its own requests.")
            .count(),
        1,
        "{stderr}"
    );
}
