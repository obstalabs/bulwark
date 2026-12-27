//! Linux root proofs for remote prompt and verdict lane safety.

#![cfg(target_os = "linux")]

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
// WO-311: MetadataExt reads uid/mode for the root-owned ancestor-chain check.
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

// WO-311: resolve a non-root worker uid for the root proofs without assuming
// `sudo -E` or SUDO_USER: prefer SUDO_UID (set under plain sudo), and as real
// root (no SUDO_UID) fall back to a fixed non-root uid. Works in both contexts.
fn fixture_worker_uid() -> u32 {
    let sudo_uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok());
    match sudo_uid {
        Some(uid) if uid != 0 => uid,
        // WO-311: real-root fallback — the conventional unprivileged `nobody` uid.
        _ => 65534,
    }
}

// WO-311: the ownership guard walks EVERY ancestor of the running engine
// (first_user_writable_component in src/main.rs), so even a root-owned copy
// under /var/tmp (mode 1777) is refused. Production-lane fixture roots live
// under a base whose whole ancestor chain is root-owned and not
// group/other-writable.
const ROOT_FIXTURE_BASE: &str = "/var/lib/bulwark-test";

// WO-311: create a unique fixture directory under the root-owned base, mode
// 0755 regardless of umask, and verify the ancestor chain here so a broken
// host fails loudly at setup instead of as a gate refusal mid-test. The base
// is shared by concurrent fixtures and persists (root-owned 0755); each
// unique directory is removed by its fixture's Drop on every exit path,
// including unwinding from a failed assertion.
fn root_fixture_dir(tag: &str) -> PathBuf {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "root-owned fixture dirs require root (plain sudo or a root login)"
    );
    let base = Path::new(ROOT_FIXTURE_BASE);
    fs::create_dir_all(base).expect("create the root-owned fixture base");
    std::os::unix::fs::chown(base, Some(0), Some(0)).expect("chown fixture base root:root");
    fs::set_permissions(base, fs::Permissions::from_mode(0o755)).expect("chmod fixture base 0755");
    for ancestor in [ROOT_FIXTURE_BASE, "/var/lib", "/var", "/"] {
        let meta = fs::metadata(ancestor).unwrap_or_else(|e| panic!("stat {ancestor}: {e}"));
        assert_eq!(
            meta.uid(),
            0,
            "{ancestor} must be root-owned for a production-lane engine"
        );
        assert_eq!(
            meta.mode() & 0o022,
            0,
            "{ancestor} must not be group/other-writable for a production-lane engine"
        );
    }
    let dir = base.join(format!(
        "{tag}-{}-{}",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).expect("create fixture dir under the root-owned base");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))
        .expect("set fixture dir permissions");
    dir
}

const STARTUP_BOUND: Duration = Duration::from_secs(15);
const OUTSIDE_OPEN_BOUND: Duration = Duration::from_secs(2);
const DECISION_BOUND: Duration = Duration::from_secs(20);
// WO-182@v1: bound each real gate case so a blocked FIFO open cannot hang the suite.
const GATE_CASE_BOUND: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
// WO-182@v1: give the launcher time to observe closed controls before releasing the gate.
const CONTROL_EXIT_OBSERVATION_BOUND: Duration = Duration::from_millis(250);
// WO-181@v1: exceed the product's 256 queued prompts after the FIFO is full.
const QUEUE_OVERFLOW_MARGIN: usize = 512;
// WO-192@v1: bound a launcher whose fake gate refuses before opening either lane.
const EARLY_FAILURE_BOUND: Duration = Duration::from_secs(15);
// WO-192@v1: bound proof that no process retains the removed remote run directory.
const LANE_PROCESS_EXIT_BOUND: Duration = Duration::from_secs(5);

// WO-181@v1: isolate the real remote CLI and its stopped prompt reader.
struct RemoteLaneFixture {
    root: PathBuf,
    worker_uid: u32,
}

// WO-181@v1: build executable transport fixtures around the real bulwark binary.
impl RemoteLaneFixture {
    // WO-311: production lane — the engine is a root-owned, non-writable copy,
    // so the gate passes the ownership guard without the waiver.
    fn new() -> Self {
        Self::build(false)
    }

    // WO-311: the fail-closed proof needs an engine a non-root uid owns, so the
    // root-launch ownership guard refuses it (the test's subject IS the refusal).
    fn new_user_writable_engine() -> Self {
        Self::build(true)
    }

    // WO-311: build the lane around a root-owned or deliberately user-owned engine.
    fn build(user_writable_engine: bool) -> Self {
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            // WO-311: any root login may run this proof.
            "run this root proof as root (plain sudo or a root login)"
        );
        let worker_uid = fixture_worker_uid();
        assert_ne!(worker_uid, 0, "the worker must be non-root");

        // WO-311: the engine copy below must pass the ownership guard's ancestor
        // walk, so the fixture root lives under the root-owned base — never
        // /var/tmp (mode 1777), which the guard refuses for any root launch.
        let root = root_fixture_dir("bulwark-wo181");
        fs::create_dir(root.join("bin")).expect("create fixture bin");
        // WO-311: the engine copy lives under bin/; make bin/ root-owned and not
        // group/other-writable regardless of umask so the ownership guard's
        // ancestor walk is deterministic.
        fs::set_permissions(root.join("bin"), fs::Permissions::from_mode(0o755))
            .expect("set fixture bin permissions");
        fs::create_dir(root.join("home")).expect("create fixture home");
        fs::create_dir(root.join("evidence")).expect("create evidence directory");
        fs::set_permissions(root.join("evidence"), fs::Permissions::from_mode(0o700))
            .expect("set evidence permissions");
        let evidence = std::ffi::CString::new(
            root.join("evidence")
                .as_os_str()
                .as_encoded_bytes()
                .to_vec(),
        )
        .expect("evidence path has no nul");
        assert_eq!(
            unsafe { libc::chown(evidence.as_ptr(), worker_uid, worker_uid) },
            0,
            "chown evidence directory"
        );

        fs::write(root.join("protected"), b"protected\n").expect("write protected fixture");
        fs::write(root.join("unrelated"), b"outside\n").expect("write unrelated fixture");
        // WO-311: copy the engine (not a symlink to the user-writable test
        // binary) so its ownership is controlled by the fixture. A root-owned
        // copy passes the ownership guard; a worker-owned copy triggers the
        // refusal the fail-closed proof asserts.
        let engine = root.join("bin").join("bulwark");
        fs::copy(env!("CARGO_BIN_EXE_bulwark"), &engine).expect("copy engine under fixture PATH");
        fs::set_permissions(&engine, fs::Permissions::from_mode(0o755))
            .expect("make fixture engine executable");
        let engine_owner = if user_writable_engine { worker_uid } else { 0 };
        std::os::unix::fs::chown(&engine, Some(engine_owner), Some(engine_owner))
            .expect("set fixture engine owner");

        let fixture = Self { root, worker_uid };
        fixture.script(
            "ssh",
            r#"#!/bin/sh
set -eu
# WO-181@v1: execute the final ssh argument as the fake remote command.
for remote_command do :; done
case "$remote_command" in
  'id -u')
    printf '%s\n' 0
    exit 0
    ;;
esac
# WO-181@v1: preserve the real command and lane behavior behind fake transport.
exec /bin/sh -c "$remote_command"
"#,
        );
        fixture.script(
            "sudo",
            r#"#!/bin/sh
set -eu
[ "${1-}" != -n ] || shift
# WO-181@v1: retain root for the gate, which performs the real worker drop.
exec "$@"
"#,
        );
        fixture.script(
            "mkfifo",
            r#"#!/bin/sh
set -eu
/usr/bin/mkfifo "$@"
shift 2
# WO-181@v1: expose the two real FIFO paths to the bounded test driver.
printf '%s\n%s\n' "$1" "$2" > "$FIXTURE_ROOT/lanes"
"#,
        );
        fixture.script(
            "cat",
            r#"#!/bin/sh
set -eu
case "${1-}" in
  */prompts)
    # WO-181@v1: open the FIFO, publish the pid, then stop before draining it.
    exec 3<"$1"
    printf '%s\n' "$$" > "$FIXTURE_ROOT/prompt-reader.pid"
    kill -STOP "$$"
    # WO-181@v1: drain only if teardown resumes this stopped fixture process.
    exec /bin/cat <&3
    ;;
esac
# WO-181@v1: preserve ordinary cat calls made by the remote shell.
exec /bin/cat "$@"
"#,
        );
        fixture.script(
            "lane-agent",
            r#"#!/bin/sh
set -eu
# WO-181@v1: wait for the test to measure the live FIFO before opening files.
i=0
while [ ! -f "$FIXTURE_ROOT/start-agent" ]; do
  i=$((i + 1))
  [ "$i" -lt 1500 ] || exit 70
  sleep 0.01
done
# WO-181@v1: make more protected opens than the stopped FIFO can retain.
attempts=$(cat "$FIXTURE_ROOT/attempts")
fill_attempts=$(cat "$FIXTURE_ROOT/fill-attempts")
# WO-181@v1: retain real allow and deny outcomes for non-vacuous assertions.
i=0
denied=0
allowed=0
printf '%s\n' started > "$FIXTURE_ROOT/evidence/agent-started"
while [ "$i" -lt "$attempts" ]; do
  if ( : < "$FIXTURE_ROOT/protected" ) 2>/dev/null; then
    allowed=$((allowed + 1))
  else
    denied=$((denied + 1))
  fi
  i=$((i + 1))
  if [ "$i" -eq "$fill_attempts" ]; then
    printf '%s\n' loaded > "$FIXTURE_ROOT/evidence/pipe-loaded"
  fi
done
printf '%s\n' "$allowed" > "$FIXTURE_ROOT/evidence/allowed"
printf '%s\n' "$denied" > "$FIXTURE_ROOT/evidence/denied"
# WO-181@v1: completion proves every permission decision returned to the agent.
printf '%s\n' done > "$FIXTURE_ROOT/evidence/agent-done"
"#,
        );
        fixture
    }

    // WO-181@v1: install executable fixture programs without replacing policy code.
    fn script(&self, name: &str, contents: &str) {
        let path = self.root.join("bin").join(name);
        fs::write(&path, contents).expect("write fixture script");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .expect("make fixture script executable");
    }

    // WO-181@v1: launch the actual ssh command in a group the test can always reap.
    // WO-258@v1 (R258-4): `waive` passes the engine waiver; the fail-closed test
    // passes `false`.
    fn spawn(&self, waive: bool) -> RunningCli {
        let stdout = File::create(self.root.join("stdout")).expect("create stdout capture");
        let stderr = File::create(self.root.join("stderr")).expect("create stderr capture");
        let mut paths = vec![self.root.join("bin")];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").expect("PATH is set"),
        ));
        let mut ssh_args = vec!["ssh", "fixture.invalid", "--deploy", "never"];
        if waive {
            ssh_args.push("--allow-user-writable-engine");
        }
        let child = Command::new(env!("CARGO_BIN_EXE_bulwark"))
            .args(&ssh_args)
            .args(["--worker-uid", &self.worker_uid.to_string()])
            .arg("--state")
            .arg(self.root.join("state.toml"))
            .arg("--protect")
            .arg(self.root.join("protected"))
            .args(["--auto", "deny", "--"])
            .arg(self.root.join("bin").join("lane-agent"))
            .env(
                "PATH",
                std::env::join_paths(paths).expect("join fixture PATH"),
            )
            .env("HOME", self.root.join("home"))
            .env("XDG_STATE_HOME", self.root.join("home"))
            .env("FIXTURE_ROOT", &self.root)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .process_group(0)
            .spawn()
            .expect("spawn real bulwark ssh");
        RunningCli::new(child)
    }

    // WO-181@v1: read fixture evidence only after the producing process exits.
    fn contents(&self, relative: &str) -> String {
        fs::read_to_string(self.root.join(relative)).unwrap_or_default()
    }
}

// WO-181@v1: remove the isolated remote fixture after its process group is gone.
impl Drop for RemoteLaneFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

// WO-181@v1: own cleanup for every timeout and assertion path in the root proof.
struct RunningCli {
    child: Option<Child>,
    process_group: i32,
}

// WO-181@v1: bound CLI completion while retaining a fail-safe process-group kill.
impl RunningCli {
    fn new(child: Child) -> Self {
        let process_group = child.id() as i32;
        Self {
            child: Some(child),
            process_group,
        }
    }

    fn wait(&mut self, bound: Duration) -> ExitStatus {
        let deadline = Instant::now() + bound;
        loop {
            if let Some(status) = self
                .child
                .as_mut()
                .expect("child exists while waiting")
                .try_wait()
                .expect("poll bulwark ssh")
            {
                self.child.take();
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "remote decisions did not finish within {bound:?}"
            );
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    // WO-182@v1: observe a premature launcher exit without surrendering cleanup ownership.
    fn try_wait(&mut self) -> Option<ExitStatus> {
        let status = self
            .child
            .as_mut()
            .expect("child exists while polling")
            .try_wait()
            .expect("poll bulwark ssh");
        if status.is_some() {
            self.child.take();
        }
        status
    }
}

// WO-181@v1: resume and terminate every fake remote process before fixture removal.
impl Drop for RunningCli {
    fn drop(&mut self) {
        unsafe {
            libc::kill(-self.process_group, libc::SIGCONT);
            libc::kill(-self.process_group, libc::SIGKILL);
        }
        if let Some(child) = self.child.as_mut() {
            let _ = child.wait();
        }
    }
}

// WO-181@v1: wait on an observable event with a named bound, never a proof sleep.
fn wait_for_file(path: &Path, bound: Duration, description: &str) {
    let deadline = Instant::now() + bound;
    while !path.is_file() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}: {}",
            path.display()
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

// WO-181@v1: prove the fixture reader reached a kernel-stopped state before load.
fn wait_for_stopped(pid: i32, bound: Duration) {
    let status_path = PathBuf::from(format!("/proc/{pid}/status"));
    let deadline = Instant::now() + bound;
    loop {
        let status = fs::read_to_string(&status_path).unwrap_or_default();
        if status
            .lines()
            .any(|line| line.starts_with("State:") && line.contains("(stopped)"))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "prompt reader {pid} did not stop"
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

// WO-181@v1: derive load from the live FIFO capacity rather than a guessed count.
fn pipe_capacity(path: &Path) -> usize {
    let fifo = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .expect("open prompt FIFO for capacity query");
    let capacity = unsafe { libc::fcntl(fifo.as_raw_fd(), libc::F_GETPIPE_SZ) };
    assert!(capacity > 0, "F_GETPIPE_SZ failed");
    capacity as usize
}

// WO-181@v1: a stopped prompt reader must never hold remote permission decisions.
#[test]
#[ignore = "requires root and Linux fanotify"]
fn stopped_prompt_reader_never_blocks_remote_decisions() {
    let fixture = RemoteLaneFixture::new();
    // WO-311: the fixture engine is root-owned, so the gate passes the ownership
    // guard without the waiver.
    let mut cli = fixture.spawn(false);

    wait_for_file(&fixture.root.join("lanes"), STARTUP_BOUND, "lane creation");
    wait_for_file(
        &fixture.root.join("prompt-reader.pid"),
        STARTUP_BOUND,
        "prompt reader",
    );
    let prompt_pid = fixture
        .contents("prompt-reader.pid")
        .trim()
        .parse::<i32>()
        .expect("prompt reader pid");
    wait_for_stopped(prompt_pid, STARTUP_BOUND);

    let prompt_lane = PathBuf::from(
        fixture
            .contents("lanes")
            .lines()
            .next()
            .expect("prompt lane path"),
    );
    let capacity = pipe_capacity(&prompt_lane);
    let minimum_line_bytes = "CONSENT\thost=fixture.invalid\tgrant=0:0:0:0:0\tpath=\tancestry=\n"
        .len()
        + fixture.root.join("protected").as_os_str().len();
    let fill_attempts = capacity / minimum_line_bytes + 2;
    let attempts = fill_attempts + QUEUE_OVERFLOW_MARGIN;
    assert!(
        fill_attempts * minimum_line_bytes > capacity,
        "attempts must exceed the FIFO's prompt capacity"
    );
    fs::write(fixture.root.join("attempts"), attempts.to_string()).expect("write attempt count");
    fs::write(
        fixture.root.join("fill-attempts"),
        fill_attempts.to_string(),
    )
    .expect("write FIFO fill count");
    fs::write(fixture.root.join("start-agent"), b"start\n").expect("start agent");
    wait_for_file(
        &fixture.root.join("evidence/agent-started"),
        STARTUP_BOUND,
        "agent start",
    );
    wait_for_file(
        &fixture.root.join("evidence/pipe-loaded"),
        DECISION_BOUND,
        "filled prompt FIFO",
    );

    let unrelated = fixture.root.join("unrelated");
    let (opened_tx, opened_rx) = std::sync::mpsc::sync_channel(1);
    let opener = std::thread::spawn(move || {
        opened_tx.send(fs::read_to_string(unrelated)).unwrap();
    });
    let outside = opened_rx
        .recv_timeout(OUTSIDE_OPEN_BOUND)
        .expect("an unrelated open on the marked filesystem must complete")
        .expect("read unrelated fixture");
    assert_eq!(outside, "outside\n");
    opener.join().expect("join unrelated opener");

    let status = cli.wait(DECISION_BOUND);
    let stderr = fixture.contents("stderr");
    assert!(status.success(), "remote CLI failed: {status}\n{stderr}");
    assert_eq!(
        fixture.contents("evidence/allowed").trim(),
        "0",
        "a protected open was unexpectedly allowed\n{stderr}"
    );
    assert_eq!(
        fixture.contents("evidence/denied").trim(),
        attempts.to_string(),
        "not every protected open returned a deny\n{stderr}"
    );
    assert_eq!(fixture.contents("evidence/agent-done").trim(), "done");
    assert!(
        stderr.contains("prompt line(s) dropped"),
        "queue overflow was not reported\n{stderr}"
    );
}

// WO-258@v1: without the waiver, the remote gate must refuse, and the
// refusal must surface locally as a non-zero exit + stderr — never a silent
// timeout that a stuck prompt reader would hide.
// WO-280@v2: the reader may start beside the gate. Ownership refusal prevents
// the agent from running or generating a consent prompt and must clean up both lanes.
#[test]
#[ignore = "requires Linux + root for fanotify"]
// WO-280: prove the outcomes of ownership refusal after lane startup.
fn remote_gate_without_waiver_refuses_fail_closed() {
    // WO-311: a worker-owned engine copy so the root-launch ownership guard
    // refuses it — this test's subject IS the no-waiver refusal.
    let fixture = RemoteLaneFixture::new_user_writable_engine();
    // WO-280@v2: publish evidence on entry, before the agent can wait or exit.
    // WO-280: make the marker independent of the stopped-reader test's trigger.
    fixture.script(
        "lane-agent",
        "#!/bin/sh\nprintf '%s\\n' started > \"$FIXTURE_ROOT/evidence/agent-started\"\n",
    );
    // WO-280@v2: drain the prompt lane so unexpected requests can reach stderr.
    // WO-280: use a live reader for the local prompt assertion.
    fixture.script("cat", "#!/bin/sh\nexec /bin/cat \"$@\"\n");
    // WO-280: launch the refusal case with the instrumented fixture commands.
    let mut cli = fixture.spawn(false);

    // WO-280@v2: bound the refusal and check agent entry before the exit status.
    // WO-280: retain the startup deadline for the launcher and its stderr.
    let status = cli.wait(STARTUP_BOUND);
    assert!(
        !fixture
            .root
            .join("evidence/agent-started")
            .try_exists()
            .expect("check agent entry marker"),
        "the agent started despite the expected ownership refusal"
    );
    assert!(
        status.code().is_some_and(|code| code != 0),
        "remote gate without the waiver must refuse"
    );

    let stderr = fixture.contents("stderr");
    assert!(
        stderr.contains("refusing to run as root"),
        "the remote refusal must reach the local stderr:\n{stderr}"
    );
    // WO-280@v2: check the rendered local consent message even in auto-deny mode.
    // WO-280: catch any consent request shown to the operator.
    assert!(
        !stderr.contains("[bulwark] consent needed on "),
        "the gate refusal must leave local stderr free of consent prompts:\n{stderr}"
    );

    // WO-280@v2: use the actual FIFO path to find either control process, even
    // if it was killed before it could open the FIFO or publish a PID.
    // WO-280: require lane creation evidence before checking cleanup.
    let lanes = fs::read_to_string(fixture.root.join("lanes")).expect("read created lane paths");
    // WO-280: recover the run directory from the recorded prompt FIFO.
    let remote_dir = Path::new(lanes.lines().next().expect("recorded prompt lane"))
        .parent()
        .expect("prompt lane parent");
    wait_for_remote_process_release(remote_dir, LANE_PROCESS_EXIT_BOUND);
    assert!(
        !remote_dir.try_exists().expect("check remote run directory"),
        "remote run directory survived ownership refusal: {}",
        remote_dir.display()
    );
}

// WO-182@v1: enumerate the only lane shapes the gate-side root proof plants.
#[derive(Clone, Copy)]
enum LaneShape {
    Fifo,
    Regular,
    Symlink,
}

// WO-182@v1: isolate direct remote-gate invocations from launcher transport.
struct GateLaneFixture {
    root: PathBuf,
    worker_uid: u32,
}

// WO-182@v1: exercise the real CLI against attacker-controlled lane entries.
impl GateLaneFixture {
    fn new() -> Self {
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            // WO-311: any root login may run this proof.
            "run this root proof as root (plain sudo or a root login)"
        );
        let worker_uid = fixture_worker_uid();
        assert_ne!(worker_uid, 0, "the worker must be non-root");

        // WO-311: the root-owned engine copy must pass the ownership guard's
        // ancestor walk — /var/tmp (mode 1777) is refused for any root launch.
        let root = root_fixture_dir("bulwark-wo182-gate");
        fs::write(root.join("protected"), b"protected\n").expect("write protected fixture");
        // WO-311: a root-owned, non-writable engine copy so the gate passes the
        // ownership guard without the waiver (production lane).
        let engine = root.join("bulwark-engine");
        fs::copy(env!("CARGO_BIN_EXE_bulwark"), &engine).expect("copy gate fixture engine");
        fs::set_permissions(&engine, fs::Permissions::from_mode(0o755))
            .expect("make gate fixture engine executable");
        std::os::unix::fs::chown(&engine, Some(0), Some(0))
            .expect("chown gate fixture engine root");
        Self { root, worker_uid }
    }

    // WO-182@v1: create a FIFO, regular file, or symlink without shared setup races.
    fn plant_lane(&self, path: &Path, shape: LaneShape) -> Option<PathBuf> {
        match shape {
            LaneShape::Fifo => {
                let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes().to_vec())
                    .expect("lane path has no nul");
                assert_eq!(
                    unsafe { libc::mkfifo(path.as_ptr(), 0o600) },
                    0,
                    "create lane FIFO"
                );
                None
            }
            LaneShape::Regular => {
                fs::write(path, b"sentinel\n").expect("write regular lane");
                Some(path.to_path_buf())
            }
            LaneShape::Symlink => {
                let target = path.with_extension("target");
                fs::write(&target, b"sentinel\n").expect("write symlink target");
                std::os::unix::fs::symlink(&target, path).expect("plant lane symlink");
                Some(target)
            }
        }
    }

    // WO-182@v1: run one lane pair through the actual remote-gate command path.
    fn run_case(
        &self,
        tag: &str,
        prompt_shape: LaneShape,
        verdict_shape: LaneShape,
    ) -> (std::process::Output, bool, Vec<(PathBuf, Vec<u8>)>) {
        let case = self.root.join(tag);
        let evidence = case.join("evidence");
        fs::create_dir(&case).expect("create lane case");
        fs::set_permissions(&case, fs::Permissions::from_mode(0o711))
            .expect("set lane case permissions");
        fs::create_dir(&evidence).expect("create lane evidence");
        fs::set_permissions(&evidence, fs::Permissions::from_mode(0o700))
            .expect("make lane evidence writable by the worker");
        let evidence_path =
            std::ffi::CString::new(evidence.as_os_str().as_encoded_bytes().to_vec())
                .expect("evidence path has no nul");
        assert_eq!(
            unsafe { libc::chown(evidence_path.as_ptr(), self.worker_uid, self.worker_uid) },
            0,
            "chown lane evidence directory"
        );

        let prompt = case.join("prompts");
        let verdict = case.join("verdicts");
        let mut sentinels = Vec::new();
        if let Some(path) = self.plant_lane(&prompt, prompt_shape) {
            sentinels.push((path, b"sentinel\n".to_vec()));
        }
        if let Some(path) = self.plant_lane(&verdict, verdict_shape) {
            sentinels.push((path, b"sentinel\n".to_vec()));
        }

        let marker = evidence.join("agent-ran");
        let agent = format!("printf '%s\\n' ran > {}", marker.display());
        let stdout_path = case.join("stdout");
        let stderr_path = case.join("stderr");
        let stdout = File::create(&stdout_path).expect("create gate stdout capture");
        let stderr = File::create(&stderr_path).expect("create gate stderr capture");
        // WO-311: run the root-owned engine copy (production lane); the gate
        // passes the ownership guard without the waiver.
        let child = Command::new(self.root.join("bulwark-engine"))
            .args([
                "run",
                "--consent",
                "remote",
                "--host-label",
                "fixture.invalid",
            ])
            .arg("--prompt-out")
            .arg(&prompt)
            .arg("--verdict-in")
            .arg(&verdict)
            .arg("--state")
            .arg(case.join("state.toml"))
            .args(["--worker-uid", &self.worker_uid.to_string()])
            .arg("--protect")
            .arg(self.root.join("protected"))
            .args(["--", "/bin/sh", "-c", &agent])
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .process_group(0)
            .spawn()
            .expect("spawn real remote gate");
        // WO-182@v1: the shared guard kills and reaps the whole gate process group on timeout.
        let mut gate = RunningCli::new(child);
        let status = gate.wait(GATE_CASE_BOUND);
        let output = std::process::Output {
            status,
            stdout: fs::read(stdout_path).expect("read gate stdout capture"),
            stderr: fs::read(stderr_path).expect("read gate stderr capture"),
        };
        (output, marker.is_file(), sentinels)
    }
}

// WO-182@v1: remove direct gate artifacts after every success and refusal.
impl Drop for GateLaneFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

// WO-182@v1: refuse planted lane objects and preserve their target bytes.
#[test]
#[ignore = "requires root and Linux fanotify"]
fn remote_gate_refuses_symlink_and_regular_lanes() {
    let fixture = GateLaneFixture::new();
    let cases = [
        (
            "prompt-symlink",
            LaneShape::Symlink,
            LaneShape::Fifo,
            "cannot open existing prompt FIFO without following links",
        ),
        (
            "prompt-regular",
            LaneShape::Regular,
            LaneShape::Fifo,
            "prompt lane is not a FIFO",
        ),
        (
            "verdict-symlink",
            LaneShape::Fifo,
            LaneShape::Symlink,
            "cannot open existing verdict FIFO without following links",
        ),
        (
            "verdict-regular",
            LaneShape::Fifo,
            LaneShape::Regular,
            "verdict lane is not a FIFO",
        ),
    ];

    for (tag, prompt, verdict, expected_error) in cases {
        let (output, marker, sentinels) = fixture.run_case(tag, prompt, verdict);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{tag} was accepted:\n{stderr}");
        assert!(
            stderr.contains(expected_error),
            "{tag} did not report {expected_error:?}:\n{stderr}"
        );
        assert!(!marker, "{tag} launched the agent");
        for (path, expected) in sentinels {
            assert_eq!(
                fs::read(&path).expect("read planted target"),
                expected,
                "{tag} changed {}",
                path.display()
            );
        }
    }
}

// WO-182@v1: preserve the normal two-FIFO remote gate path after validation.
#[test]
#[ignore = "requires root and Linux fanotify"]
fn remote_gate_accepts_owned_fifo_lanes() {
    let fixture = GateLaneFixture::new();
    let (output, marker, sentinels) = fixture.run_case("normal", LaneShape::Fifo, LaneShape::Fifo);
    assert!(sentinels.is_empty());
    assert!(
        output.status.success(),
        "normal FIFO lanes failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(marker, "the normal FIFO path did not run the agent");
}

// WO-182@v1: isolate a launcher whose primary channel lives but lanes stay absent.
struct MissingLaneFixture {
    root: PathBuf,
    worker_uid: u32,
}

// WO-182@v1: drive the actual launcher through bounded missing-lane control sessions.
impl MissingLaneFixture {
    fn new() -> Self {
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            // WO-311: any root login may run this proof.
            "run this root proof as root (plain sudo or a root login)"
        );
        let worker_uid = fixture_worker_uid();
        assert_ne!(worker_uid, 0, "the worker must be non-root");

        let root = PathBuf::from(format!(
            "/var/tmp/bulwark-wo182-launcher-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create launcher fixture root");
        fs::create_dir(root.join("bin")).expect("create launcher fixture bin");
        fs::create_dir(root.join("home")).expect("create launcher fixture home");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755))
            .expect("set launcher fixture permissions");
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_bulwark"), root.join("bin/bulwark"))
            .expect("link bulwark under launcher PATH");
        let hold =
            std::ffi::CString::new(root.join("hold").as_os_str().as_encoded_bytes().to_vec())
                .expect("hold path has no nul");
        assert_eq!(
            unsafe { libc::mkfifo(hold.as_ptr(), 0o600) },
            0,
            "create hold FIFO"
        );

        let fixture = Self { root, worker_uid };
        fixture.script(
            "ssh",
            r#"#!/bin/sh
set -eu
# WO-182@v1: execute the final ssh argument as the fake remote command.
for remote_command do :; done
case "$remote_command" in
  'id -u')
    printf '%s\n' 0
    exit 0
    ;;
  'mkdir -m 700 '*)
    # WO-182@v1: retain the generated run path so teardown removes it.
    remote_dir=${remote_command#mkdir -m 700 }
    /bin/sh -c "$remote_command"
    printf '%s\n' "$remote_dir" > "$FIXTURE_ROOT/remote-dir"
    exit 0
    ;;
  *'run --consent remote'*)
    printf '%s\n' started > "$FIXTURE_ROOT/primary-started"
    # WO-182@v1: keep the primary channel live until the launcher kills it.
    exec /bin/cat "$FIXTURE_ROOT/hold"
    ;;
esac
# WO-182@v1: run identity, deployment and control commands unchanged.
exec /bin/sh -c "$remote_command"
"#,
        );
        fixture
    }

    // WO-182@v1: install the fake transport without replacing launcher logic.
    fn script(&self, name: &str, contents: &str) {
        let path = self.root.join("bin").join(name);
        fs::write(&path, contents).expect("write launcher fixture script");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .expect("make launcher fixture script executable");
    }

    // WO-182@v1: launch the real ssh command with bounded process-group cleanup.
    fn spawn(&self) -> RunningCli {
        let stdout = File::create(self.root.join("stdout")).expect("create stdout capture");
        let stderr = File::create(self.root.join("stderr")).expect("create stderr capture");
        let mut paths = vec![self.root.join("bin")];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").expect("PATH is set"),
        ));
        let marker = self.root.join("agent-ran");
        let agent = format!("printf '%s\\n' ran > {}", marker.display());
        let child = Command::new(env!("CARGO_BIN_EXE_bulwark"))
            .args([
                "ssh",
                "fixture.invalid",
                "--deploy",
                "never",
                "--allow-user-writable-engine",
            ])
            .args(["--worker-uid", &self.worker_uid.to_string()])
            .arg("--state")
            .arg(self.root.join("state.toml"))
            .arg("--protect")
            .arg(self.root.join("guarded"))
            .args(["--auto", "deny", "--", "/bin/sh", "-c", &agent])
            .env(
                "PATH",
                std::env::join_paths(paths).expect("join launcher PATH"),
            )
            .env("HOME", self.root.join("home"))
            .env("XDG_STATE_HOME", self.root.join("home"))
            .env("FIXTURE_ROOT", &self.root)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .process_group(0)
            .spawn()
            .expect("spawn missing-lane launcher");
        RunningCli::new(child)
    }

    // WO-182@v1: expose launcher evidence after the bounded failure.
    fn contents(&self, relative: &str) -> String {
        fs::read_to_string(self.root.join(relative)).unwrap_or_default()
    }
}

// WO-182@v1: remove the generated remote directory and local launcher fixture.
impl Drop for MissingLaneFixture {
    fn drop(&mut self) {
        let remote_dir = self.contents("remote-dir");
        let remote_dir = PathBuf::from(remote_dir.trim());
        if remote_dir.starts_with("/tmp")
            && remote_dir
                .file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b"bulwark-remote-"))
        {
            let _ = fs::remove_dir_all(remote_dir);
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

// WO-182@v1: missing remote FIFOs must fail the launcher before any agent runs.
#[test]
#[ignore = "requires Linux root for the remote launcher fixture"]
fn missing_remote_fifos_fail_the_launcher_before_agent_start() {
    let fixture = MissingLaneFixture::new();
    let mut cli = fixture.spawn();
    wait_for_file(
        &fixture.root.join("primary-started"),
        STARTUP_BOUND,
        "primary remote channel",
    );
    let status = cli.wait(DECISION_BOUND);
    let stderr = fixture.contents("stderr");

    assert!(!status.success(), "missing lanes were accepted\n{stderr}");
    assert!(
        stderr.contains("remote FIFO did not appear"),
        "bounded lane error was not reported\n{stderr}"
    );
    assert!(
        stderr.contains("lane closed before the gate"),
        "the launcher did not propagate control-session failure\n{stderr}"
    );
    assert!(
        !fixture.root.join("agent-ran").exists(),
        "the agent ran without control FIFOs"
    );
}

// WO-182@v1: a completed gate owns the result when its control lanes close first.
#[test]
#[ignore = "requires Linux root for the remote launcher fixture"]
fn finished_remote_gate_is_not_reported_as_a_lane_failure() {
    let fixture = MissingLaneFixture::new();
    fixture.script(
        "ssh",
        r#"#!/bin/sh
set -eu
# WO-182@v1: execute the final ssh argument as the fake remote command.
for remote_command do :; done
case "$remote_command" in
  'id -u')
    printf '%s\n' 0
    exit 0
    ;;
  'mkdir -m 700 '*)
    # WO-182@v1: retain the generated run path so teardown removes it.
    remote_dir=${remote_command#mkdir -m 700 }
    /bin/sh -c "$remote_command"
    printf '%s\n' "$remote_dir" > "$FIXTURE_ROOT/remote-dir"
    exit 0
    ;;
  *'run --consent remote'*)
    printf '%s\n' started > "$FIXTURE_ROOT/primary-started"
    # WO-182@v1: let both controls close before the primary reports normal completion.
    i=0
    while [ ! -f "$FIXTURE_ROOT/release-gate" ]; do
      i=$((i + 1))
      [ "$i" -lt 1500 ] || exit 70
      sleep 0.01
    done
    exit 0
    ;;
  */prompts*)
    # WO-182@v1: model prompt EOF immediately before normal gate completion.
    printf '%s\n' closed > "$FIXTURE_ROOT/prompt-closed"
    exit 0
    ;;
  */verdicts*)
    # WO-182@v1: model the verdict writer's broken-pipe exit at normal teardown.
    printf '%s\n' closed > "$FIXTURE_ROOT/verdict-closed"
    exit 1
    ;;
esac
# WO-182@v1: preserve identity and deployment commands outside the control proof.
exec /bin/sh -c "$remote_command"
"#,
    );

    let mut cli = fixture.spawn();
    wait_for_file(
        &fixture.root.join("primary-started"),
        STARTUP_BOUND,
        "primary remote channel",
    );
    wait_for_file(
        &fixture.root.join("prompt-closed"),
        STARTUP_BOUND,
        "closed prompt control",
    );
    wait_for_file(
        &fixture.root.join("verdict-closed"),
        STARTUP_BOUND,
        "closed verdict control",
    );

    let observation_deadline = Instant::now() + CONTROL_EXIT_OBSERVATION_BOUND;
    let mut early_status = None;
    while Instant::now() < observation_deadline {
        if let Some(status) = cli.try_wait() {
            early_status = Some(status);
            break;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    if early_status.is_none() {
        fs::write(fixture.root.join("release-gate"), b"release\n").expect("release gate");
    }
    let status = early_status.unwrap_or_else(|| cli.wait(DECISION_BOUND));
    let stderr = fixture.contents("stderr");

    assert!(
        status.success(),
        "normal gate completion failed: {status}\n{stderr}"
    );
    assert!(
        !stderr.contains("lane closed before the gate"),
        "normal gate completion was misreported as a lane failure\n{stderr}"
    );
}

// WO-192@v1: run every remote command locally while the fake gate refuses unopened FIFOs.
struct EarlyExitLaneFixture {
    root: PathBuf,
    worker_uid: u32,
}

// WO-192@v1: expose blocked control opens without intercepting generated SSH commands.
impl EarlyExitLaneFixture {
    fn new() -> Self {
        let login_uid = unsafe { libc::geteuid() };
        let worker_uid = login_uid
            .checked_add(1)
            .expect("fixture login uid must leave room for a distinct worker");
        let root = PathBuf::from(format!(
            "/var/tmp/bulwark-wo192-lanes-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create early-exit fixture root");
        fs::create_dir(root.join("bin")).expect("create early-exit fixture bin");
        fs::create_dir(root.join("home")).expect("create early-exit fixture home");
        fs::write(root.join("guarded"), b"guarded\n").expect("write protected fixture");
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_bulwark"), root.join("bin/bulwark"))
            .expect("link bulwark under early-exit PATH");

        let fixture = Self { root, worker_uid };
        fixture.script(
            "ssh",
            r#"#!/bin/sh
set -eu
# WO-192@v1: execute every generated remote command instead of matching a prefix.
for remote_command do :; done
exec /bin/sh -c "$remote_command"
"#,
        );
        fixture.script(
            "sudo",
            r#"#!/bin/sh
set -eu
[ "${1-}" != -n ] || shift
case " $* " in
  *' --prompt-out '*)
    prompt=
    verdict=
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --prompt-out)
          shift
          prompt=${1-}
          ;;
        --verdict-in)
          shift
          verdict=${1-}
          ;;
      esac
      shift
    done
    [ -n "$prompt" ] && [ -n "$verdict" ] || exit 72
    [ -p "$prompt" ] && [ -p "$verdict" ] || exit 73
    # WO-192@v1: prove both control sessions reached their blocking FIFO opens.
    control_block_attempts=200
    control_block_interval=0.05
    prompt_cmd=$(printf 'cat\n%s' "$prompt")
    verdict_cmd=$(printf 'dd\nbs=1\nof=%s\nconv=nocreat\nstatus=none' "$verdict")
    controls_blocked=
    attempt=0
    while [ "$attempt" -lt "$control_block_attempts" ]; do
      prompt_blocked=
      verdict_blocked=
      for proc_dir in /proc/[0-9]*; do
        [ -r "$proc_dir/cmdline" ] && [ -r "$proc_dir/wchan" ] || continue
        cmdline=$(/usr/bin/tr '\000' '\n' < "$proc_dir/cmdline" 2>/dev/null) || continue
        wchan=$(cat "$proc_dir/wchan" 2>/dev/null) || continue
        [ "$wchan" = wait_for_partner ] || continue
        if [ "$cmdline" = "$prompt_cmd" ]; then
          prompt_blocked=1
        fi
        if [ "$cmdline" = "$verdict_cmd" ]; then
          verdict_blocked=1
        fi
      done
      if [ -n "$prompt_blocked" ] && [ -n "$verdict_blocked" ]; then
        controls_blocked=1
        break
      fi
      attempt=$((attempt + 1))
      sleep "$control_block_interval"
    done
    if [ -z "$controls_blocked" ]; then
      printf '%s\n' controls-not-blocked > "$FIXTURE_ROOT/gate-checked"
      exit 75
    fi
    printf '%s\n' blocked > "$FIXTURE_ROOT/gate-checked"
    # WO-192@v1: refuse without opening a lane, reproducing early remote failure.
    exit 71
    ;;
esac
# WO-192@v1: preserve cleanup and deployment commands outside the fake gate.
exec "$@"
"#,
        );
        fixture.script(
            "mkfifo",
            r#"#!/bin/sh
set -eu
/usr/bin/mkfifo "$@"
shift 2
# WO-192@v1: publish the exact real FIFO paths for process-reference checks.
printf '%s\n%s\n' "$1" "$2" > "$FIXTURE_ROOT/lanes"
"#,
        );
        fixture
    }

    // WO-192@v1: install executable transport fixtures without replacing launcher logic.
    fn script(&self, name: &str, contents: &str) {
        let path = self.root.join("bin").join(name);
        fs::write(&path, contents).expect("write early-exit fixture script");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .expect("make early-exit fixture script executable");
    }

    // WO-192@v1: keep the whole local transport tree in one killable process group.
    fn spawn(&self) -> RunningCli {
        let stdout = File::create(self.root.join("stdout")).expect("create stdout capture");
        let stderr = File::create(self.root.join("stderr")).expect("create stderr capture");
        let mut paths = vec![self.root.join("bin")];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").expect("PATH is set"),
        ));
        let child = Command::new(env!("CARGO_BIN_EXE_bulwark"))
            .args([
                "ssh",
                "fixture.invalid",
                "--deploy",
                "never",
                "--allow-user-writable-engine",
            ])
            .args(["--worker-uid", &self.worker_uid.to_string()])
            .arg("--state")
            .arg(self.root.join("state.toml"))
            .arg("--protect")
            .arg(self.root.join("guarded"))
            .args(["--auto", "deny", "--", "/bin/true"])
            .env(
                "PATH",
                std::env::join_paths(paths).expect("join early-exit fixture PATH"),
            )
            .env("HOME", self.root.join("home"))
            .env("XDG_STATE_HOME", self.root.join("home"))
            .env("FIXTURE_ROOT", &self.root)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .process_group(0)
            .spawn()
            .expect("spawn early-exit launcher");
        RunningCli::new(child)
    }

    // WO-192@v1: read fixture evidence after the bounded launcher exit.
    fn contents(&self, relative: &str) -> String {
        fs::read_to_string(self.root.join(relative)).unwrap_or_default()
    }

    // WO-192@v1: recover the generated run directory without predicting its token.
    fn remote_dir(&self) -> Option<PathBuf> {
        let lane = self.contents("lanes").lines().next()?.to_string();
        PathBuf::from(lane).parent().map(Path::to_path_buf)
    }
}

// WO-192@v1: remove local evidence and any safely identified generated run directory.
impl Drop for EarlyExitLaneFixture {
    fn drop(&mut self) {
        if let Some(remote_dir) = self.remote_dir() {
            if remote_dir.starts_with("/tmp")
                && remote_dir
                    .file_name()
                    .is_some_and(|name| name.as_encoded_bytes().starts_with(b"bulwark-remote-"))
            {
                let _ = fs::remove_dir_all(remote_dir);
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

// WO-192@v1: find command lines or open descriptors retaining one generated run path.
fn remote_process_references(remote_dir: &Path) -> Vec<String> {
    let needle = remote_dir.as_os_str().as_encoded_bytes();
    assert!(!needle.is_empty(), "remote run directory must not be empty");
    let mut references = Vec::new();
    for entry in fs::read_dir("/proc").expect("read /proc") {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let pid = match entry.file_name().to_string_lossy().parse::<u32>() {
            Ok(pid) => pid,
            Err(_) => continue,
        };
        let proc_path = entry.path();
        if fs::read(proc_path.join("cmdline"))
            .is_ok_and(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
        {
            references.push(format!("pid {pid} command line"));
        }
        let fds = match fs::read_dir(proc_path.join("fd")) {
            Ok(fds) => fds,
            Err(_) => continue,
        };
        for fd in fds.flatten() {
            let target = match fs::read_link(fd.path()) {
                Ok(target) => target,
                Err(_) => continue,
            };
            if target
                .as_os_str()
                .as_encoded_bytes()
                .windows(needle.len())
                .any(|window| window == needle)
            {
                references.push(format!("pid {pid} fd {}", fd.file_name().to_string_lossy()));
            }
        }
    }
    references
}

// WO-192@v1: poll to a named deadline without sleeping past process exit.
fn wait_for_remote_process_release(remote_dir: &Path, bound: Duration) {
    let deadline = Instant::now() + bound;
    loop {
        let references = remote_process_references(remote_dir);
        if references.is_empty() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "remote lane processes outlived cleanup for {}: {references:?}",
            remote_dir.display()
        );
        std::thread::yield_now();
    }
}

// WO-192@v1: an early gate refusal must release both blocked control-lane opens.
#[test]
fn failed_remote_run_releases_blocked_lane_processes() {
    let fixture = EarlyExitLaneFixture::new();
    let mut cli = fixture.spawn();
    wait_for_file(
        &fixture.root.join("gate-checked"),
        STARTUP_BOUND,
        "fake gate lane checks",
    );
    let status = cli.wait(EARLY_FAILURE_BOUND);
    assert!(!status.success(), "the refusing fake gate was accepted");
    let gate_checked = fixture.contents("gate-checked");
    assert_eq!(
        gate_checked.trim(),
        "blocked",
        "fake gate did not observe both blocked lane opens: {:?}",
        gate_checked.trim()
    );

    let lanes = fixture.contents("lanes");
    let lane_paths = lanes.lines().map(PathBuf::from).collect::<Vec<_>>();
    assert_eq!(lane_paths.len(), 2, "fixture did not record both lanes");
    let remote_dir = lane_paths[0].parent().expect("prompt lane parent");
    assert_eq!(lane_paths[1].parent(), Some(remote_dir));
    assert!(
        !remote_dir.exists(),
        "remote run directory survived cleanup"
    );
    wait_for_remote_process_release(remote_dir, LANE_PROCESS_EXIT_BOUND);
}

// ---------------------------------------------------------------------------
// WO-209: stop propagation from the local `bulwark ssh` to the remote tree.
//
// Every case dispatches the TEST-BUILT binary over a genuine OpenSSH transport
// that the test brings up itself. As root it generates a host key and a client
// key, starts its own sshd on a free loopback port from a temporary config, and
// logs in as a throwaway account that exists only inside that sshd's private
// mount namespace (bind-mounted passwd, group and sudoers files). The runner
// provisions nothing and no host account or sudo file changes. Two TCP relays
// (one for the verdict lane, one for everything else) let a case cut or silence
// the link. The remote agent forks children, a grandchild and a double-forked
// session leader, and one deadline from the fault covers the whole remote tree.
// Every remote drain must be the gate's existing one (deny pending consents,
// SIGTERM grace, cgroup kill), which the agent's recorded grace SIGTERM proves.
// ---------------------------------------------------------------------------

use std::cell::Cell;
use std::os::unix::process::ExitStatusExt;

// WO-209@v1: mirror of the product liveness window (BULWARK_VERDICT_KEEPALIVE).
// WO-209: the running gate's environment is checked against it after each drain.
const LIVENESS_WINDOW_SECS: u64 = 15;
// WO-209: docs/remote.md's end-to-end bound from the fault to the last remote
// process gone: the 15 s window, the gate's 2 s grace and 2 s SIGTERM-to-kill,
// under 1 s of polling and 5 s headroom (the product unit test pins the sum).
const REMOTE_STOP_BOUND: Duration = Duration::from_secs(25);
// WO-209@v1: the local launcher reaps its ssh sessions and exits promptly on a
// trapped stop; it does not wait for the remote drain.
const LOCAL_STOP_EXIT_BOUND: Duration = Duration::from_secs(5);
// WO-209@v1: the launcher's ssh children end right after a stop of the launcher.
const SSH_CHILD_EXIT_BOUND: Duration = Duration::from_secs(5);
// WO-209: mirror of ServerAliveInterval on every long-lived session.
const SERVER_ALIVE_INTERVAL_SECS: u64 = 5;
// WO-209: mirror of ServerAliveCountMax on every long-lived session.
const SERVER_ALIVE_COUNT_MAX: u64 = 3;
// WO-209: mirror of the launcher's REMOTE_CONTROL_EXIT_GRACE for a closed lane.
const LANE_CLOSE_GRACE_SECS: u64 = 2;
// WO-209: headroom for a loaded host on the keepalive-driven local exit.
const SILENT_EXIT_HEADROOM_SECS: u64 = 5;
// WO-209: on a silent link ssh sends COUNT_MAX unanswered keepalives one interval
// apart and disconnects at the next check; then the launcher's lane grace.
const LOCAL_SILENT_EXIT_BOUND: Duration = Duration::from_secs(
    SERVER_ALIVE_INTERVAL_SECS * (SERVER_ALIVE_COUNT_MAX + 1)
        + LANE_CLOSE_GRACE_SECS
        + SILENT_EXIT_HEADROOM_SECS,
);
// WO-209: watch the real verdict FIFO through more than one probe interval.
const HEARTBEAT_OBSERVATION_BOUND: Duration = Duration::from_secs(7);
// WO-209: bound sshd startup and the fixture login probe.
const SSHD_START_BOUND: Duration = Duration::from_secs(10);
// WO-209: retry when another process takes the probed loopback port first.
const SSHD_PORT_ATTEMPTS: usize = 3;
// WO-209: bound the SIGKILL sweep of the fixture namespace on cleanup paths.
const NAMESPACE_SWEEP_BOUND: Duration = Duration::from_secs(2);
// WO-209: the throwaway login's uid/gid search starts here, spread by test pid.
const LOGIN_ID_BASE: u32 = 61_000;
// WO-209: width of the pid spread, so concurrent runs start apart.
const LOGIN_ID_SPREAD: u32 = 2_000;
// WO-209: lines of launcher output and sshd log quoted in a failure message.
const DIAGNOSTIC_TAIL_LINES: usize = 40;
// WO-209: the absolute tools the self-contained fixture runs.
const SSHD: &str = "/usr/sbin/sshd";
// WO-209: the OpenSSH client the fixture wrapper execs for `bulwark ssh`.
const SSH_CLIENT: &str = "/usr/bin/ssh";
// WO-209: generates the fixture host and client keys.
const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
// WO-209: runs the remote agent tree and the TCP relays.
const PYTHON3: &str = "/usr/bin/python3";
// WO-209: the remote privilege step `bulwark ssh` emits (sudo or sudo-rs).
const SUDO: &str = "/usr/bin/sudo";
// WO-209: the file the fixture namespace overlays; the bind mount needs it to exist.
const SUDOERS: &str = "/etc/sudoers";
// WO-209: known_hosts alias, so each case's relay port needs no new entry.
const SSH_HOST_ALIAS: &str = "bulwark-wo209";

// WO-209@v1: a pid is drained when it is gone or a reaped-pending zombie: a
// zombie executes nothing and holds no descriptors, so the tree has ended.
fn pid_drained(pid: i32) -> bool {
    // WO-209: an unsuccessful observer read proves exit only when the PID vanished.
    match fs::read_to_string(format!("/proc/{pid}/status")) {
        Ok(status) => status.lines().any(|line| {
            line.strip_prefix("State:")
                .is_some_and(|state| state.trim_start().starts_with('Z'))
        }),
        // WO-209: a task can disappear between opening and reading its procfs status.
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                || error.raw_os_error() == Some(libc::ESRCH) =>
        {
            true
        }
        Err(error) => panic!("read process {pid} status: {error}"),
    }
}

// WO-209@v1: the gate is the agent's parent (the worker drop execs in place).
fn parent_pid(pid: i32) -> i32 {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_else(|_| panic!("read /proc/{pid}/status"));
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            return rest.trim().parse().expect("numeric PPid");
        }
    }
    panic!("no PPid for pid {pid}");
}

// WO-209@v1: record the launcher's ssh children before killing only the launcher.
fn child_pids(pid: i32) -> Vec<i32> {
    let children = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap_or_else(|_| panic!("read children of {pid}"));
    children
        .split_whitespace()
        .map(|p| p.parse().expect("numeric child pid"))
        .collect()
}

// WO-209: the kernel's short command name, used to find where sshd hands off.
fn process_comm(pid: i32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        .to_string()
}

// WO-209: every live process and its parent, read once to walk a subtree.
fn process_parents() -> Vec<(i32, i32)> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse::<i32>().ok()?;
            let status = fs::read_to_string(entry.path().join("status")).ok()?;
            let parent = status
                .lines()
                .find_map(|line| line.strip_prefix("PPid:"))?
                .trim()
                .parse::<i32>()
                .ok()?;
            Some((pid, parent))
        })
        .collect()
}

// WO-209: the gate's whole login session below sshd: the remote shell, sudo, the
// gate, its crash watcher and every agent descendant that kept its parent link.
fn primary_session_pids(gate: i32) -> Vec<i32> {
    // WO-209: climb to the last ancestor below the sshd session process.
    let mut shell = gate;
    loop {
        let parent = parent_pid(shell);
        if parent <= 1 || process_comm(parent).starts_with("sshd") {
            break;
        }
        shell = parent;
    }
    let parents = process_parents();
    let mut session = vec![shell];
    let mut next = 0;
    while next < session.len() {
        let pid = session[next];
        session.extend(
            parents
                .iter()
                .filter(|(_, parent)| *parent == pid)
                .map(|(child, _)| *child),
        );
        next += 1;
    }
    session
}

// WO-209: the gate's environment, to confirm the dispatcher armed its watchdog.
fn process_environ(pid: i32) -> Vec<Vec<u8>> {
    fs::read(format!("/proc/{pid}/environ"))
        .unwrap_or_default()
        .split(|byte| *byte == 0)
        .map(<[u8]>::to_vec)
        .collect()
}

// WO-209: the mount namespace a live process is in; None once it has exited.
fn mount_namespace(pid: i32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/ns/mnt")).ok()
}

// WO-209: every live process in the fixture sshd's private mount namespace: all
// that the dispatch started on the "remote" side, sshd's own processes included.
fn namespace_members(namespace: &Path) -> Vec<i32> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| mount_namespace(*pid).as_deref() == Some(namespace))
        .collect()
}

// WO-209: name each surviving process in a failure message.
fn describe_pids(pids: &[i32]) -> String {
    pids.iter()
        .map(|pid| {
            let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let args = String::from_utf8_lossy(&cmdline).replace('\0', " ");
            format!("{pid} ({}) {}", process_comm(*pid), args.trim())
        })
        .collect::<Vec<_>>()
        .join("; ")
}

// WO-209: the last lines of a log for a failure message.
fn file_tail(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    let lines = text.lines().collect::<Vec<_>>();
    lines[lines.len().saturating_sub(DIAGNOSTIC_TAIL_LINES)..].join("\n")
}

// WO-209: read until the buffer is full or the file ends.
fn fill_from(file: &mut File, buf: &mut [u8]) -> usize {
    use std::io::Read;
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => panic!("read executable for comparison: {error}"),
        }
    }
    filled
}

// WO-209: compare the running gate's executable with the test build in chunks.
fn same_contents(left: &Path, right: &Path) -> bool {
    let mut left = File::open(left).unwrap_or_else(|e| panic!("open {}: {e}", left.display()));
    let mut right = File::open(right).unwrap_or_else(|e| panic!("open {}: {e}", right.display()));
    let mut left_chunk = vec![0u8; 1 << 20];
    let mut right_chunk = vec![0u8; 1 << 20];
    loop {
        let read = fill_from(&mut left, &mut left_chunk);
        if read != fill_from(&mut right, &mut right_chunk)
            || left_chunk[..read] != right_chunk[..read]
        {
            return false;
        }
        if read == 0 {
            return true;
        }
    }
}

// WO-209: set an exact mode regardless of the test process umask.
fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("chmod {mode:o} {}: {e}", path.display()));
}

// WO-209: a path for the async-signal-safe mount calls made before sshd's exec.
fn c_path(path: &Path) -> std::ffi::CString {
    std::ffi::CString::new(path.as_os_str().as_encoded_bytes().to_vec()).expect("path has no nul")
}

// WO-209: a host account file plus one fixture line, for the private namespace.
fn overlay(host: &str, extra: &str) -> String {
    let base = fs::read_to_string(host).unwrap_or_else(|e| panic!("read {host}: {e}"));
    let separator = if base.is_empty() || base.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    format!("{base}{separator}{extra}")
}

// WO-209: a uid/gid unused by the host account files and distinct from the worker.
fn unused_account_id(worker: u32) -> u32 {
    let mut used = std::collections::HashSet::new();
    for file in ["/etc/passwd", "/etc/group"] {
        let text = fs::read_to_string(file).unwrap_or_else(|e| panic!("read {file}: {e}"));
        for line in text.lines() {
            if let Some(id) = line.split(':').nth(2).and_then(|id| id.parse::<u32>().ok()) {
                used.insert(id);
            }
        }
    }
    let mut id = LOGIN_ID_BASE + std::process::id() % LOGIN_ID_SPREAD;
    while used.contains(&id) || id == worker {
        id += 1;
    }
    id
}

// WO-209: generate one passphrase-less ed25519 key pair.
fn generate_key(path: &Path, comment: &str) {
    let status = Command::new(SSH_KEYGEN)
        .args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f"])
        .arg(path)
        .stdin(Stdio::null())
        .status()
        .expect("run ssh-keygen");
    assert!(
        status.success(),
        "ssh-keygen {} failed: {status}",
        path.display()
    );
}

// WO-209: a free loopback port for sshd; a race with another binder is retried.
fn free_loopback_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind a loopback probe port")
        .local_addr()
        .expect("probe port address")
        .port()
}

// WO-209: run the relays and sshd only while the spawning test thread lives.
fn die_with_parent(command: &mut Command) {
    let parent = std::process::id() as libc::pid_t;
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // WO-209: refuse to run when the parent already died before prctl.
            if libc::getppid() != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
}

// WO-209: remove what a failed dispatch left in the remote run and deploy bases.
fn remove_dispatch_dirs(launcher: i32) {
    for base in ["/tmp", "/dev/shm"] {
        let Ok(entries) = fs::read_dir(base) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&format!("bulwark-remote-{launcher}-"))
                || name.starts_with(&format!(
                    "bulwark-deploy-{}-{launcher}-",
                    env!("CARGO_PKG_VERSION")
                ))
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

// WO-209: a self-contained loopback OpenSSH server for the stop proofs. It owns
// its keys, config, throwaway login and private mount namespace, and removes all
// of them on every exit path.
struct LoopbackSshd {
    // WO-209: fixture tree under /var/tmp: keys, config, engine copy, cases.
    root: PathBuf,
    // WO-209: the non-root uid the remote agent drops to (the sudo caller).
    worker_uid: u32,
    // WO-209: the throwaway SSH login, known only inside sshd's namespace.
    login: String,
    // WO-209: the login's uid and gid, unused on the host.
    login_id: u32,
    // WO-209: sshd's loopback port; the relays forward here.
    port: u16,
    // WO-209: the listener; every case's sessions are its descendants.
    sshd: Option<Child>,
    // WO-209: sshd's private mount namespace, the scope of every sweep.
    namespace: Option<PathBuf>,
    // WO-209: a privilege separation directory this fixture had to create.
    created_privsep: Option<PathBuf>,
    // WO-209: numbers the per-case directories.
    cases: Cell<usize>,
}

// WO-209: one loopback sshd serves the lifetime proofs.
impl LoopbackSshd {
    // WO-209: bring up the server and prove the login reaches the engine and sudo.
    fn new() -> Self {
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "run this root proof with sudo"
        );
        let worker_uid = std::env::var("SUDO_UID")
            .expect("SUDO_UID must name the non-root worker for this root proof")
            .parse::<u32>()
            .expect("SUDO_UID must be numeric");
        assert_ne!(worker_uid, 0, "the worker must be non-root");
        for (program, purpose) in [
            (SSHD, "the loopback OpenSSH server (openssh-server)"),
            (SSH_CLIENT, "the OpenSSH client that bulwark ssh runs"),
            (SSH_KEYGEN, "the fixture host and client keys"),
            (PYTHON3, "the remote agent tree and the TCP relays"),
            (SUDO, "the remote privilege step of the dispatch"),
            (SUDOERS, "the sudo policy the fixture namespace overlays"),
        ] {
            assert!(
                Path::new(program).is_file(),
                "{program} is required for {purpose}"
            );
        }
        let root = PathBuf::from(format!(
            "/var/tmp/bulwark-wo209-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create fixture root");
        let login_id = unused_account_id(worker_uid);
        // WO-209: from here on Drop removes everything, whichever step fails.
        let mut fixture = Self {
            login: format!(
                "bwk209-{}-{}",
                std::process::id(),
                NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
            ),
            root,
            worker_uid,
            login_id,
            port: 0,
            sshd: None,
            namespace: None,
            created_privsep: None,
            cases: Cell::new(0),
        };
        fixture.write_files();
        fixture.start();
        fixture.probe_login();
        fixture
    }

    // WO-209: keys, account overlays, the engine copy and the client wrapper.
    fn write_files(&self) {
        let root = &self.root;
        set_mode(root, 0o755);
        for dir in ["remote-bin", "local-bin", "ssh", "login-home"] {
            fs::create_dir(root.join(dir)).expect("create fixture directory");
            set_mode(&root.join(dir), 0o755);
        }
        std::os::unix::fs::chown(
            root.join("login-home"),
            Some(self.login_id),
            Some(self.login_id),
        )
        .expect("chown the login home");
        set_mode(&root.join("login-home"), 0o700);
        fs::write(root.join("protected"), b"protected\n").expect("write protected fixture");
        // WO-209: a copy, not a link: the login cannot traverse the build tree.
        fs::copy(
            env!("CARGO_BIN_EXE_bulwark"),
            root.join("remote-bin/bulwark"),
        )
        .expect("copy the test-built engine");
        set_mode(&root.join("remote-bin/bulwark"), 0o755);

        // WO-209: the login exists only in sshd's namespace; `*` is not a locked
        // password to sshd and makes PAM's account check skip the shadow file.
        fs::write(
            root.join("ssh/passwd"),
            overlay(
                "/etc/passwd",
                &format!(
                    "{login}:*:{id}:{id}:bulwark WO-209 loopback login:{home}:/bin/sh\n",
                    login = self.login,
                    id = self.login_id,
                    home = root.join("login-home").display()
                ),
            ),
        )
        .expect("write the passwd overlay");
        fs::write(
            root.join("ssh/group"),
            overlay(
                "/etc/group",
                &format!("{}:x:{}:\n", self.login, self.login_id),
            ),
        )
        .expect("write the group overlay");
        // WO-209: passwordless sudo for this login only; secure_path resolves
        // `sudo bulwark` (--deploy never) to the test-built engine copy.
        fs::write(
            root.join("ssh/sudoers"),
            format!(
                "Defaults secure_path=\"{}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n\
                 root ALL=(ALL:ALL) ALL\n\
                 {} ALL=(ALL:ALL) NOPASSWD: ALL\n",
                root.join("remote-bin").display(),
                self.login
            ),
        )
        .expect("write the sudoers overlay");
        std::os::unix::fs::chown(root.join("ssh/sudoers"), Some(0), Some(0))
            .expect("chown the sudoers overlay");
        set_mode(&root.join("ssh/sudoers"), 0o440);

        generate_key(&root.join("ssh/host_ed25519"), "bulwark-wo209-host");
        generate_key(&root.join("ssh/client_ed25519"), "bulwark-wo209-client");
        fs::copy(
            root.join("ssh/client_ed25519.pub"),
            root.join("ssh/authorized_keys"),
        )
        .expect("authorize the client key");
        set_mode(&root.join("ssh/authorized_keys"), 0o644);
        let host_key = fs::read_to_string(root.join("ssh/host_ed25519.pub"))
            .expect("read the host public key");
        fs::write(
            root.join("ssh/known_hosts"),
            format!("{SSH_HOST_ALIAS} {host_key}"),
        )
        .expect("pin the host key");

        // WO-209: route the verdict lane through its own relay so one case can
        // silence it alone; exec OpenSSH in place so PID checks see the client.
        let wrapper = format!(
            r#"#!/bin/sh
set -eu
# WO-209: record every session's options for the keepalive assertions.
printf '%s\n' "$*" >> "${{STOP_SSH_ARGV:-/dev/null}}"
port=$STOP_RELAY_PORT
for last do :; done
case "$last" in
  *'dd bs=1 of='*) port=${{STOP_VERDICT_RELAY_PORT:-$port}} ;;
esac
exec {SSH_CLIENT} -F /dev/null -p "$port" -i '{key}' -o IdentitiesOnly=yes \
  -o IdentityAgent=none -o UserKnownHostsFile='{known}' \
  -o GlobalKnownHostsFile=/dev/null -o HostKeyAlias={SSH_HOST_ALIAS} \
  -o BatchMode=yes "$@"
"#,
            key = root.join("ssh/client_ed25519").display(),
            known = root.join("ssh/known_hosts").display(),
        );
        fs::write(root.join("local-bin/ssh"), wrapper).expect("write the ssh wrapper");
        set_mode(&root.join("local-bin/ssh"), 0o755);
    }

    // WO-209: the temporary sshd config for the current port.
    fn write_config(&self) {
        let root = self.root.display();
        fs::write(
            self.root.join("ssh/sshd_config"),
            format!(
                "Port {port}\n\
                 ListenAddress 127.0.0.1\n\
                 AddressFamily inet\n\
                 HostKey {root}/ssh/host_ed25519\n\
                 PidFile {root}/ssh/sshd.pid\n\
                 AuthorizedKeysFile {root}/ssh/authorized_keys\n\
                 StrictModes no\n\
                 UsePAM no\n\
                 PasswordAuthentication no\n\
                 PubkeyAuthentication yes\n\
                 PermitRootLogin no\n\
                 AllowUsers {login}\n\
                 PermitTTY yes\n\
                 PermitUserEnvironment no\n\
                 X11Forwarding no\n\
                 AllowAgentForwarding no\n\
                 AllowTcpForwarding no\n\
                 UseDNS no\n\
                 PrintMotd no\n\
                 PrintLastLog no\n\
                 LogLevel VERBOSE\n\
                 SetEnv PATH={root}/remote-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n",
                port = self.port,
                login = self.login,
            ),
        )
        .expect("write the sshd config");
    }

    // WO-209: validate the config; create a missing privilege separation directory
    // once (the distribution's own path, named by sshd itself).
    fn check_config(&mut self) {
        let config = self.root.join("ssh/sshd_config");
        loop {
            let out = Command::new(SSHD)
                .arg("-t")
                .arg("-f")
                .arg(&config)
                .stdin(Stdio::null())
                .output()
                .expect("run sshd -t");
            if out.status.success() {
                return;
            }
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let missing = stderr
                .lines()
                .find_map(|line| {
                    line.split("Missing privilege separation directory: ")
                        .nth(1)
                })
                .map(|dir| PathBuf::from(dir.trim()));
            match missing {
                Some(dir) if self.created_privsep.is_none() && dir.is_absolute() => {
                    fs::create_dir(&dir).expect("create the sshd privilege separation directory");
                    set_mode(&dir, 0o755);
                    self.created_privsep = Some(dir);
                }
                _ => panic!("sshd rejected the fixture config:\n{stderr}"),
            }
        }
    }

    // WO-209: start sshd in a private mount namespace whose passwd, group and
    // sudoers carry the throwaway login; nothing is mounted on the host.
    fn start(&mut self) {
        let log_path = self.root.join("ssh/sshd.log");
        for _ in 0..SSHD_PORT_ATTEMPTS {
            self.port = free_loopback_port();
            self.write_config();
            self.check_config();
            let log = File::create(&log_path).expect("create the sshd log");
            let mut command = Command::new(SSHD);
            command
                .arg("-D")
                .arg("-e")
                .arg("-f")
                .arg(self.root.join("ssh/sshd_config"))
                .stdin(Stdio::null())
                .stdout(log.try_clone().expect("share the sshd log"))
                .stderr(log);
            let mounts = [
                (
                    c_path(&self.root.join("ssh/passwd")),
                    c_path(Path::new("/etc/passwd")),
                ),
                (
                    c_path(&self.root.join("ssh/group")),
                    c_path(Path::new("/etc/group")),
                ),
                (
                    c_path(&self.root.join("ssh/sudoers")),
                    c_path(Path::new(SUDOERS)),
                ),
            ];
            let root_dir = c_path(Path::new("/"));
            unsafe {
                command.pre_exec(move || {
                    if libc::unshare(libc::CLONE_NEWNS) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // WO-209: stop propagation first, so no bind mount reaches the host.
                    if libc::mount(
                        std::ptr::null(),
                        root_dir.as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    ) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    for (source, target) in &mounts {
                        if libc::mount(
                            source.as_ptr(),
                            target.as_ptr(),
                            std::ptr::null(),
                            libc::MS_BIND,
                            std::ptr::null(),
                        ) != 0
                        {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
            die_with_parent(&mut command);
            self.sshd = Some(command.spawn().expect("start the fixture sshd"));
            if self.wait_listening() {
                let pid = self.listener_pid();
                let namespace = mount_namespace(pid).expect("read the sshd mount namespace");
                assert_ne!(
                    Some(&namespace),
                    mount_namespace(std::process::id() as i32).as_ref(),
                    "the fixture sshd must run in a private mount namespace"
                );
                self.namespace = Some(namespace);
                return;
            }
            if let Some(mut sshd) = self.sshd.take() {
                let _ = sshd.wait();
            }
        }
        panic!(
            "sshd found no free loopback port in {SSHD_PORT_ATTEMPTS} attempts:\n{}",
            file_tail(&log_path)
        );
    }

    // WO-209: true once sshd listens; false when another binder took the port.
    fn wait_listening(&mut self) -> bool {
        let log_path = self.root.join("ssh/sshd.log");
        let listening = format!("Server listening on 127.0.0.1 port {}.", self.port);
        let deadline = Instant::now() + SSHD_START_BOUND;
        loop {
            let log = fs::read_to_string(&log_path).unwrap_or_default();
            if log.contains(&listening) {
                return true;
            }
            let exited = self
                .sshd
                .as_mut()
                .expect("sshd started")
                .try_wait()
                .expect("poll sshd");
            if let Some(status) = exited {
                if log.contains("Address already in use") {
                    return false;
                }
                panic!("the fixture sshd exited ({status}) before listening:\n{log}");
            }
            assert!(
                Instant::now() < deadline,
                "the fixture sshd did not listen within {SSHD_START_BOUND:?}:\n{log}"
            );
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    // WO-209: the listener stays across cases; sweeps never touch it.
    fn listener_pid(&self) -> i32 {
        self.sshd.as_ref().expect("sshd started").id() as i32
    }

    // WO-209: fail before any dispatch unless the login authenticates, resolves the
    // test-built engine on its own PATH and under sudo, and gets root from sudo -n.
    fn probe_login(&self) {
        let engine = self.root.join("remote-bin/bulwark");
        let out = Command::new(self.root.join("local-bin/ssh"))
            .arg(format!("{}@127.0.0.1", self.login))
            .arg("id -u; command -v bulwark; sudo -n sh -c 'id -u; command -v bulwark'")
            .env("STOP_RELAY_PORT", self.port.to_string())
            .stdin(Stdio::null())
            .output()
            .expect("run the fixture login probe");
        let expected = format!(
            "{}\n{}\n0\n{}\n",
            self.login_id,
            engine.display(),
            engine.display()
        );
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout) == expected,
            "the fixture login must reach the test-built engine directly and through sudo:\n\
             status {}\nstdout {:?}\nstderr {}\nsshd log:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
            file_tail(&self.root.join("ssh/sshd.log"))
        );
    }

    // WO-209: SIGKILL every process left in the fixture namespace, optionally
    // sparing the listener. Never panics: it runs on unwinding cleanup paths.
    fn sweep_namespace(&self, spare_listener: bool) {
        let Some(namespace) = self.namespace.as_ref() else {
            return;
        };
        let listener = self.sshd.as_ref().map(|sshd| sshd.id() as i32);
        let deadline = Instant::now() + NAMESPACE_SWEEP_BOUND;
        loop {
            let survivors = namespace_members(namespace)
                .into_iter()
                .filter(|pid| !(spare_listener && Some(*pid) == listener))
                .collect::<Vec<_>>();
            if survivors.is_empty() || Instant::now() >= deadline {
                return;
            }
            for pid in survivors {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    // WO-209: once the link is closed nothing the dispatch started may remain on
    // the remote side: lane readers and sshd's per-connection processes end too.
    fn assert_namespace_quiet(&self, bound: Duration, case: &SshCase<'_>, scenario: &str) {
        let namespace = self.namespace.as_ref().expect("sshd namespace recorded");
        let listener = self.listener_pid();
        let deadline = Instant::now() + bound;
        loop {
            let survivors = namespace_members(namespace)
                .into_iter()
                .filter(|pid| *pid != listener && !pid_drained(*pid))
                .collect::<Vec<_>>();
            if survivors.is_empty() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{scenario}: remote processes outlived the closed link by {bound:?}: {}\n{}",
                describe_pids(&survivors),
                case.diagnostics()
            );
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    // WO-209: a fresh directory per dispatch, with an agent the worker can run.
    fn new_case(&self) -> SshCase<'_> {
        let number = self.cases.get();
        self.cases.set(number + 1);
        let dir = self.root.join(format!("case-{number}"));
        fs::create_dir(&dir).expect("create case directory");
        fs::create_dir(dir.join("agent")).expect("create case agent directory");
        fs::create_dir(dir.join("home")).expect("create case launcher home");
        set_mode(&dir, 0o755);
        set_mode(&dir.join("agent"), 0o755);
        set_mode(&dir.join("home"), 0o700);
        fs::create_dir(dir.join("evidence")).expect("create evidence directory");
        std::os::unix::fs::chown(
            dir.join("evidence"),
            Some(self.worker_uid),
            Some(self.worker_uid),
        )
        .expect("chown evidence directory");
        set_mode(&dir.join("evidence"), 0o700);
        fs::write(dir.join("agent/stop-agent"), SSH_TREE_AGENT).expect("write the agent");
        set_mode(&dir.join("agent/stop-agent"), 0o755);
        SshCase {
            sshd: self,
            dir,
            launcher: Cell::new(None),
        }
    }
}

// WO-209: kill the server and everything it started, then remove every file.
impl Drop for LoopbackSshd {
    // WO-209: sweep the namespace before stopping the server.
    fn drop(&mut self) {
        self.sweep_namespace(false);
        if let Some(mut sshd) = self.sshd.take() {
            let _ = sshd.kill();
            let _ = sshd.wait();
        }
        // WO-209: only a directory this fixture created, and only while empty.
        if let Some(dir) = self.created_privsep.take() {
            let _ = fs::remove_dir(dir);
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

// WO-209: one dispatch against the fixture server and its own evidence.
struct SshCase<'a> {
    // WO-209: the shared server, login and engine copy.
    sshd: &'a LoopbackSshd,
    // WO-209: agent, evidence, launcher output, ssh argv log and integrity state.
    dir: PathBuf,
    // WO-209: lets a startup wait fail fast once the launcher has exited.
    launcher: Cell<Option<i32>>,
}

// WO-209: one dispatch through the loopback server.
impl SshCase<'_> {
    // WO-209: read case evidence; absent files read as empty.
    fn contents(&self, relative: &str) -> String {
        fs::read_to_string(self.dir.join(relative)).unwrap_or_default()
    }

    // WO-209: launcher output and the sshd log for any failure message.
    fn diagnostics(&self) -> String {
        format!(
            "launcher stdout (tail):\n{}\nlauncher stderr (tail):\n{}\nsshd log (tail):\n{}",
            file_tail(&self.dir.join("stdout")),
            file_tail(&self.dir.join("stderr")),
            file_tail(&self.sshd.root.join("ssh/sshd.log"))
        )
    }

    // WO-209: wait for evidence, failing fast if the launcher already exited.
    fn wait_for(&self, path: &Path, bound: Duration, what: &str) {
        let deadline = Instant::now() + bound;
        while !path.is_file() {
            if let Some(launcher) = self.launcher.get() {
                assert!(
                    !pid_drained(launcher),
                    "the launcher exited before {what}\n{}",
                    self.diagnostics()
                );
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {}\n{}",
                path.display(),
                self.diagnostics()
            );
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    // WO-209: the real `bulwark ssh` CLI with only flags the base already had, so
    // the same command replays at f2d6d6b for the RED.
    fn spawn_launcher(&self, deploy: &str, main_port: &str, verdict_port: &str) -> RunningCli {
        let sshd = self.sshd;
        let child = Command::new(env!("CARGO_BIN_EXE_bulwark"))
            .args([
                "ssh",
                &format!("{}@127.0.0.1", sshd.login),
                "--deploy",
                deploy,
            ])
            .arg("--allow-user-writable-engine")
            .args(["--worker-uid", &sshd.worker_uid.to_string()])
            .arg("--state")
            .arg(self.dir.join("state.toml"))
            .arg("--protect")
            .arg(sshd.root.join("protected"))
            .args(["--auto", "deny", "--"])
            .arg(self.dir.join("agent/stop-agent"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", sshd.root.join("local-bin").display()),
            )
            .env("HOME", self.dir.join("home"))
            .env("XDG_STATE_HOME", self.dir.join("home"))
            .env("STOP_RELAY_PORT", main_port)
            .env("STOP_VERDICT_RELAY_PORT", verdict_port)
            .env("STOP_SSH_ARGV", self.dir.join("ssh-argv"))
            .env("BULWARK_GATE_BINARY", env!("CARGO_BIN_EXE_bulwark"))
            .stdin(Stdio::null())
            .stdout(File::create(self.dir.join("stdout")).expect("capture launcher stdout"))
            .stderr(File::create(self.dir.join("stderr")).expect("capture launcher stderr"))
            .process_group(0)
            .spawn()
            .expect("start bulwark ssh over the loopback sshd");
        self.launcher.set(Some(child.id() as i32));
        RunningCli::new(child)
    }
}

// WO-209: on every exit path of a case, after the launcher's and relays' own
// guards have killed and reaped their groups: kill what the dispatch left in the
// fixture namespace (the listener stays for the next case) and remove the remote
// run and deploy directories.
struct CaseCleanup<'a> {
    // WO-209: the server whose namespace is swept.
    sshd: &'a LoopbackSshd,
    // WO-209: the launcher pid names this dispatch's remote directories.
    launcher: Option<i32>,
}

// WO-209: clean up one case on every exit path.
impl Drop for CaseCleanup<'_> {
    // WO-209: sweep the case's processes, then its directories.
    fn drop(&mut self) {
        self.sshd.sweep_namespace(true);
        if let Some(launcher) = self.launcher {
            remove_dispatch_dirs(launcher);
        }
    }
}

// WO-209: exercise the actual OpenSSH transports through an interruptible
// loopback TCP relay. Each accepted connection gets its own upstream socket.
const SSH_LINK_RELAY: &str = r#"
import os
import socket
import sys
import threading

def pump(source, destination):
    try:
        while True:
            data = source.recv(65536)
            if not data:
                return
            destination.sendall(data)
    except OSError:
        pass
    finally:
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def relay(client, port):
    with client, socket.create_connection(("127.0.0.1", port)) as server:
        reverse = threading.Thread(target=pump, args=(server, client))
        reverse.start()
        pump(client, server)
        reverse.join()

with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    path = sys.argv[2]
    with open(path + ".tmp", "w") as out:
        print(listener.getsockname()[1], file=out)
    os.rename(path + ".tmp", path)
    while True:
        client, _ = listener.accept()
        threading.Thread(target=relay, args=(client, int(sys.argv[1])), daemon=True).start()
"#;

// WO-209: keep all five workers alive until the gate drains them. The detached
// grandchild changes session and loses its original parent before the fault.
const SSH_TREE_AGENT: &str = r#"#!/usr/bin/python3 -I
import os
import signal
import sys

evidence = os.path.join(os.path.dirname(os.path.dirname(__file__)), "evidence")

def publish(role, value):
    target = os.path.join(evidence, role)
    with open(target + ".tmp", "w") as out:
        print(value, file=out)
    os.rename(target + ".tmp", target)

def park(role):
    publish(role + ".pid", os.getpid())
    while True:
        signal.pause()

signal.signal(signal.SIGTERM, signal.SIG_IGN)
signal.signal(signal.SIGHUP, signal.SIG_IGN)
publish("tty", int(os.isatty(sys.stdout.fileno())))

if os.fork() == 0:
    park("hup-child")
if os.fork() == 0:
    if os.fork() == 0:
        park("grandchild")
    park("branch")

intermediate = os.fork()
if intermediate == 0:
    os.setsid()
    if os.fork() != 0:
        os._exit(0)
    park("detached")

os.waitpid(intermediate, 0)
# WO-209: record the existing drain's grace signal and stay alive for escalation.
signal.signal(signal.SIGTERM, lambda *_: publish("forwarded-term", os.getpid()))
park("agent")
"#;

// WO-209: one relay in its own process group, so launcher signals cannot reach it.
fn start_relay(port_file: &Path, upstream: u16) -> RunningCli {
    let mut command = Command::new(PYTHON3);
    command
        .args(["-I", "-c", SSH_LINK_RELAY, &upstream.to_string()])
        .arg(port_file)
        .stdin(Stdio::null())
        .process_group(0);
    die_with_parent(&mut command);
    let relay = RunningCli::new(command.spawn().expect("start a loopback SSH relay"));
    wait_for_file(port_file, STARTUP_BOUND, "SSH relay listener");
    relay
}

// WO-209: independently observe each registered PID, including the reparented
// worker, and the kernel's complete membership list for that scope.
struct ObservedSshTree {
    // WO-209: verify the foreground agent receives SIGTERM before escalation.
    agent: i32,
    // WO-209: the gate is outside the worker cgroup but must also exit.
    gate: i32,
    // WO-209: retain all pre-fault identities for post-fault /proc checks.
    members: Vec<i32>,
    // WO-209: use kernel membership to detect workers missing from the fixture roster.
    scope: PathBuf,
}

// WO-209: watch the remote tree of one dispatch.
impl ObservedSshTree {
    // WO-209: establish fixture readiness entirely with evidence available at f2d6d6b.
    fn observe(case: &SshCase<'_>, pty: bool) -> Self {
        // WO-209: every worker publishes its PID after setting its signal behavior.
        let mut pids = Vec::new();
        for role in ["agent", "hup-child", "branch", "grandchild", "detached"] {
            // WO-209: wait for an atomic record from this specific worker.
            let record = format!("evidence/{role}.pid");
            case.wait_for(&case.dir.join(&record), STARTUP_BOUND, role);
            pids.push(
                case.contents(&record)
                    .trim()
                    .parse::<i32>()
                    .expect("worker PID"),
            );
        }
        assert_eq!(
            parent_pid(pids[1]),
            pids[0],
            "HUP-ignoring worker is a child"
        );
        assert_eq!(parent_pid(pids[2]), pids[0], "branch is a child");
        assert_eq!(
            parent_pid(pids[3]),
            pids[2],
            "grandchild belongs to the branch"
        );
        assert!(
            !pids.contains(&parent_pid(pids[4]))
                && unsafe { libc::getsid(pids[4]) } != unsafe { libc::getsid(pids[0]) },
            "double-forked worker must be reparented in a different session"
        );
        assert_eq!(
            case.contents("evidence/tty").trim(),
            if pty { "1" } else { "0" },
            "the agent's stdout must match the dispatch transport"
        );
        // WO-209: resolve the gate from the real worker parent, outside the transport.
        let agent = pids[0];
        // WO-209: independently watch the supervisor as well as its workers.
        let gate = parent_pid(agent);
        assert!(
            same_contents(
                Path::new(&format!("/proc/{gate}/exe")),
                Path::new(env!("CARGO_BIN_EXE_bulwark"))
            ),
            "the loopback dispatch must run the same gate build as the launcher"
        );
        // WO-209: the worker scope includes session leaders and reparented members.
        let membership =
            fs::read_to_string(format!("/proc/{}/cgroup", pids[0])).expect("read worker cgroup");
        // WO-209: locate the unified cgroup under the VM's standard mount point.
        let scope = Path::new("/sys/fs/cgroup").join(
            membership
                .lines()
                .find_map(|line| line.strip_prefix("0::/"))
                .expect("worker has a cgroup-v2 scope"),
        );
        pids.sort_unstable();
        // WO-209: compare fixture evidence to the kernel's independent enumeration.
        let mut members = Self::scope_members(&scope);
        members.sort_unstable();
        assert_eq!(
            members, pids,
            "enumerate the whole supervised tree before stop"
        );
        Self {
            agent,
            gate,
            members,
            scope,
        }
    }

    // WO-209: a removed scope was empty at removal; surface other read failures.
    fn scope_members(scope: &Path) -> Vec<i32> {
        match fs::read_to_string(scope.join("cgroup.procs")) {
            Ok(members) => members
                .lines()
                .map(|pid| pid.parse().expect("cgroup PID"))
                .collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!("read {}: {error}", scope.display()),
        }
    }

    // WO-209: one deadline from the fault covers the whole remote tree: every
    // scope member, every recorded worker, the gate's login session (shell, sudo,
    // gate, crash watcher) and the run directory its cleanup trap removes.
    fn assert_drained(
        &self,
        started: Instant,
        session: &[i32],
        remote_dir: &Path,
        case: &SshCase<'_>,
        scenario: &str,
    ) {
        loop {
            let mut live = Self::scope_members(&self.scope);
            live.extend(self.members.iter().chain(session).chain([&self.gate]));
            live.retain(|pid| !pid_drained(*pid));
            live.sort_unstable();
            live.dedup();
            let run_dir_left = remote_dir.exists();
            if live.is_empty() && !run_dir_left {
                return;
            }
            assert!(
                started.elapsed() <= REMOTE_STOP_BOUND,
                "{scenario}: remote tree outlived {REMOTE_STOP_BOUND:?} from the fault; \
                 live PIDs [{}]; run directory left: {run_dir_left}\n{}",
                describe_pids(&live),
                case.diagnostics()
            );
            std::thread::sleep(POLL_INTERVAL);
        }
    }
}

// WO-209: release the entire fixture scope even when a RED test panics.
impl Drop for ObservedSshTree {
    fn drop(&mut self) {
        // WO-209: scope-wide cleanup also reaches the double-forked worker.
        if self.scope.join("cgroup.events").is_file() {
            let _ = fs::write(self.scope.join("cgroup.kill"), b"1");
        }
        // WO-209: cover older VM kernels without cgroup.kill during fixture cleanup.
        if let Ok(members) = fs::read_to_string(self.scope.join("cgroup.procs")) {
            for pid in members.lines().filter_map(|pid| pid.parse().ok()) {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
    }
}

// WO-209: the stop and link faults, each against one fresh, genuine dispatch.
#[derive(Clone, Copy, Debug)]
enum SshFault {
    // WO-209: signal only the launcher PID, with the link intact.
    Local(i32),
    // WO-209: kill both relays: every TCP connection closes while the launcher runs.
    LinkCut,
    // WO-209: freeze both relays with the launcher left running: no byte, EOF or
    // hangup crosses, like traffic dropped on the wire.
    LinkSilent,
    // WO-209: freeze both relays, then SIGTERM the launcher: the stop is lost.
    LostStop,
    // WO-209: freeze only the verdict relay: the launcher stays attached and the
    // primary session healthy, but no echo reaches the gate.
    VerdictSilent,
}

// WO-209: wait for the kernel's group-stop notification before signaling the
// launcher. The relay's individual forwarding threads must also be stopped.
fn wait_for_relay_group_stop(pid: i32, started: Instant) {
    // WO-209: receive a stop status without blocking past the fault budget.
    let mut status = 0;
    loop {
        // WO-209: WUNTRACED reports a child after the threaded group stop completes.
        let result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG | libc::WUNTRACED) };
        if result == pid {
            assert!(libc::WIFSTOPPED(status), "TCP relay exited before freezing");
            return;
        }
        assert_eq!(result, 0, "poll TCP relay group stop");
        assert!(
            started.elapsed() < LOCAL_STOP_EXIT_BOUND,
            "TCP relay did not freeze"
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

// WO-209: silence one link: stop the relay and wait until every thread is stopped.
fn freeze_relay(relay: &RunningCli, started: Instant) {
    assert_eq!(
        unsafe { libc::kill(relay.process_group, libc::SIGSTOP) },
        0,
        "freeze a TCP relay"
    );
    wait_for_relay_group_stop(relay.process_group, started);
}

// WO-209: a frozen relay must still be frozen after the proof: the link went
// silent and never delivered a FIN or reset that the remote could act on.
fn assert_still_frozen(relay: &RunningCli, scenario: &str) {
    let status =
        fs::read_to_string(format!("/proc/{}/status", relay.process_group)).unwrap_or_default();
    assert!(
        status
            .lines()
            .any(|line| line.starts_with("State:") && line.contains("(stopped)")),
        "{scenario}: the silent link was not held for the whole proof (relay {} not stopped)",
        relay.process_group
    );
}

// WO-209: independently observe the remote verdict writer deliver a heartbeat
// and the gate drain its FIFO. The boolean is asserted after tree teardown so
// a baseline without heartbeat code reaches the stop assertion.
fn observe_verdict_heartbeat(gate: i32, remote_dir: &Path) -> bool {
    // WO-209: dd's exact operand identifies this dispatch's writer.
    let operand = format!("of={}/verdicts", remote_dir.display());
    // WO-209: open a non-consuming observer for the FIFO's queued-byte count.
    let lane = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(remote_dir.join("verdicts"))
        .expect("observe real verdict FIFO");
    // WO-209: watch through more than one nominal heartbeat interval.
    let until = Instant::now() + HEARTBEAT_OBSERVATION_BOUND;
    while Instant::now() < until {
        // WO-209: account only bytes actually written by the remote dd.
        let written = fs::read_dir("/proc")
            .expect("enumerate remote processes")
            .flatten()
            .find(|entry| {
                fs::read(entry.path().join("cmdline"))
                    .is_ok_and(|args| args.split(|b| *b == 0).any(|arg| arg == operand.as_bytes()))
            })
            .and_then(|entry| fs::read_to_string(entry.path().join("io")).ok())
            .and_then(|io| {
                io.lines()
                    .find_map(|line| line.strip_prefix("wchar: "))
                    .and_then(|value| value.parse::<usize>().ok())
            })
            .unwrap_or_default();
        // WO-209: a full heartbeat and a drained FIFO prove delivery and intake.
        let mut queued = -1;
        if written >= "# bulwark-keepalive 0\n".len()
            && unsafe { libc::ioctl(lane.as_raw_fd(), libc::FIONREAD, &mut queued) } == 0
            && queued == 0
            && !pid_drained(gate)
        {
            return true;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    false
}

// WO-209: until every saved ssh session has ended, or the bound passed; the
// survivors are reported after the tree assertion so they cannot mask a RED.
fn sessions_alive_after(sessions: &[i32], started: Instant, bound: Duration) -> Vec<i32> {
    loop {
        let live = sessions
            .iter()
            .copied()
            .filter(|pid| !pid_drained(*pid))
            .collect::<Vec<_>>();
        if live.is_empty() || started.elapsed() >= bound {
            return live;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

// WO-209: the launcher's exit status and when it came, or None past the bound.
fn launcher_exit_within(
    cli: &mut RunningCli,
    started: Instant,
    bound: Duration,
) -> Option<(ExitStatus, Duration)> {
    loop {
        if let Some(status) = cli.try_wait() {
            return Some((status, started.elapsed()));
        }
        if started.elapsed() >= bound {
            return None;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

// WO-209: exercise one fault against one fresh, genuine SSH dispatch. With
// `survive_first`, the healthy dispatch must first outlive a full stop bound.
fn real_ssh_stop_case(sshd: &LoopbackSshd, deploy: &str, fault: SshFault, survive_first: bool) {
    let scenario = format!("{deploy} {fault:?}");
    let case = sshd.new_case();
    // WO-209: declared first so it drops last, after the tree and process guards.
    let mut cleanup = CaseCleanup {
        sshd,
        launcher: None,
    };
    let mut main_relay = start_relay(&case.dir.join("main-relay.port"), sshd.port);
    let mut verdict_relay = start_relay(&case.dir.join("verdict-relay.port"), sshd.port);
    let mut cli = case.spawn_launcher(
        deploy,
        case.contents("main-relay.port").trim(),
        case.contents("verdict-relay.port").trim(),
    );
    cleanup.launcher = Some(cli.process_group);
    // WO-209: prove remote tty mode and all worker identities before injecting the fault.
    let tree = ObservedSshTree::observe(&case, deploy == "never");
    // WO-209: get the actual lane path from the running gate's argv, on either build.
    let gate_args = fs::read(format!("/proc/{}/cmdline", tree.gate)).expect("read gate argv");
    // WO-209: find the existing remote lane directory without using new launcher variables.
    let verdict = gate_args
        .split(|byte| *byte == 0)
        .skip_while(|arg| *arg != b"--verdict-in")
        .nth(1)
        .expect("gate verdict path");
    // WO-209: all remote lane processes can be located by this unique directory.
    let remote_dir = Path::new(std::str::from_utf8(verdict).expect("UTF-8 verdict path"))
        .parent()
        .expect("lane parent directory")
        .to_path_buf();
    // WO-209: establish that real transport delivered a heartbeat before losing it.
    let heartbeat_delivered = observe_verdict_heartbeat(tree.gate, &remote_dir);
    // WO-209: the dispatcher arms the documented window; asserted after the drain.
    let armed = format!("BULWARK_VERDICT_KEEPALIVE={LIVENESS_WINDOW_SECS}");
    let watchdog_armed = process_environ(tree.gate)
        .iter()
        .any(|entry| entry.as_slice() == armed.as_bytes());
    // WO-209: the whole login session that runs the gate, sampled before the fault.
    let session = primary_session_pids(tree.gate);
    // WO-209: save the real SSH children before signaling the launcher.
    let sessions = child_pids(cli.process_group);
    assert_eq!(
        sessions.len(),
        3,
        "primary, prompt and verdict SSH sessions established"
    );
    if survive_first {
        // WO-209: a healthy dispatch outlives the window and any drain it could start.
        let until = Instant::now() + REMOTE_STOP_BOUND;
        while Instant::now() < until {
            assert!(
                !pid_drained(tree.agent) && !pid_drained(tree.gate),
                "{scenario}: the liveness watchdog drained a LIVE dispatch\n{}",
                case.diagnostics()
            );
            assert!(
                !case.dir.join("evidence/forwarded-term").exists(),
                "{scenario}: the gate began draining a LIVE dispatch\n{}",
                case.diagnostics()
            );
            assert!(
                cli.try_wait().is_none(),
                "{scenario}: a live dispatch exited before the window elapsed\n{}",
                case.diagnostics()
            );
            std::thread::sleep(POLL_INTERVAL);
        }
    }
    // WO-209: count time from the fault, including local signal handling.
    let started = Instant::now();
    match fault {
        SshFault::Local(signal) => {
            assert_eq!(
                unsafe { libc::kill(cli.process_group, signal) },
                0,
                "signal launcher"
            );
        }
        SshFault::LinkCut => {
            for relay in [&main_relay, &verdict_relay] {
                assert_eq!(
                    unsafe { libc::kill(relay.process_group, libc::SIGKILL) },
                    0,
                    "cut a TCP link"
                );
            }
        }
        SshFault::LinkSilent | SshFault::LostStop => {
            freeze_relay(&main_relay, started);
            freeze_relay(&verdict_relay, started);
            assert!(
                cli.try_wait().is_none(),
                "{scenario}: launcher still attached when the link went silent"
            );
            if matches!(fault, SshFault::LostStop) {
                assert_eq!(
                    unsafe { libc::kill(cli.process_group, libc::SIGTERM) },
                    0,
                    "stop behind the silent link"
                );
            }
        }
        SshFault::VerdictSilent => {
            freeze_relay(&verdict_relay, started);
            assert!(
                cli.try_wait().is_none(),
                "{scenario}: launcher still attached when only the verdict lane went silent"
            );
        }
    }
    let local_stop = matches!(fault, SshFault::Local(_) | SshFault::LostStop);
    let launcher_bound = match fault {
        SshFault::LinkSilent | SshFault::VerdictSilent => LOCAL_SILENT_EXIT_BOUND,
        _ => LOCAL_STOP_EXIT_BOUND,
    };
    // WO-209: observe the local ssh children and the launcher in parallel, and
    // report them after the remote drain assertion so they cannot mask the leak.
    let (lingering_sessions, launcher_exit) = std::thread::scope(|scope| {
        let ssh_watch = scope.spawn(|| {
            if local_stop {
                sessions_alive_after(&sessions, started, SSH_CHILD_EXIT_BOUND)
            } else {
                Vec::new()
            }
        });
        let launcher_watch =
            scope.spawn(|| launcher_exit_within(&mut cli, started, launcher_bound));
        tree.assert_drained(started, &session, &remote_dir, &case, &scenario);
        (
            ssh_watch.join().expect("observe local SSH exit"),
            launcher_watch.join().expect("observe launcher exit"),
        )
    });
    assert!(
        lingering_sessions.is_empty(),
        "{scenario}: SSH children outlived {SSH_CHILD_EXIT_BOUND:?} after the local stop: {}",
        describe_pids(&lingering_sessions)
    );
    assert!(
        heartbeat_delivered,
        "{scenario}: the real SSH verdict FIFO received no echoed probe before the fault"
    );
    assert!(
        watchdog_armed,
        "{scenario}: the gate was not armed with the documented {LIVENESS_WINDOW_SECS}s window"
    );
    // WO-209: every drain is the gate's existing one: graceful SIGTERM, then kill.
    assert_eq!(
        case.contents("evidence/forwarded-term")
            .trim()
            .parse::<i32>()
            .ok(),
        Some(tree.agent),
        "{scenario}: the drain skipped the gate's graceful SIGTERM before escalation"
    );
    let (status, exited_after) = launcher_exit.unwrap_or_else(|| {
        panic!(
            "{scenario}: the launcher did not exit within {launcher_bound:?} of the fault\n{}",
            case.diagnostics()
        )
    });
    match fault {
        SshFault::Local(libc::SIGKILL) => assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "{scenario}: launcher died by SIGKILL ({exited_after:?})"
        ),
        SshFault::Local(signal) => assert_eq!(
            status.code(),
            Some(128 + signal),
            "{scenario}: launcher handled the local signal ({exited_after:?})"
        ),
        SshFault::LostStop => assert_eq!(
            status.code(),
            Some(128 + libc::SIGTERM),
            "{scenario}: launcher trapped the stop the link lost ({exited_after:?})"
        ),
        SshFault::LinkCut | SshFault::LinkSilent | SshFault::VerdictSilent => assert!(
            !status.success(),
            "{scenario}: a lost link must not end the dispatch as a success ({exited_after:?})"
        ),
    }
    if matches!(fault, SshFault::VerdictSilent) {
        // WO-209: with the primary session healthy, the gate's own drain report
        // reaches the attached launcher (stdout under -tt, stderr otherwise).
        let output = format!("{}{}", case.contents("stdout"), case.contents("stderr"));
        assert!(
            output.contains("draining the tree"),
            "{scenario}: the gate's graceful drain did not reach the attached launcher\n{}",
            case.diagnostics()
        );
    }
    // WO-209: every long-lived session carries the keepalive options.
    let argv = case.contents("ssh-argv");
    let interval = format!("ServerAliveInterval={SERVER_ALIVE_INTERVAL_SECS}");
    let count = format!("ServerAliveCountMax={SERVER_ALIVE_COUNT_MAX}");
    assert_eq!(
        argv.lines()
            .filter(|line| line.contains(&interval) && line.contains(&count))
            .count(),
        3,
        "{scenario}: primary, prompt and verdict sessions must carry the keepalive:\n{argv}"
    );
    // WO-209: show a silenced link never broke during the proof, then release it.
    match fault {
        SshFault::LinkSilent | SshFault::LostStop => {
            assert_still_frozen(&main_relay, &scenario);
            assert_still_frozen(&verdict_relay, &scenario);
        }
        SshFault::VerdictSilent => assert_still_frozen(&verdict_relay, &scenario),
        SshFault::Local(_) | SshFault::LinkCut => {}
    }
    for relay in [&mut main_relay, &mut verdict_relay] {
        unsafe {
            libc::kill(relay.process_group, libc::SIGKILL);
        }
        let _ = relay.wait(LOCAL_STOP_EXIT_BOUND);
    }
    sshd.assert_namespace_quiet(LANE_PROCESS_EXIT_BOUND, &case, &scenario);
}

// WO-209@v1: AC1 (pty): SIGTERM to ONLY the local bulwark pid ends the remote
// tree within the bound; the launcher exits 128+SIGTERM through its handler.
#[test]
#[ignore = "requires root, Linux fanotify/cgroup v2, openssh-server and python3"]
fn local_sigterm_drains_remote_tree_in_pty_mode() {
    let sshd = LoopbackSshd::new();
    real_ssh_stop_case(&sshd, "never", SshFault::Local(libc::SIGTERM), false);
}

// WO-209@v1: AC1 (streamed, no pty): the same stop bound without a remote tty —
// the drain cannot rely on SIGHUP, only on the liveness watchdog.
#[test]
#[ignore = "requires root, Linux fanotify/cgroup v2, openssh-server and python3"]
fn local_sigterm_drains_remote_tree_in_streamed_mode() {
    let sshd = LoopbackSshd::new();
    real_ssh_stop_case(&sshd, "shm", SshFault::Local(libc::SIGTERM), false);
}

// WO-209@v1: AC2 (pty): SIGKILL cannot run a handler — the ssh children must not
// outlive the launcher (Linux pdeathsig), and the remote tree still drains.
#[test]
#[ignore = "requires root, Linux fanotify/cgroup v2, openssh-server and python3"]
fn local_sigkill_drains_remote_tree_in_pty_mode() {
    let sshd = LoopbackSshd::new();
    real_ssh_stop_case(&sshd, "never", SshFault::Local(libc::SIGKILL), false);
}

// WO-209@v1: AC2 (streamed, no pty): the same SIGKILL bound on the no-pty lane.
#[test]
#[ignore = "requires root, Linux fanotify/cgroup v2, openssh-server and python3"]
fn local_sigkill_drains_remote_tree_in_streamed_mode() {
    let sshd = LoopbackSshd::new();
    real_ssh_stop_case(&sshd, "shm", SshFault::Local(libc::SIGKILL), false);
}

// WO-209@v1: AC3: a silent connection loss (keepalives stop, no EOF anywhere)
// drains the remote tree within the keepalive bound while the local launcher
// is still alive and attached — the drain is liveness-driven, not transport-driven.
// WO-209: over real ssh only the verdict connection goes silent here, so the
// gate's own drain report still reaches the attached launcher.
#[test]
#[ignore = "requires root, Linux fanotify/cgroup v2, openssh-server and python3"]
fn silent_connection_loss_drains_remote_tree() {
    let sshd = LoopbackSshd::new();
    real_ssh_stop_case(&sshd, "never", SshFault::VerdictSilent, false);
}

// WO-209@v1: the watchdog must NOT drain a live dispatch: heartbeats keep the
// lane fresh past the whole silence window. Also pins the keepalive options on
// every ssh session. Ends with a real stop to prove the bound still applies.
#[test]
#[ignore = "requires root, Linux fanotify/cgroup v2, openssh-server and python3"]
fn live_dispatch_survives_the_keepalive_window() {
    let sshd = LoopbackSshd::new();
    real_ssh_stop_case(&sshd, "never", SshFault::Local(libc::SIGTERM), true);
}

// WO-209: put the observation that reproduces the leak at the baseline first,
// then SIGINT, a cut link and a silent link with the launcher left running.
#[test]
#[ignore = "requires root, Linux fanotify/cgroup v2, openssh-server and python3"]
fn real_ssh_stop_drains_entire_pty_tree() {
    let sshd = LoopbackSshd::new();
    for fault in [
        SshFault::LostStop,
        SshFault::Local(libc::SIGINT),
        SshFault::LinkCut,
        SshFault::LinkSilent,
    ] {
        real_ssh_stop_case(&sshd, "never", fault, false);
    }
}

// WO-209: repeat the stop and link cases with the streamed, no-tty gate.
#[test]
#[ignore = "requires root, Linux fanotify/cgroup v2, openssh-server and python3"]
fn real_ssh_stop_drains_entire_streamed_tree() {
    let sshd = LoopbackSshd::new();
    for fault in [
        SshFault::LostStop,
        SshFault::Local(libc::SIGINT),
        SshFault::LinkCut,
        SshFault::LinkSilent,
    ] {
        real_ssh_stop_case(&sshd, "shm", fault, false);
    }
}
