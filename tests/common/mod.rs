//! Shared helpers for the root (fanotify) integration tests.

use std::fs;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

// WO-328@v2: re-enter one test under a watchdog that survives the original harness.
#[allow(dead_code)] // Only the integrity suite uses this runner.
pub fn isolated_integrity_test(name: &str) -> bool {
    #[cfg(not(target_os = "linux"))]
    panic!("{name} requires Linux mount and PID namespaces");

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;

        // WO-328@v2: run the body only after namespace setup has execed the child harness.
        const CHILD: &str = "INTEGRITY_TEST_NAMESPACE";
        if std::env::var_os(CHILD).is_some_and(|child| child == name) {
            assert_eq!(std::process::id(), 1, "expected private PID namespace init");
            return true;
        }

        // WO-328@v2: select exactly one scenario in the child harness.
        let (_, test) = name.split_once("::").expect("qualified test name");
        // WO-350@v1: mount cgroup2 on a fresh path, then release the staging mount and directory after binding it.
        // WO-328@v2: set up the namespace's cgroup view and unmarked workspace before re-entry.
        const SETUP: &str = r#"
mount -t tmpfs -o size=16m tmpfs /dev/shm
mkdir /dev/shm/cgroup
mount -t cgroup2 none /dev/shm/cgroup
mount --bind /dev/shm/cgroup /sys/fs/cgroup
umount /dev/shm/cgroup
rmdir /dev/shm/cgroup
test "$(stat -c %i /sys/fs/cgroup)" = "$INTEGRITY_CGROUP_INODE"
exec "$@"
"#;
        // WO-328@v2: put the namespace init and all gates, workers and watchers in one cgroup tree.
        const ENTER: &str = r#"
# Verify the private cgroup mount against the test subtree's inode.
INTEGRITY_CGROUP_INODE=$(stat -c %i "$1")
export INTEGRITY_CGROUP_INODE
printf '%s\n' "$$" > "$1/cgroup.procs"
shift
exec unshare --mount --propagation private --mount-proc --cgroup --pid --fork \
    --kill-child=SIGKILL -- sh -ceu "$@"
"#;
        // WO-328@v2: keep the deadline and emergency cleanup outside the namespace and test harness.
        const WATCH: &str = r#"
# Separate the nested gate scopes even when namespace PIDs repeat.
scope=$(mktemp -d /sys/fs/cgroup/integrity-test.XXXXXXXX)
# Kill the entire test cgroup tree and wait for it to drain before removal.
cleanup() {
    if [ -e "$scope/cgroup.kill" ]; then
        printf '1\n' > "$scope/cgroup.kill"
    fi
    timeout 5s sh -c '
        until find "$1" -depth -type d -exec rmdir {} + 2>/dev/null; do sleep 0.05; done
    ' sh "$scope"
}
trap cleanup EXIT
test -w "$scope/cgroup.kill"
enter=$1
shift
# Killing unshare kills namespace init and thus every process in its PID namespace.
timeout --foreground --signal=KILL 90s sh -ceu "$enter" sh "$scope" "$@"
"#;
        // WO-328@v2: start a dedicated watchdog process for the selected test.
        let mut watchdog = Command::new("sh");
        watchdog
            .args(["-ceu", WATCH, "sh", ENTER, SETUP, "sh"])
            .arg(std::env::current_exe().expect("locate test harness"))
            .args(["--exact", test, "--include-ignored", "--nocapture"])
            .env(CHILD, name);
        // WO-328@v2: detach the watchdog from harness process-group signals before it starts work.
        unsafe {
            watchdog.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // WO-328@v2: timeouts, setup failures and child assertion failures all fail the outer test.
        let status = watchdog.status().expect("launch isolation watchdog");
        assert!(
            status.success(),
            "{name} isolation or scenario failed: {status}"
        );
        false
    }
}

// WO-158@v1: bound cleanup while the crash watcher empties a killed run's scope.
const SCOPE_CLEANUP_BOUND: Duration = Duration::from_secs(10);
// WO-158@v1: avoid a busy loop while waiting for the cgroup state to settle.
const SCOPE_CLEANUP_POLL: Duration = Duration::from_millis(10);
// WO-158@v1: bound retries while killed processes release the test filesystem.
const TESTFS_UNMOUNT_BOUND: Duration = Duration::from_secs(10);
// WO-158@v1: retry transiently busy unmounts without a busy loop.
const TESTFS_UNMOUNT_POLL: Duration = Duration::from_millis(10);

// WO-158@v1: retry transient cleanup failures only until the bounded deadline.
fn retry_unmount<F>(bound: Duration, poll: Duration, mut attempt: F) -> Result<(), String>
where
    F: FnMut() -> Result<(), String>,
{
    let deadline = Instant::now() + bound;
    loop {
        match attempt() {
            Ok(()) => return Ok(()),
            Err(error) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(error);
                }
                std::thread::sleep(poll.min(remaining));
            }
        }
    }
}

// WO-158@v1: preserve the final command error for bounded Drop diagnostics.
fn unmount_once(path: &Path) -> Result<(), String> {
    let output = Command::new("umount")
        .arg(path)
        .output()
        .map_err(|error| format!("cannot run umount: {error}"))?;
    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr = stderr.trim();
    if stderr.is_empty() {
        Err(format!("umount exited with {}", output.status))
    } else {
        Err(stderr.to_string())
    }
}

// WO-158@v1: distinguish a lingering mount from an already-detached fixture.
fn testfs_is_mounted(path: &Path) -> Result<bool, String> {
    let path = path
        .to_str()
        .ok_or_else(|| format!("mount path is not UTF-8: {}", path.display()))?;
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|error| format!("cannot read /proc/self/mountinfo: {error}"))?;
    Ok(mountinfo
        .lines()
        .any(|line| line.split_whitespace().nth(4) == Some(path)))
}

/// A test-owned tmpfs mount. Protected and allowed fixtures live here so
/// `FAN_MARK_FILESYSTEM` marks only this filesystem — never the root filesystem
/// — and the unmount leaves nothing behind. Root only (the `mount` call).
// WO-154@v1: isolate permission-loop tests from unrelated host filesystems.
// WO-155@v1: remove supervised-tree fixtures when each gate test ends.
pub struct TestFs {
    pub root: PathBuf,
}

// WO-154@v1: provide an isolated filesystem for permission-loop tests.
// WO-155@v1: own cleanup of supervised-tree fixtures as one resource.
impl TestFs {
    // WO-154@v1: mount only the filesystem exercised by each gate test.
    // WO-155@v1: give each supervised-tree test a distinct fixture root.
    pub fn new(tag: &str) -> Self {
        let root = PathBuf::from(format!(
            "/var/tmp/bulwark-testfs-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).expect("create test fs dir");
        let st = Command::new("mount")
            .args([
                "-t",
                "tmpfs",
                "tmpfs",
                "-o",
                "size=16m",
                root.to_str().unwrap(),
            ])
            .status()
            .expect("run mount");
        assert!(st.success(), "tmpfs mount of {} failed", root.display());
        TestFs { root }
    }

    /// A fixture path on this test filesystem.
    // WO-154@v1: keep protected and allowed paths on the isolated mount.
    // WO-155@v1: keep supervised-tree artifacts under the owned fixture root.
    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

// WO-154@v1: release the isolated permission-loop filesystem after each test.
// WO-155@v1: tear down supervised-tree fixtures even on unwinding.
impl Drop for TestFs {
    // WO-154@v1: unmount before removing the permission-loop fixture root.
    // WO-155@v1: leave no mounted supervised-tree fixture behind.
    fn drop(&mut self) {
        // WO-158@v1: wait for killed processes to release the mount before removal.
        match retry_unmount(TESTFS_UNMOUNT_BOUND, TESTFS_UNMOUNT_POLL, || {
            unmount_once(&self.root)
        }) {
            Ok(()) => {
                let _ = fs::remove_dir_all(&self.root);
            }
            Err(unmount_error) => match testfs_is_mounted(&self.root) {
                Ok(true) => eprintln!(
                    "[bulwark] test filesystem {} remained mounted after {:?}: {unmount_error}",
                    self.root.display(),
                    TESTFS_UNMOUNT_BOUND
                ),
                Ok(false) => {}
                Err(mount_error) => eprintln!(
                    "[bulwark] could not verify test filesystem {} after {:?}: {mount_error}; last umount error: {unmount_error}",
                    self.root.display(),
                    TESTFS_UNMOUNT_BOUND
                ),
            },
        }
    }
}

/// Owns a gate that a test deliberately kills and removes its abandoned cgroup
/// scope only after the kernel reports that the scope is empty.
// WO-158@v1: clean hard-kill test resources on success and unwinding paths.
pub struct HardKillScopeGuard {
    gate: Child,
    scope: PathBuf,
}

// WO-158@v1: make existing gate assertions use the cleanup owner transparently.
impl Deref for HardKillScopeGuard {
    type Target = Child;

    fn deref(&self) -> &Self::Target {
        &self.gate
    }
}

// WO-158@v1: preserve mutable Child operations while the guard owns cleanup.
impl DerefMut for HardKillScopeGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.gate
    }
}

// WO-158@v1: bind each cleanup guard to the cgroup named for its gate pid.
impl HardKillScopeGuard {
    pub fn new(gate: Child) -> Self {
        let scope = PathBuf::from(format!("/sys/fs/cgroup/bulwark.run-{}", gate.id()));
        HardKillScopeGuard { gate, scope }
    }
}

// WO-158@v1: recognize only explicit cgroup-v2 emptiness proof.
fn scope_is_empty(events: &str) -> bool {
    events.lines().any(|line| line.trim() == "populated 0")
}

// WO-158@v1: finish all hard-kill cleanup before the enclosing TestFs unmounts.
impl Drop for HardKillScopeGuard {
    fn drop(&mut self) {
        let mut failures = Vec::new();

        match self.gate.try_wait() {
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => {
                if let Err(error) = self.gate.kill() {
                    failures.push(format!("cannot kill gate {}: {error}", self.gate.id()));
                }
                if let Err(error) = self.gate.wait() {
                    failures.push(format!("cannot reap gate {}: {error}", self.gate.id()));
                }
            }
        }

        if self.scope.exists() {
            let deadline = Instant::now() + SCOPE_CLEANUP_BOUND;
            let events_path = self.scope.join("cgroup.events");
            let mut empty = false;
            let mut gone = false;
            let mut last_observation = String::new();

            while Instant::now() < deadline {
                match fs::read_to_string(&events_path) {
                    Ok(events) => {
                        last_observation = events;
                        if scope_is_empty(&last_observation) {
                            empty = true;
                            break;
                        }
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::NotFound && !self.scope.exists() =>
                    {
                        gone = true;
                        break;
                    }
                    Err(error) => last_observation = format!("read failed: {error}"),
                }
                std::thread::sleep(SCOPE_CLEANUP_POLL);
            }

            if empty && !gone {
                let remove_deadline = Instant::now() + SCOPE_CLEANUP_BOUND;
                while Instant::now() < remove_deadline {
                    if fs::remove_dir(&self.scope).is_ok() || !self.scope.exists() {
                        break;
                    }
                    std::thread::sleep(SCOPE_CLEANUP_POLL);
                }
            }

            if !gone && self.scope.exists() {
                failures.push(format!(
                    "scope {} was not removed after empty proof; last cgroup.events: {:?}",
                    self.scope.display(),
                    last_observation
                ));
            }
        }

        if !failures.is_empty() {
            let message = failures.join("; ");
            if std::thread::panicking() {
                eprintln!("[bulwark] hard-kill cleanup failed: {message}");
            } else {
                panic!("hard-kill cleanup failed: {message}");
            }
        }
    }
}

/// WO-311: the production-lane engine for the remote suites — a root-owned,
/// non-writable copy of the test-built binary, installed where the remote
/// login PATH and sudo secure_path resolve `bulwark` (`/usr/local/bin`). With
/// `--deploy never` the gate then runs exactly the binary under test (a fresh
/// copy per dispatch, never a stale installed release) and passes the
/// root-launch ownership guard WITHOUT the `--allow-user-writable-engine`
/// waiver. `nullbot@localhost` shares this host, so the install is a local
/// filesystem operation performed by the root test process.
// Not every suite that includes `common` uses this fixture.
#[allow(dead_code)]
pub struct RootEngine {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

// WO-311: install the root-owned engine copy and remove only that copy on drop.
#[allow(dead_code)]
impl RootEngine {
    // WO-311: install the binary under test where production engines live.
    pub fn install() -> Self {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "RootEngine::install requires root (run the suite as root or under plain sudo)"
        );
        let path = PathBuf::from("/usr/local/bin/bulwark");
        assert!(
            fs::symlink_metadata(&path).is_err(),
            "{} already exists; the remote suites need a clean `bulwark` on the \
             remote PATH — remove the stale install first (never clobber it)",
            path.display()
        );
        // The destination dir must exist and be root-owned; create it if absent.
        let bin_dir = Path::new("/usr/local/bin");
        if !bin_dir.exists() {
            fs::create_dir_all(bin_dir).expect("create /usr/local/bin");
            std::os::unix::fs::chown(bin_dir, Some(0), Some(0)).expect("chown /usr/local/bin");
            fs::set_permissions(bin_dir, fs::Permissions::from_mode(0o755))
                .expect("chmod /usr/local/bin");
        }
        // Verify the ancestor chain the way the engine guard does: every
        // component root-owned and not group/other-writable, or a non-root uid
        // could swap the engine out from under the next root launch.
        for ancestor in ["/usr/local/bin", "/usr/local", "/usr", "/"] {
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
        fs::copy(env!("CARGO_BIN_EXE_bulwark"), &path)
            .expect("copy the test-built engine to /usr/local/bin/bulwark");
        std::os::unix::fs::chown(&path, Some(0), Some(0)).expect("chown engine root:root");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod engine 0755");
        let meta = fs::metadata(&path).expect("stat installed engine");
        assert_eq!(meta.uid(), 0, "installed engine must be root-owned");
        assert_eq!(
            meta.mode() & 0o777,
            0o755,
            "installed engine must be mode 0755"
        );
        RootEngine {
            path,
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

// WO-311: remove only the copy this fixture installed; if it was replaced
// mid-test, leave the replacement alone and say so.
#[allow(dead_code)]
impl Drop for RootEngine {
    // WO-311: remove only the file this fixture created.
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        match fs::metadata(&self.path) {
            Ok(meta) if meta.dev() == self.dev && meta.ino() == self.ino => {
                let _ = fs::remove_file(&self.path);
            }
            Ok(_) => eprintln!(
                "[bulwark] {} was replaced during the test; not removing it",
                self.path.display()
            ),
            Err(_) => {}
        }
    }
}

// WO-222@v2: keep execution evidence outside the collided directory so cleanup cannot erase it.
fn remote_directory_canary(parent: &Path) -> String {
    // WO-222@v2: embed the marker path so the canary works with a different cwd or environment.
    let marker = parent.join("canary-ran");
    // WO-222@v2: quote the scratch path for the canary's shell.
    let marker = marker.to_str().unwrap().replace('\'', "'\\''");
    format!("#!/bin/sh\nprintf 'started\\n' > '{marker}'\n")
}

// WO-222@v2: exercise existing-path refusals with inert entries and record every reservation.
// WO-340@v2: superseded: directory and link collisions now hold executable canaries that record any launch.
// WO-348@v1: also replace a staged gate between two connections, and launch one without sudo.
#[allow(dead_code)] // Only the remote deploy and hardened suites need transport fixtures.
pub fn remote_directory_fixture(root: &Path, real_ssh: bool) -> Command {
    use std::os::unix::fs::PermissionsExt;

    // WO-222@v2: use an executable scratch parent for simulated shared memory and tmp.
    let parent = root.join("parent");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o1777)).unwrap();
    // WO-222@v2: the link target only holds a sentinel and belongs to the other UID on the VM.
    // WO-340@v2: superseded: the link target holds the sentinel and both executable canaries.
    let foreign = parent.join("foreign");
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("sentinel"), "untouched").unwrap();
    // WO-222@v2: either remote executable name must leave the same evidence when started.
    let canary = remote_directory_canary(&parent);
    for name in ["bulwark", "bulwark-loader"] {
        // WO-222@v2: install the canary with the same mode as the remote executable.
        let path = foreign.join(name);
        fs::write(&path, &canary).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    if real_ssh {
        // WO-222@v2: let the fixture UID traverse the scratch root to its sentinel.
        fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Command::new("chown")
            .args(["-R", "nobody"])
            .arg(&foreign)
            .status()
            .unwrap()
            .success());
    }

    // WO-222@v2: supply the same transport interception to VM and unprivileged tests.
    let ssh = root.join("ssh");
    // WO-348@v1: hold every remote command in a file of its own.
    fs::create_dir(root.join("sent")).unwrap();
    fs::write(
        &ssh,
        r#"#!/bin/sh
set -eu
for command do :; done
printf '\n--ssh-command--\n%s\n' "$command" >> "$DIR_FIXTURE/commands"
# WO-348@v1: a gate and its lanes connect at the same time, and here their commands cannot mix.
printf '%s\n' "$command" > "$(mktemp "$DIR_FIXTURE/sent/XXXXXX")"
case "$command" in
    *__memfd-probe*|*'sudo -n "$d/probe"'*)
        printf '%s\n' "$command" >> "$DIR_FIXTURE/probes"
        [ "$REAL_SSH" = yes ] || exit 0
        PATH=$REAL_PATH exec ssh "$@";;
esac
if [ "$REAL_SSH" = no ]; then
    case "$command" in
        'uname -s -m') printf 'Linux %s\n' "$(uname -m)"; exit 0;;
        'command -v bulwark') echo bulwark; exit 0;;
        # WO-222@v2: resolve consent identities and close auxiliary lanes without a gate.
        # WO-348@v1: a test without root has to be the worker itself, so it names the login uid.
        'id -u') echo "$LOGIN_UID"; exit 0;;
        *'getent passwd'*) echo 60000; exit 0;;
        *'stream only the verified existing prompt FIFO'*|*'conv=nocreat'*) exit 0;;
        *landlock-check*) case "$command" in *bulwark-deploy-*) ;; *) exit 0;; esac;;
    esac
    # WO-348@v1: dist reports a path that is mapped already, so never map the scratch root itself.
    command=$(printf '%s\n' "$command" | sed -E -e "s@$DIR_FIXTURE@%FIXTURE%@g" \
        -e "s@/dev/shm|/tmp@%FIXTURE%/parent@g" -e "s@%FIXTURE%@$DIR_FIXTURE@g")
    create_entry() { "$@"; }
    # WO-348@v1: without a second user, only its mode tells a replacement from the staged directory.
    foreign_mode=755
else
    create_entry() { runuser -u nobody -- "$@"; }
    # WO-348@v1: with a second user, only its owner does.
    foreign_mode=700
fi
# WO-348@v1: before the chosen command, another program takes the place of each staged gate.
if [ -n "$REPLACE_BEFORE" ] && [ -f "$DIR_FIXTURE/paths" ]; then
    case "$command" in *"$REPLACE_BEFORE"*)
        for staged in $(grep /bulwark-deploy- "$DIR_FIXTURE/paths"); do
            rm -rf "$staged"
            create_entry cp -Rp "$DIR_FIXTURE/parent/foreign" "$staged"
            # WO-348@v1: dist starts its program from a directory below the staged one.
            nested=$(printf '%s\n' "$command" | grep -oE "$staged/[^/ ]+/bulwark" | head -n 1)
            [ -z "$nested" ] || create_entry cp -Rp "$DIR_FIXTURE/parent/foreign" "${nested%/bulwark}"
            create_entry chmod "$foreign_mode" "$staged"
            printf '%s\n' "$staged" >> "$DIR_FIXTURE/replaced"
        done;;
    esac
fi
# WO-348@v1: let the chosen command find a run directory of another owner, with links for key files.
if [ -n "$REPLACE_RUN_BEFORE" ] && [ ! -f "$DIR_FIXTURE/replaced-run" ]; then
    case "$command" in *"$REPLACE_RUN_BEFORE"*)
        run=$(grep /bulwark-remote- "$DIR_FIXTURE/paths")
        rm -rf "$run"
        create_entry mkdir -m 700 "$run" "$run/hivebus"
        for name in architect.pub worker.seed; do
            create_entry ln -s "$DIR_FIXTURE/marker-$name" "$run/hivebus/$name"
        done
        printf '%s\n' "$run" > "$DIR_FIXTURE/replaced-run";;
    esac
fi
# WO-222@v2: capture consent's standalone run reservation as well as scripted mkdir.
# WO-348@v1: a launch that stages its own gate reserves two directories, so take all of them.
for dir in $(printf '%s\n' "$command" | awk '/^if ! mkdir -m 700 / {sub(/;$/, "", $6); print $6} /^mkdir -m 700 / {print $4} /^mkdir -p / {print $3}'); do
    printf '%s\n' "$dir" >> "$DIR_FIXTURE/paths"
    case "$dir" in
        */bulwark-deploy-*) kind=deploy;;
        */bulwark-remote-*) kind=run;;
        *) exit 92;;
    esac
    # WO-222@v2: authorize cleanup only after consent's standalone run reservation succeeds.
    if [ "$REAL_SSH" = no ] && [ "$COLLISION_PATH" = deploy ] &&
        [ "$kind" = run ] && [ "$command" = "mkdir -m 700 $dir" ]; then
        /bin/sh -c "$command"
        printf '%s\n' "$dir" > "$DIR_FIXTURE/owned-run"
        exit 0
    fi
    if [ "$kind" = "$COLLISION_PATH" ]; then
        case "$COLLISION" in
            dir)
                # WO-222@v2: reproduce a writable directory planted by a foreign UID on the VM.
                if [ "$REAL_SSH" = yes ]; then
                    create_entry mkdir -m 777 "$dir"
                else
                    create_entry mkdir -m 700 "$dir"
                fi
                # WO-222@v2: copy the executable canaries with their modes into the collision.
                create_entry cp -p "$DIR_FIXTURE/parent/foreign/sentinel" \
                    "$DIR_FIXTURE/parent/foreign/bulwark" \
                    "$DIR_FIXTURE/parent/foreign/bulwark-loader" "$dir/";;
            file)
                create_entry cp "$DIR_FIXTURE/parent/foreign/sentinel" "$dir";;
            link)
                create_entry ln -s "$DIR_FIXTURE/parent/foreign" "$dir";;
        esac
    fi
done
if [ "$REAL_SSH" = yes ]; then
    PATH=$REAL_PATH exec ssh "$@"
fi
exec /bin/sh -c "$command"
"#,
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    // WO-222@v2: record unexpected transfer or privileged execution in fake transports.
    for name in ["sudo", "scp", "curl"] {
        let path = root.join(name);
        if real_ssh {
            break;
        }
        // WO-222@v2: simulate sudo cleanup of exactly the owned run path and log all other calls.
        fs::write(
            &path,
            r#"#!/bin/sh
# WO-222@v2: refuse to exempt any cleanup that includes a second or foreign path.
if [ "${0##*/}" = sudo ] && [ "$#" -eq 4 ] &&
    [ "$1" = -n ] && [ "$2" = rm ] && [ "$3" = -rf ] &&
    [ -f "$DIR_FIXTURE/owned-run" ] &&
    [ "$4" = "$(cat "$DIR_FIXTURE/owned-run")" ]; then
    exec rm -rf -- "$4"
fi
# WO-348@v1: a test that launches a staged gate needs every rung to deliver and start one.
if [ "$RUN_STAGED" = yes ]; then
    case "${0##*/}" in
        sudo)
            [ "$1" != -n ] || shift
            exec "$@";;
        scp)
            for to do :; done
            exec cp "$DIR_FIXTURE/gate" "$DIR_FIXTURE/parent${to#*:/tmp}";;
        curl)
            # WO-348@v1: $2 is the release URL and $4 the file name, the checksum comes second.
            name=${2##*/}
            name=${name%.tar.gz}
            case "$2" in
                *.sha256) exec sha256sum bulwark.tar.gz > "$4";;
            esac
            mkdir -p "$DIR_FIXTURE/release/$name"
            cp "$DIR_FIXTURE/gate" "$DIR_FIXTURE/release/$name/bulwark"
            chmod 755 "$DIR_FIXTURE/release/$name/bulwark"
            exec tar czf "$4" -C "$DIR_FIXTURE/release" "$name";;
    esac
fi
printf '%s\n' "$0 $*" >> "$DIR_FIXTURE/attempts"
exit 99
"#,
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    // WO-222@v2: a harmless payload suffices when the probe and execution are simulated.
    let gate = root.join("gate");
    // WO-348@v1: record each start, so a test can tell this gate from a program put in its place.
    fs::write(
        &gate,
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$DIR_FIXTURE/gate-runs\"\n",
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_bulwark"));
    // WO-222@v2: retain the VM harness's SSH and SCP configuration behind the fixture.
    let real_path = std::env::var("PATH").unwrap();
    command
        .env("PATH", format!("{}:{real_path}", root.display()))
        .env("REAL_PATH", &real_path)
        .env("REAL_SSH", if real_ssh { "yes" } else { "no" })
        .env("DIR_FIXTURE", root)
        .env("COLLISION", "none")
        .env("COLLISION_PATH", "deploy")
        // WO-348@v1: replace and launch nothing unless a test asks for it.
        .env("REPLACE_BEFORE", "")
        .env("REPLACE_RUN_BEFORE", "")
        .env("RUN_STAGED", "no")
        // WO-348@v1: a login uid that no worker of these launches has.
        .env("LOGIN_UID", "1000")
        .env(
            "BULWARK_GATE_BINARY",
            if real_ssh {
                Path::new(env!("CARGO_BIN_EXE_bulwark"))
            } else {
                &gate
            },
        );
    command
}

// WO-222@v2: verify the refusal preserves the exact fixture shape and contents.
#[allow(dead_code)] // Only the remote deploy and hardened suites check these fixtures.
pub fn assert_remote_directory_preserved(path: &Path, parent: &Path, shape: &str, real_ssh: bool) {
    use std::os::unix::fs::MetadataExt;

    // WO-222@v2: detect execution even when the launch reported a refusal.
    assert!(
        !parent.join("canary-ran").exists(),
        "foreign executable started at {}",
        path.display()
    );
    // WO-222@v2: use symlink metadata so an intact target cannot stand in for a removed link.
    let metadata = fs::symlink_metadata(path).unwrap();
    if real_ssh {
        assert_ne!(metadata.uid(), 0);
    }
    // WO-222@v2: check the same planted contents for a directory and a link to it.
    let directory = match shape {
        "dir" => {
            assert!(metadata.is_dir());
            // WO-222@v2: verify the VM collision covered a foreign writable directory.
            if real_ssh {
                assert_eq!(metadata.mode() & 0o777, 0o777);
            }
            // WO-222@v2: inspect the directory created at the refused path.
            path.to_path_buf()
        }
        "file" => {
            // WO-222@v2: a regular-file collision still holds only the sentinel bytes.
            assert_eq!(fs::read(path).unwrap(), b"untouched");
            return;
        }
        "link" => {
            assert!(metadata.is_symlink());
            assert_eq!(fs::read_link(path).unwrap(), parent.join("foreign"));
            // WO-222@v2: inspect the contents behind the preserved link.
            parent.join("foreign")
        }
        _ => panic!("unexpected fixture shape {shape}"),
    };
    // WO-222@v2: require exactly the sentinel and both original executable files.
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 3);
    assert_eq!(fs::read(directory.join("sentinel")).unwrap(), b"untouched");
    // WO-222@v2: compare the planted scripts byte for byte.
    let canary = remote_directory_canary(parent);
    for name in ["bulwark", "bulwark-loader"] {
        // WO-222@v2: verify each executable kept its contents, type, and mode.
        let executable = directory.join(name);
        // WO-222@v2: reject replacement with a symlink even if it reads the same.
        let metadata = fs::symlink_metadata(&executable).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.mode() & 0o7777, 0o755);
        assert_eq!(fs::read(executable).unwrap(), canary.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // WO-158@v1: transient busy unmounts must be retried before cleanup gives up.
    #[test]
    fn unmount_retry_survives_transient_busy_failures() {
        let mut attempts = 0;
        let result = retry_unmount(Duration::from_millis(50), Duration::from_millis(1), || {
            attempts += 1;
            if attempts < 3 {
                Err("target is busy".to_string())
            } else {
                Ok(())
            }
        });

        assert_eq!(result, Ok(()));
        assert_eq!(attempts, 3, "cleanup must retry each transient failure");
    }

    // WO-158@v1: a bounded cleanup reports the final unmount error without looping.
    #[test]
    fn unmount_retry_returns_the_last_error_at_its_deadline() {
        let mut attempts = 0;
        let error = retry_unmount(Duration::ZERO, Duration::from_millis(1), || {
            attempts += 1;
            Err(format!("busy-{attempts}"))
        })
        .expect_err("a zero-duration bound must return the first failure");

        assert_eq!(attempts, 1, "the deadline must stop further attempts");
        assert_eq!(error, "busy-1");
    }
}
