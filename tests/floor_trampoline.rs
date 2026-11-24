//! WO-292: the macOS read floor is installed by a fail-closed trampoline.
//!
//! The runtime tests drive the real binary's test-only `__floor-spawn` entry (built only
//! with `--features fault-injection`) as an ordinary user: no root, no ES gate. The
//! source-contract test runs on every platform.

use std::fs;
use std::path::Path;

// WO-292@v1: read a repository source file for the contract checks.
fn repo_file(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(root.join(path)).unwrap_or_else(|err| panic!("read {path}: {err}"))
}

// WO-292@v1: the brace-balanced block that starts at the first `{` after `needle`.
fn block_after<'a>(source: &'a str, needle: &str) -> &'a str {
    let start = source
        .find(needle)
        .unwrap_or_else(|| panic!("missing {needle}"));
    let open = start + source[start..].find('{').expect("block opens");
    let mut depth = 0usize;
    for (offset, c) in source[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[open..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced block after {needle}")
}

// WO-292@v1: acceptance 4: between fork and exec the launcher's child only raises, drops
// credentials, dup2s, closes and execs; sandbox_init runs only in the trampoline, which
// main dispatches before any other work.
#[test]
fn launcher_child_does_no_allocation_unsafe_work_before_exec() {
    let gate = repo_file("src/gate_macos.rs");
    let floor = repo_file("src/sandbox_floor.rs");
    let main = repo_file("src/main.rs");
    let spawn = block_after(&gate, "fn spawn_stopped(");
    let child = block_after(spawn, "if pid == 0");
    let wire = block_after(&floor, "unsafe fn wire_child_fds(");
    for (name, body) in [("spawn_stopped child", child), ("wire_child_fds", wire)] {
        for forbidden in [
            "format!",
            "String",
            "Vec",
            "Box",
            "to_string",
            "to_owned",
            "CString::new",
            "collect",
            "println",
            "eprintln",
            "sandbox_init",
            "context(",
            "?;",
            "thread::",
            "std::fs",
        ] {
            assert!(
                !body.contains(forbidden),
                "{name} contains {forbidden:?} between fork and exec:\n{body}"
            );
        }
    }
    assert!(child.contains("wire_child_fds()") && child.contains("exec_worker("));
    // sandbox_init is called from one place: the trampoline's apply_profile.
    for (path, source) in [("src/gate_macos.rs", &gate), ("src/main.rs", &main)] {
        assert!(
            !source.contains("sandbox_init("),
            "{path} calls sandbox_init"
        );
    }
    assert_eq!(floor.matches("sandbox_init(profile.as_ptr()").count(), 1);
    // The trampoline is dispatched before the CLI parser and any other setup.
    let dispatch = main
        .find("if internal == sandbox_floor::FLOOR_EXEC_ARG")
        .expect("trampoline dispatch");
    assert!(dispatch < main.find("Cli::parse()").expect("clap parse"));
}

// WO-292@v1: runtime checks against the built binary, as an ordinary user.
#[cfg(all(target_os = "macos", feature = "fault-injection"))]
mod floored {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::time::{Duration, Instant};

    // WO-292@v1: these tests prove the floor works without privileges.
    fn require_non_root() {
        assert_ne!(
            unsafe { libc::geteuid() },
            0,
            "run the floor trampoline tests as an ordinary user"
        );
    }

    // WO-292@v1: one scratch directory per test, under the build tree.
    fn scratch(tag: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("floor-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Canonical, so the compiled literal matches the path the agent opens.
        dir.canonicalize().unwrap()
    }

    // WO-292@v1: run `__floor-spawn` with optional environment for the test hooks.
    fn floor_spawn(args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bulwark"));
        cmd.arg("__floor-spawn").args(args).env("LC_ALL", "C");
        // WO-302@v1: cargo test exports DYLD_FALLBACK_LIBRARY_PATH, which the floor now
        // refuses; only a variable a test sets on purpose may reach the launch.
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("DYLD_") {
                cmd.env_remove(key);
            }
        }
        for (key, value) in env {
            cmd.env(key, value);
        }
        cmd.output().expect("spawn bulwark __floor-spawn")
    }

    // WO-292@v1: stderr as text for assertions.
    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    // WO-292@v1: stdout as text for assertions.
    fn stdout(out: &Output) -> String {
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    // WO-292@v1: acceptance 1: a valid profile denies the decoy and leaves /etc/hosts readable.
    #[test]
    fn valid_profile_denies_decoy_and_reads_hosts() {
        require_non_root();
        let dir = scratch("valid");
        let decoy = dir.join("decoy.txt");
        fs::write(&decoy, "decoy\n").unwrap();
        let decoy = decoy.to_str().unwrap();

        let denied = floor_spawn(&["--protect", decoy, "--", "/bin/cat", decoy], &[]);
        assert!(
            !denied.status.success()
                && stderr(&denied).contains("read floor installed")
                && stderr(&denied).contains("Operation not permitted")
                && !stdout(&denied).contains("decoy"),
            "decoy was not denied: {denied:?}"
        );

        let hosts = floor_spawn(&["--protect", decoy, "--", "/bin/cat", "/etc/hosts"], &[]);
        assert!(
            hosts.status.success() && stdout(&hosts).contains("localhost"),
            "/etc/hosts was not readable: {hosts:?}"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    // WO-292@v1: acceptance 1: a profile sandbox_init cannot compile is an apply error and the
    // agent never runs.
    #[test]
    fn uncompilable_profile_is_an_apply_error_and_agent_never_runs() {
        require_non_root();
        let dir = scratch("bad");
        let profile = dir.join("bad.sb");
        fs::write(
            &profile,
            "(version 1)\n(allow default)\n(deny file-read-data (literal\n",
        )
        .unwrap();
        let marker = dir.join("marker");
        let out = floor_spawn(
            &[
                "--raw-profile",
                profile.to_str().unwrap(),
                "--",
                "/usr/bin/touch",
                marker.to_str().unwrap(),
            ],
            &[],
        );
        let text = stderr(&out);
        assert!(
            !out.status.success()
                && text.contains("read floor apply error: sandbox_init:")
                && text.contains("the agent was not started"),
            "{out:?}"
        );
        assert!(!marker.exists(), "the agent ran after an apply error");
        fs::remove_dir_all(dir).unwrap();
    }

    // WO-292@v1: acceptance 1: a trampoline killed while applying is kill-on-apply, not a
    // successful spawn, and the agent never runs.
    #[test]
    fn trampoline_killed_on_apply_is_reported_and_agent_never_runs() {
        require_non_root();
        let dir = scratch("kill");
        let decoy = dir.join("decoy.txt");
        fs::write(&decoy, "decoy\n").unwrap();
        let marker = dir.join("marker");
        let out = floor_spawn(
            &[
                "--protect",
                decoy.to_str().unwrap(),
                "--",
                "/usr/bin/touch",
                marker.to_str().unwrap(),
            ],
            &[("BULWARK_TEST_FLOOR_KILL_ON_APPLY", "1")],
        );
        let text = stderr(&out);
        assert!(
            !out.status.success()
                && text.contains("read floor kill-on-apply")
                && text.contains("signal 9"),
            "{out:?}"
        );
        assert!(!marker.exists(), "the agent ran after kill-on-apply");
        fs::remove_dir_all(dir).unwrap();
    }

    // WO-292@v1: a trampoline that never confirms is killed at the deadline; the agent never runs.
    #[test]
    fn silent_trampoline_times_out_and_agent_never_runs() {
        require_non_root();
        let dir = scratch("stall");
        let decoy = dir.join("decoy.txt");
        fs::write(&decoy, "decoy\n").unwrap();
        let marker = dir.join("marker");
        let started = Instant::now();
        let out = floor_spawn(
            &[
                "--protect",
                decoy.to_str().unwrap(),
                "--",
                "/usr/bin/touch",
                marker.to_str().unwrap(),
            ],
            &[
                ("BULWARK_TEST_FLOOR_STALL_ON_APPLY", "1"),
                ("BULWARK_TEST_FLOOR_TIMEOUT_MS", "500"),
            ],
        );
        assert!(
            !out.status.success() && stderr(&out).contains("read floor timeout"),
            "{out:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the timeout did not bound the wait"
        );
        assert!(!marker.exists(), "the agent ran after a timeout");
        fs::remove_dir_all(dir).unwrap();
    }

    // WO-292@v1: acceptance 2: the agent leads its own process group, apart from the launcher's.
    #[test]
    fn agent_runs_in_its_own_process_group() {
        require_non_root();
        let dir = scratch("pgid");
        let decoy = dir.join("decoy.txt");
        fs::write(&decoy, "decoy\n").unwrap();
        let out = floor_spawn(
            &[
                "--protect",
                decoy.to_str().unwrap(),
                "--",
                "/usr/bin/perl",
                "-e",
                r#"printf "pid=%d pgrp=%d\n", $$, getpgrp()"#,
            ],
            &[],
        );
        assert!(out.status.success(), "{out:?}");
        let line = stdout(&out);
        let field = |name: &str| -> i32 {
            line.split_whitespace()
                .find_map(|kv| kv.strip_prefix(name))
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| panic!("no {name} in {line:?}"))
        };
        let (pid, pgrp) = (field("pid="), field("pgrp="));
        assert_eq!(pgrp, pid, "the agent does not lead its process group");
        // The launcher inherits this test's process group.
        assert_ne!(
            pgrp,
            unsafe { libc::getpgrp() },
            "the agent shares the launcher's group"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    // WO-292@v1: acceptance 3 (ruling G): the floor adds no signal denial. Under the floor the
    // agent signals its own child, a setsid grandchild and an unrelated same-uid process.
    #[test]
    fn floor_adds_no_signal_denial() {
        require_non_root();
        let dir = scratch("signals");
        let decoy = dir.join("decoy.txt");
        fs::write(&decoy, "decoy\n").unwrap();
        let mut outside = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let script = format!(
            r#"
            /bin/cat '{decoy}' >/dev/null 2>&1; echo "decoy_rc=$?"
            /bin/sleep 60 & c=$!
            kill "$c"; echo "child_kill_rc=$?"
            wait "$c"; echo "child_wait_rc=$?"
            g=$(/usr/bin/perl -MPOSIX -e '
                pipe(my $r, my $w) or die;
                my $p = fork; defined $p or die;
                if ($p == 0) {{
                    close $r;
                    POSIX::setsid() == $$ or exit 3;
                    print $w "ok\n"; close $w;
                    open STDOUT, ">", "/dev/null";
                    exec "/bin/sleep", "60";
                }}
                close $w; my $l = <$r>; $l eq "ok\n" or die "setsid failed";
                print "$p\n";')
            kill "$g"; echo "grandchild_kill_rc=$?"
            for i in $(seq 1 50); do kill -0 "$g" 2>/dev/null || break; sleep 0.1; done
            kill -0 "$g" 2>/dev/null; echo "grandchild_alive_rc=$?"
            kill {outside}; echo "outside_kill_rc=$?"
            "#,
            decoy = decoy.display(),
            outside = outside.id(),
        );
        let out = floor_spawn(
            &[
                "--protect",
                decoy.to_str().unwrap(),
                "--",
                "/bin/sh",
                "-c",
                &script,
            ],
            &[],
        );
        let text = stdout(&out);
        for expected in [
            "decoy_rc=1",
            "child_kill_rc=0",
            "child_wait_rc=143",
            "grandchild_kill_rc=0",
            "grandchild_alive_rc=1",
            "outside_kill_rc=0",
        ] {
            assert!(text.contains(expected), "missing {expected}: {out:?}");
        }
        // The unrelated process outside the sandbox was really terminated.
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = outside.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let _ = outside.kill();
        let status = status.expect("the outside process survived the agent's kill");
        assert!(
            !status.success(),
            "outside process exited normally: {status}"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    // WO-302@v1: a constructor that records which bulwark entry point loaded it.
    const MARKER_DYLIB_SOURCE: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <crt_externs.h>
__attribute__((constructor)) static void marker(void) {
    const char *out = getenv("FLOOR_TEST_MARKER");
    if (!out) return;
    FILE *f = fopen(out, "a");
    if (!f) return;
    fprintf(f, "role=%s\n", *_NSGetArgc() > 1 ? (*_NSGetArgv())[1] : "(none)");
    fclose(f);
}
"#;

    // WO-302@v1: a loader variable in the launch environment refuses before fork: the
    // injected library loads in the launcher (the positive control) and never in the
    // trampoline, and the agent never runs.
    #[test]
    fn loader_variable_refuses_before_the_trampoline_runs() {
        require_non_root();
        let dir = scratch("dyld");
        let source = dir.join("marker.c");
        let dylib = dir.join("marker.dylib");
        fs::write(&source, MARKER_DYLIB_SOURCE).unwrap();
        let cc = Command::new("/usr/bin/cc")
            .args(["-dynamiclib", "-o"])
            .arg(&dylib)
            .arg(&source)
            .output()
            .expect("run /usr/bin/cc (Xcode command line tools)");
        assert!(
            cc.status.success(),
            "building the marker dylib failed: {cc:?}"
        );
        let decoy = dir.join("decoy.txt");
        fs::write(&decoy, "decoy\n").unwrap();
        let markers = dir.join("markers.txt");
        let ran = dir.join("ran");

        let out = floor_spawn(
            &[
                "--protect",
                decoy.to_str().unwrap(),
                "--",
                "/usr/bin/touch",
                ran.to_str().unwrap(),
            ],
            &[
                ("DYLD_INSERT_LIBRARIES", dylib.to_str().unwrap()),
                ("FLOOR_TEST_MARKER", markers.to_str().unwrap()),
            ],
        );
        let text = stderr(&out);
        assert!(
            !out.status.success()
                && text.contains("read floor refused")
                && text.contains("DYLD_INSERT_LIBRARIES")
                && text.contains("nothing was run"),
            "{out:?}"
        );
        let recorded = fs::read_to_string(&markers).unwrap_or_default();
        assert!(
            recorded.contains("role=__floor-spawn"),
            "the marker library never loaded, so its absence below proves nothing: {recorded:?}"
        );
        assert!(
            !recorded.contains("role=__floor-exec"),
            "the trampoline ran with the loader variable: {recorded:?}"
        );
        assert!(!ran.exists(), "the agent ran after the refusal");
        fs::remove_dir_all(dir).unwrap();
    }
}
