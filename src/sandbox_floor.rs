//! Compile expanded protect entries into a macOS Seatbelt profile.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

// WO-291@v3: let the compiler resolve protect entries against real or fixture paths.
pub(crate) trait FsView {
    // WO-291@v3: resolve aliases to the spelling used for access checks.
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf>;
    // WO-291@v3: distinguish missing paths from lookup failures while walking ancestors.
    fn exists(&self, path: &Path) -> io::Result<bool>;
    // WO-291@v3: select recursive coverage for an existing directory.
    fn is_dir(&self, path: &Path) -> io::Result<bool>;
    // WO-291@v3: look up case behavior at an existing canonical ancestor.
    fn volume_case_insensitive(&self, path: &Path) -> bool;
}

// WO-291@v3: supply the filesystem lookups used outside fixture tests.
pub(crate) struct RealFs;

// WO-291@v3: resolve aliases and path types through the standard filesystem API.
impl FsView for RealFs {
    // WO-291@v3: follow symlinks in the existing part of a protect entry.
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        fs::canonicalize(path)
    }

    // WO-291@v3: keep a failed stat from being mistaken for an uncreated file.
    fn exists(&self, path: &Path) -> io::Result<bool> {
        match fs::metadata(path) {
            Ok(_) => Ok(true),
            // WO-291@v3: a missing component or a parent that is a file proves absence.
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::ENOTDIR) =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    // WO-291@v3: identify directories after canonicalization has resolved aliases.
    fn is_dir(&self, path: &Path) -> io::Result<bool> {
        fs::metadata(path).map(|meta| meta.is_dir())
    }

    // WO-291@v3: use case folding by default for profiles generated on macOS.
    fn volume_case_insensitive(&self, _path: &Path) -> bool {
        // The standard filesystem API exposes no case-sensitivity flag. Treat
        // macOS volumes as case-insensitive in the absence of contrary evidence.
        cfg!(target_os = "macos")
    }
}

// WO-291@v3: retain the failing input and its cause for launch diagnostics.
#[derive(Debug)]
pub(crate) struct FloorError {
    // WO-291@v3: preserve the spelling supplied by the caller.
    entry: PathBuf,
    // WO-291@v3: carry lookup failures and profile encoding errors.
    source: io::Error,
}

// WO-291@v3: show the rejected protect entry in error messages.
impl fmt::Display for FloorError {
    // WO-291@v3: escape control characters when printing the entry.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "protect entry {:?}: {}", self.entry, self.source)
    }
}

// WO-291@v3: make the underlying error available to callers.
impl std::error::Error for FloorError {
    // WO-291@v3: keep the filesystem error in the error chain.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Compile the expanded concrete paths and globs from the protect list.
/// A `file-read-data` denial leaves stat metadata such as size and times visible.
// WO-291@v3: give each distinct filter one read-data denial in a stable order.
pub(crate) fn compile_floor_profile(
    protect: &[PathBuf],
    fs: &dyn FsView,
) -> Result<String, FloorError> {
    // WO-291@v3: sort and deduplicate after canonicalization and escaping.
    let mut filters = BTreeSet::new();
    for entry in protect {
        filters.insert(compile_filter(entry, fs).map_err(|source| FloorError {
            entry: entry.clone(),
            source,
        })?);
    }

    // WO-291@v3: leave every operation outside the listed read denials allowed.
    let mut profile = String::from("(version 1)\n(allow default)\n");
    for filter in filters {
        profile.push_str("(deny file-read-data ");
        profile.push_str(&filter);
        profile.push_str(")\n");
    }
    Ok(profile)
}

// WO-291@v3: select the filter for each expanded protect entry.
fn compile_filter(entry: &Path, fs: &dyn FsView) -> io::Result<String> {
    // WO-291@v3: catch unrepresentable input before resolution can change its spelling.
    let text = profile_text(entry)?;
    // WO-291@v3: an empty protect entry must never resolve to the working directory.
    if text.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    // WO-291@v3: the policy's wildcard entries need a path regex.
    if let Some(wildcard) = text.find(['*', '?']) {
        return glob_filter(text, wildcard, fs);
    }

    // WO-291@v3: keep absent leaves attached to the nearest resolved location.
    let (mut canonical, suffix) = canonical_ancestor(entry, fs)?;
    // WO-291@v3: only a directory present at compile time has a directory type.
    let filter = if suffix.as_os_str().is_empty() && fs.is_dir(&canonical)? {
        "subpath"
    } else {
        "literal"
    };
    canonical.extend(suffix);
    Ok(format!(
        "({filter} {})",
        quoted_string(profile_text(&canonical)?)
    ))
}

// WO-291@v3: split a path into a canonical existing prefix and the unresolved suffix.
fn canonical_ancestor<'a>(path: &'a Path, fs: &dyn FsView) -> io::Result<(PathBuf, &'a Path)> {
    for ancestor in path.ancestors() {
        // WO-291@v3: an empty relative prefix names the current working directory.
        let lookup = if ancestor.as_os_str().is_empty() {
            Path::new(".")
        } else {
            ancestor
        };
        // WO-291@v3: only a confirmed absence permits trying a shallower ancestor.
        if fs.exists(lookup)? {
            // WO-291@v3: retain the exact names below the canonical ancestor.
            let suffix = path
                .strip_prefix(ancestor)
                .expect("a path starts with its ancestor");
            return Ok((fs.canonicalize(lookup)?, suffix));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no existing ancestor",
    ))
}

// WO-291@v3: reject paths that cannot be written faithfully in a profile.
fn profile_text(path: &Path) -> io::Result<&str> {
    // WO-291@v3: lossy conversion could move the denial to a different path.
    let text = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not UTF-8"))?;
    // WO-291@v3: keep control characters out of both quoted filter forms.
    if text.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains a control character",
        ));
    }
    Ok(text)
}

// WO-291@v3: quote a path or expression for the Seatbelt string reader.
fn quoted_string(text: &str) -> String {
    // WO-291@v3: put escaping and delimiters in the same string.
    let mut quoted = String::from("\"");
    for c in text.chars() {
        // WO-291@v3: stop a filename byte from closing the token or escaping its neighbor.
        if matches!(c, '\\' | '"') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    quoted
}

// WO-291@v3: translate the protect grammar into one anchored Seatbelt path regex.
fn glob_filter(text: &str, wildcard: usize, fs: &dyn FsView) -> io::Result<String> {
    // WO-291@v3: filesystem lookups stop before the first component with a wildcard.
    let pattern_start = text[..wildcard].rfind('/').map_or(0, |slash| slash + 1);
    // WO-291@v3: keep wildcard syntax separate from the prefix, which can resolve to any name.
    let (prefix, pattern) = text.split_at(pattern_start);
    // WO-291@v3: a leading double star can match at any depth from the root.
    let prefix = if prefix.is_empty() && pattern.starts_with("**") {
        "/"
    } else {
        prefix
    };
    // WO-291@v3: resolve the glob's concrete prefix the same way as a concrete entry.
    let (mut canonical, suffix) = canonical_ancestor(Path::new(prefix), fs)?;
    // WO-291@v3: ask about the volume while the prefix still names an existing path.
    let fold_case = fs.volume_case_insensitive(&canonical);
    canonical.extend(suffix);

    // WO-291@v3: anchor the expression and escape every character of the literal prefix.
    let mut regex = String::from("^");
    for c in profile_text(&canonical)?.trim_end_matches('/').chars() {
        push_regex_literal(&mut regex, c, fold_case);
    }
    regex.push('/');

    // WO-291@v3: look ahead to distinguish stars that can span a path separator.
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // WO-291@v3: only a paired star can span directory boundaries.
            '*' if chars.next_if_eq(&'*').is_some() => {
                // WO-291@v3: double-star slash also matches zero directory levels.
                if chars.next_if_eq(&'/').is_some() {
                    regex.push_str("(.*/)?");
                } else {
                    regex.push_str(".*");
                }
            }
            // WO-291@v3: a single star stays within its path component.
            '*' => regex.push_str("[^/]*"),
            // WO-291@v3: a question mark consumes one character inside its component.
            '?' => regex.push_str("[^/]"),
            c => push_regex_literal(&mut regex, c, fold_case),
        }
    }
    regex.push('$');

    // WO-291@v3: the raw regex reader ends at a quote even after a backslash.
    let expression = if regex.contains('"') {
        quoted_string(&regex)
    } else {
        format!("#\"{regex}\"")
    };
    Ok(format!("(regex {expression})"))
}

// WO-291@v3: keep path characters literal and express ASCII case pairs portably.
fn push_regex_literal(regex: &mut String, c: char, fold_case: bool) {
    // WO-291@v3: Seatbelt folds Unicode path names and supports ordinary ASCII character classes.
    if fold_case && c.is_ascii_alphabetic() {
        regex.push('[');
        regex.push(c.to_ascii_lowercase());
        regex.push(c.to_ascii_uppercase());
        regex.push(']');
    } else {
        // WO-291@v3: reserve operators for the compiler even if a canonical name contains them.
        if r".^$+()[]{}|*?\".contains(c) {
            regex.push('\\');
        }
        regex.push(c);
    }
}

// WO-292@v1: the macOS install path for the compiled profile.
#[cfg(target_os = "macos")]
pub(crate) use install::{floor_exec_main, FloorLaunch, FIRST_UNRESERVED_FD, FLOOR_EXEC_ARG};
// WO-292@v1: exit status the stopped child uses when it cannot install the floor descriptors.
#[cfg(target_os = "macos")]
pub(crate) use install::CHILD_EXIT_FD_WIRING;

// WO-292@v1: apply the profile in a fresh single-threaded process, never in the forked
// child of the multi-threaded launcher: sandbox_init compiles the profile with malloc and
// locks. A CLOEXEC status pipe tells the launcher whether the profile was applied, the
// trampoline refused, or the kernel killed it while applying (a future macOS may kill a
// process on sandbox_init instead of returning an error).
#[cfg(target_os = "macos")]
mod install {
    use std::ffi::{CStr, CString};
    use std::fmt;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result};

    // WO-292@v1: argv[1] that selects the trampoline in main, outside the clap surface.
    pub(crate) const FLOOR_EXEC_ARG: &str = "__floor-exec";
    // WO-292@v1: fixed descriptor numbers in the trampoline, so its argv carries none.
    const PROFILE_FD: RawFd = 3;
    // WO-292@v1: the status pipe's write end in the trampoline.
    const STATUS_FD: RawFd = 4;
    // WO-292@v1: launcher pipe ends sit at or above this number, so dup2 onto the fixed
    // slots never overwrites one of them, and the child's close loop starts here.
    pub(crate) const FIRST_UNRESERVED_FD: RawFd = 5;
    // WO-292@v1: written once, after sandbox_init succeeded and before the agent execs.
    const STATUS_READY: u8 = b'R';
    // WO-292@v1: prefixes the reason the trampoline sends when it refuses to apply.
    const STATUS_REFUSED: u8 = b'E';
    // WO-292@v1: bound the memory a profile read from an inherited pipe can take.
    const MAX_PROFILE_BYTES: usize = 1 << 20;
    // WO-292@v1: bound a refusal reason so a misbehaving child cannot grow the launcher.
    const MAX_REASON_BYTES: usize = 4096;
    // WO-292@v1: time from the child's resume to the ready byte before the launcher kills it.
    const FLOOR_APPLY_TIMEOUT: Duration = Duration::from_secs(10);
    // WO-292@v1: how long a child that closed its status pipe gets to exit before a kill.
    const REAP_GRACE: Duration = Duration::from_secs(2);
    // WO-292@v1: poll interval while waiting for that exit.
    const REAP_POLL: Duration = Duration::from_millis(10);
    // WO-292@v1: exit status of a trampoline that refused to apply the floor.
    const TRAMPOLINE_EXIT_REFUSED: i32 = 125;
    // WO-292@v1: exit status of the stopped child when it cannot dup2 the floor descriptors.
    pub(crate) const CHILD_EXIT_FD_WIRING: i32 = 124;
    // WO-292@v1: the stopped child's existing exit statuses (gate_macos.rs spawn_stopped).
    const CHILD_EXIT_DROP_FAILED: i32 = 126;
    // WO-292@v1: the stopped child could not exec the trampoline.
    const CHILD_EXIT_EXEC_FAILED: i32 = 127;

    extern "C" {
        // WO-292@v1: libSystem's Seatbelt entry point; flags 0 selects an SBPL profile string.
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            errorbuf: *mut *mut libc::c_char,
        ) -> libc::c_int;
        // WO-292@v1: release the error string sandbox_init allocates on failure.
        fn sandbox_free_error(errorbuf: *mut libc::c_char);
    }

    // WO-292@v1: the failure classes the launcher reports; each aborts before the agent runs.
    #[derive(Debug, PartialEq)]
    pub(crate) enum FloorFailure {
        // WO-292@v1: sandbox_init or a step before it refused, with the reason.
        ApplyError(String),
        // WO-292@v1: the trampoline died by this signal before confirming the floor.
        KillOnApply(i32),
        // WO-292@v1: no confirmation in time; the trampoline was killed.
        Timeout(Duration),
        // WO-292@v1: the launcher could not observe the handshake; the child was killed.
        Launcher(String),
    }

    // WO-292@v1: name the failure class first so the operator and tests can tell them apart.
    impl fmt::Display for FloorFailure {
        // WO-292@v1: every class states that the agent did not run.
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                FloorFailure::ApplyError(reason) => {
                    write!(
                        f,
                        "read floor apply error: {reason}; the agent was not started"
                    )
                }
                FloorFailure::KillOnApply(signal) => write!(
                    f,
                    "read floor kill-on-apply: the trampoline was killed by signal {signal} \
                     while applying the profile; the agent was not started"
                ),
                FloorFailure::Timeout(limit) => write!(
                    f,
                    "read floor timeout: no confirmation within {} ms; the trampoline was \
                     killed and the agent was not started",
                    limit.as_millis()
                ),
                FloorFailure::Launcher(reason) => {
                    write!(
                        f,
                        "read floor launcher error: {reason}; the child was killed"
                    )
                }
            }
        }
    }

    // WO-292@v1: keep the failure in anyhow chains at the call sites.
    impl std::error::Error for FloorFailure {}

    // WO-292@v1: everything the launcher needs, built before fork so the child only dup2s,
    // closes and execs.
    pub(crate) struct FloorLaunch {
        // WO-292@v1: the validated profile, sent to the trampoline after the child resumes.
        profile: Vec<u8>,
        // WO-292@v1: launcher end of the profile pipe; closing it gives the trampoline EOF.
        profile_tx: Option<File>,
        // WO-292@v1: launcher end of the status pipe.
        status_rx: File,
        // WO-292@v1: child ends, closed in the launcher right after fork.
        child_profile_rx: Option<OwnedFd>,
        // WO-292@v1: the launcher's copy must close, or EOF never arrives.
        child_status_tx: Option<OwnedFd>,
        // WO-292@v1: the trampoline image: this bulwark binary.
        prog: CString,
        // WO-292@v1: owns the strings argv_ptr points into.
        _argv: Vec<CString>,
        // WO-292@v1: null-terminated trampoline argv: exe, FLOOR_EXEC_ARG, "--", command.
        argv_ptr: Vec<*const libc::c_char>,
        // WO-292@v1: deadline for the ready byte.
        timeout: Duration,
    }

    // WO-302@v1: dyld honours variables with this prefix in a binary built without the
    // hardened runtime, so one in the trampoline's environment loads code before sandbox_init.
    const LOADER_VARIABLE_PREFIX: &[u8] = b"DYLD_";

    // WO-302@v1: refuse, with the variable names, rather than strip them: the operator set
    // them, and silently changing the agent's environment would hide that.
    fn refuse_loader_variables(names: &[Vec<u8>]) -> Result<()> {
        let mut found: Vec<String> = names
            .iter()
            .filter(|name| name.starts_with(LOADER_VARIABLE_PREFIX))
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .collect();
        found.sort();
        found.dedup();
        anyhow::ensure!(
            found.is_empty(),
            "read floor refused: the environment the agent would start with contains {}; dyld \
             would load code from these into the launch before the read floor applies. Unset \
             them and run again; nothing was run",
            found.join(", ")
        );
        Ok(())
    }

    // WO-302@v1: the variable names of the environment the trampoline will be exec'd with:
    // the worker's prepared NAME=VALUE entries, or the inherited environment without a drop.
    fn trampoline_env_names(worker_env: Option<&[CString]>) -> Vec<Vec<u8>> {
        match worker_env {
            Some(entries) => entries
                .iter()
                .map(|entry| {
                    let bytes = entry.as_bytes();
                    bytes.split(|&b| b == b'=').next().unwrap_or(bytes).to_vec()
                })
                .collect(),
            None => std::env::vars_os()
                .map(|(name, _)| name.as_bytes().to_vec())
                .collect(),
        }
    }

    // WO-292@v1: the launcher side of the handshake.
    impl FloorLaunch {
        // WO-292@v1: validate the profile and build the pipes and trampoline argv in the
        // parent, before fork.
        // WO-302@v1: `worker_env` is the dropped worker's environment; None means the
        // trampoline inherits this process's environment.
        pub(crate) fn prepare(
            profile: String,
            command: &[String],
            worker_env: Option<&[CString]>,
        ) -> Result<Self> {
            anyhow::ensure!(!command.is_empty(), "read floor: no command given");
            // WO-302@v1: checked before fork, so neither the trampoline nor the agent runs.
            refuse_loader_variables(&trampoline_env_names(worker_env))?;
            anyhow::ensure!(
                !profile.is_empty() && profile.len() <= MAX_PROFILE_BYTES,
                "read floor profile must be 1 to {MAX_PROFILE_BYTES} bytes (got {})",
                profile.len()
            );
            anyhow::ensure!(
                !profile.as_bytes().contains(&0),
                "read floor profile contains a NUL byte"
            );
            // WO-292@v1: a root launch already refused a user-writable engine path (WO-258),
            // so the trampoline is the same checked binary.
            let exe = std::env::current_exe()
                .and_then(|path| path.canonicalize())
                .context("resolve the bulwark executable for the read floor trampoline")?;
            let prog = CString::new(exe.as_os_str().as_bytes())
                .context("bulwark executable path contains a NUL byte")?;
            let mut argv = vec![
                prog.clone(),
                CString::new(FLOOR_EXEC_ARG)?,
                CString::new("--")?,
            ];
            for arg in command {
                argv.push(CString::new(arg.as_bytes()).context("command contains a NUL byte")?);
            }
            let mut argv_ptr: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
            argv_ptr.push(std::ptr::null());

            let (child_profile_rx, profile_tx) = pipe_above_reserved().context("profile pipe")?;
            let (status_rx, child_status_tx) = pipe_above_reserved().context("status pipe")?;
            Ok(FloorLaunch {
                profile: profile.into_bytes(),
                profile_tx: Some(File::from(profile_tx)),
                status_rx: File::from(status_rx),
                child_profile_rx: Some(child_profile_rx),
                child_status_tx: Some(child_status_tx),
                prog,
                _argv: argv,
                argv_ptr,
                timeout: apply_timeout(),
            })
        }

        // WO-292@v1: what the stopped child execs instead of the agent.
        pub(crate) fn exec_target(&self) -> (&CStr, &[*const libc::c_char]) {
            (self.prog.as_c_str(), &self.argv_ptr)
        }

        /// Place the child pipe ends on the trampoline's fixed descriptors.
        ///
        /// # Safety
        /// Call only in the forked child before exec: it uses dup2 alone.
        // WO-292@v1: dup2 clears close-on-exec on the target, so both ends reach the trampoline.
        pub(crate) unsafe fn wire_child_fds(&self) -> bool {
            let (Some(profile_rx), Some(status_tx)) =
                (&self.child_profile_rx, &self.child_status_tx)
            else {
                return false;
            };
            libc::dup2(profile_rx.as_raw_fd(), PROFILE_FD) == PROFILE_FD
                && libc::dup2(status_tx.as_raw_fd(), STATUS_FD) == STATUS_FD
        }

        // WO-292@v1: call in the launcher right after fork; a kept write end would hide EOF.
        pub(crate) fn close_child_ends(&mut self) {
            self.child_profile_rx = None;
            self.child_status_tx = None;
        }

        // WO-292@v1: send the profile and wait for the trampoline's verdict. On any failure
        // the child is killed if needed and reaped before this returns.
        pub(crate) fn install(
            &mut self,
            pid: libc::pid_t,
        ) -> std::result::Result<(), FloorFailure> {
            self.close_child_ends();
            let profile = std::mem::take(&mut self.profile);
            let tx = self.profile_tx.take();
            // WO-292@v1: a writer thread keeps a profile larger than the pipe buffer from
            // blocking the deadline; a killed reader turns its write into EPIPE.
            let writer = std::thread::spawn(move || {
                if let Some(mut tx) = tx {
                    let _ = tx.write_all(&profile);
                }
            });
            let outcome = self.await_status(pid);
            let _ = writer.join();
            outcome
        }

        // WO-292@v1: read the first status byte and classify the outcome.
        fn await_status(&mut self, pid: libc::pid_t) -> std::result::Result<(), FloorFailure> {
            let deadline = Instant::now() + self.timeout;
            let mut first = [0u8; 1];
            match read_by(&mut self.status_rx, &mut first, deadline) {
                Ok(1) if first[0] == STATUS_READY => Ok(()),
                Ok(1) if first[0] == STATUS_REFUSED => {
                    let reason = read_reason(&mut self.status_rx, deadline);
                    reap_or_kill(pid);
                    Err(FloorFailure::ApplyError(reason))
                }
                Ok(1) => {
                    kill_and_reap(pid);
                    Err(FloorFailure::Launcher(format!(
                        "unexpected status byte {:#04x}",
                        first[0]
                    )))
                }
                Ok(_) => match reap_or_kill(pid) {
                    Some(status) => Err(classify_wait_status(status)),
                    None => Err(FloorFailure::Launcher(
                        "the trampoline closed its status pipe but did not exit".into(),
                    )),
                },
                Err(ReadError::Timeout) => {
                    kill_and_reap(pid);
                    Err(FloorFailure::Timeout(self.timeout))
                }
                Err(ReadError::Io(err)) => {
                    kill_and_reap(pid);
                    Err(FloorFailure::Launcher(format!(
                        "read the floor status: {err}"
                    )))
                }
            }
        }
    }

    // WO-292@v1: tests shorten the deadline to exercise the timeout path.
    fn apply_timeout() -> Duration {
        #[cfg(feature = "fault-injection")]
        if let Some(ms) = std::env::var("BULWARK_TEST_FLOOR_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
        {
            return Duration::from_millis(ms);
        }
        FLOOR_APPLY_TIMEOUT
    }

    // WO-292@v1: both ends close-on-exec and at or above FIRST_UNRESERVED_FD, so neither leaks
    // into another child and dup2 onto 3 and 4 cannot clobber one.
    fn pipe_above_reserved() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // WO-292@v1: own the originals at once so every early return closes them.
        let originals = unsafe { [OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])] };
        let mut moved = Vec::with_capacity(2);
        for fd in &originals {
            let new =
                unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, FIRST_UNRESERVED_FD) };
            if new < 0 {
                return Err(io::Error::last_os_error());
            }
            moved.push(unsafe { OwnedFd::from_raw_fd(new) });
        }
        let write = moved.pop().expect("two descriptors");
        let read = moved.pop().expect("two descriptors");
        Ok((read, write))
    }

    // WO-292@v1: a deadline-bounded read result.
    enum ReadError {
        // WO-292@v1: the deadline passed first.
        Timeout,
        // WO-292@v1: poll or read failed.
        Io(io::Error),
    }

    // WO-292@v1: poll before each read so a silent child cannot hold the launcher.
    fn read_by(
        file: &mut File,
        buf: &mut [u8],
        deadline: Instant,
    ) -> std::result::Result<usize, ReadError> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ReadError::Timeout);
            }
            let mut pfd = libc::pollfd {
                fd: file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = left.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
            let ready = unsafe { libc::poll(&mut pfd, 1, ms) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(ReadError::Io(err));
            }
            if ready == 0 {
                continue;
            }
            match file.read(buf) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(ReadError::Io(err)),
            }
        }
    }

    // WO-292@v1: the refusal text after the prefix byte, bounded by size and deadline.
    fn read_reason(file: &mut File, deadline: Instant) -> String {
        let mut reason = Vec::new();
        let mut chunk = [0u8; 512];
        while reason.len() < MAX_REASON_BYTES {
            match read_by(file, &mut chunk, deadline) {
                Ok(0) | Err(_) => break,
                Ok(n) => reason.extend_from_slice(&chunk[..n]),
            }
        }
        reason.truncate(MAX_REASON_BYTES);
        let text = String::from_utf8_lossy(&reason).trim().to_string();
        if text.is_empty() {
            "the trampoline refused without a reason".into()
        } else {
            text
        }
    }

    // WO-292@v1: collect a child that is exiting on its own; kill it if it does not.
    // Returns the wait status only when the child exited without the launcher's kill.
    fn reap_or_kill(pid: libc::pid_t) -> Option<libc::c_int> {
        let deadline = Instant::now() + REAP_GRACE;
        loop {
            let mut status: libc::c_int = 0;
            let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if r == pid {
                return Some(status);
            }
            if r < 0 || Instant::now() >= deadline {
                kill_and_reap(pid);
                return None;
            }
            std::thread::sleep(REAP_POLL);
        }
    }

    // WO-292@v1: no floored child outlives a failed install.
    fn kill_and_reap(pid: libc::pid_t) {
        let mut status: libc::c_int = 0;
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, &mut status, 0);
        }
    }

    // WO-292@v1: EOF without the ready byte: a signal is kill-on-apply, an exit is an apply
    // error whose reason is the exit status.
    pub(super) fn classify_wait_status(status: libc::c_int) -> FloorFailure {
        if libc::WIFSIGNALED(status) {
            return FloorFailure::KillOnApply(libc::WTERMSIG(status));
        }
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            -1
        };
        FloorFailure::ApplyError(match code {
            TRAMPOLINE_EXIT_REFUSED => "the trampoline refused without a reason".into(),
            CHILD_EXIT_FD_WIRING => "the child could not install the floor descriptors".into(),
            CHILD_EXIT_DROP_FAILED => "the child could not drop to the worker uid".into(),
            CHILD_EXIT_EXEC_FAILED => "the child could not exec the trampoline".into(),
            code => format!("the trampoline exited with status {code} before confirming the floor"),
        })
    }

    // WO-292@v1: the trampoline entry point, dispatched first in main: a fresh, single-threaded
    // image of this binary that applies the profile to itself and then becomes the agent.
    pub(crate) fn floor_exec_main(args: Vec<String>) -> ! {
        // WO-292@v1: neither descriptor may reach the agent; failing to mark them refuses.
        if !(set_cloexec(STATUS_FD) && set_cloexec(PROFILE_FD)) {
            eprintln!(
                "bulwark: {FLOOR_EXEC_ARG} is an internal entry point and was started \
                 without its descriptors"
            );
            std::process::exit(TRAMPOLINE_EXIT_REFUSED);
        }
        let mut status = unsafe { File::from_raw_fd(STATUS_FD) };
        let argv = match apply_floor(&args) {
            Ok(argv) => argv,
            Err(reason) => {
                let mut message = vec![STATUS_REFUSED];
                message.extend_from_slice(reason.as_bytes());
                message.truncate(1 + MAX_REASON_BYTES);
                let _ = status.write_all(&message);
                std::process::exit(TRAMPOLINE_EXIT_REFUSED);
            }
        };
        // WO-292@v1: no confirmation reached the launcher, so the agent must not run.
        if status.write_all(&[STATUS_READY]).is_err() {
            std::process::exit(TRAMPOLINE_EXIT_REFUSED);
        }
        // WO-292@v1: the status descriptor stays open until exec closes it (close-on-exec).
        let mut argv_ptr: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
        argv_ptr.push(std::ptr::null());
        unsafe { libc::execvp(argv[0].as_ptr(), argv_ptr.as_ptr()) };
        let err = io::Error::last_os_error();
        eprintln!(
            "bulwark: exec {}: {err}",
            args.get(1).map_or("", String::as_str)
        );
        drop(status);
        std::process::exit(CHILD_EXIT_EXEC_FAILED);
    }

    // WO-292@v1: mark an inherited descriptor close-on-exec; false if it is not open.
    fn set_cloexec(fd: RawFd) -> bool {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            flags >= 0 && libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) == 0
        }
    }

    // WO-292@v1: read the profile, enter a new process group, apply the profile. Returns the
    // agent argv; any Err is reported to the launcher and the agent never runs.
    fn apply_floor(args: &[String]) -> std::result::Result<Vec<CString>, String> {
        let command = match args.split_first() {
            Some((separator, command)) if separator == "--" && !command.is_empty() => command,
            _ => return Err(format!("{FLOOR_EXEC_ARG} expects `-- <command>`")),
        };
        let argv = command
            .iter()
            .map(|arg| CString::new(arg.as_bytes()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| "a command argument contains a NUL byte".to_string())?;
        let profile = read_profile()?;
        // WO-292@v1: the agent leads its own process group, apart from the launcher's.
        if unsafe { libc::setpgid(0, 0) } != 0 {
            return Err(format!("setpgid: {}", io::Error::last_os_error()));
        }
        #[cfg(feature = "fault-injection")]
        fault_on_apply();
        apply_profile(&profile)?;
        Ok(argv)
    }

    // WO-292@v1: the whole profile, up to EOF, from the inherited pipe.
    fn read_profile() -> std::result::Result<CString, String> {
        let file = unsafe { File::from_raw_fd(PROFILE_FD) };
        let mut profile = Vec::new();
        file.take(MAX_PROFILE_BYTES as u64 + 1)
            .read_to_end(&mut profile)
            .map_err(|err| format!("read the profile: {err}"))?;
        if profile.is_empty() {
            return Err("the launcher sent an empty profile".into());
        }
        if profile.len() > MAX_PROFILE_BYTES {
            return Err(format!(
                "the profile is larger than {MAX_PROFILE_BYTES} bytes"
            ));
        }
        CString::new(profile).map_err(|_| "the profile contains a NUL byte".into())
    }

    // WO-292@v1: apply the profile to this process; an error leaves it unsandboxed and the
    // caller refuses to exec the agent.
    fn apply_profile(profile: &CStr) -> std::result::Result<(), String> {
        let mut error: *mut libc::c_char = std::ptr::null_mut();
        let rc = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) };
        if rc == 0 {
            return Ok(());
        }
        if error.is_null() {
            return Err(format!("sandbox_init returned {rc}"));
        }
        // WO-292@v1: keep the first line; libsandbox prints the full text and backtrace itself.
        let detail = unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("no detail")
            .to_string();
        unsafe { sandbox_free_error(error) };
        Err(format!("sandbox_init: {detail}"))
    }

    // WO-292@v1: test-only faults at the point where sandbox_init runs.
    #[cfg(feature = "fault-injection")]
    fn fault_on_apply() {
        // WO-292@v1: simulate a kernel that kills the process on apply.
        if std::env::var_os("BULWARK_TEST_FLOOR_KILL_ON_APPLY").is_some() {
            unsafe { libc::raise(libc::SIGKILL) };
        }
        // WO-292@v1: simulate an apply that never returns.
        if std::env::var_os("BULWARK_TEST_FLOOR_STALL_ON_APPLY").is_some() {
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
    }

    // WO-292@v1: launcher-side checks that need no child process.
    #[cfg(test)]
    mod tests {
        use super::*;

        // WO-292@v1: a signal before the ready byte is kill-on-apply; exits keep their reason.
        #[test]
        fn wait_status_classifies_signal_and_exit() {
            // macOS encodes a signal death as the signal number and an exit as code << 8.
            assert_eq!(
                classify_wait_status(libc::SIGKILL),
                FloorFailure::KillOnApply(libc::SIGKILL)
            );
            for (code, needle) in [
                (TRAMPOLINE_EXIT_REFUSED, "refused without a reason"),
                (CHILD_EXIT_FD_WIRING, "floor descriptors"),
                (CHILD_EXIT_DROP_FAILED, "worker uid"),
                (CHILD_EXIT_EXEC_FAILED, "exec the trampoline"),
                (3, "status 3"),
            ] {
                match classify_wait_status(code << 8) {
                    FloorFailure::ApplyError(reason) => {
                        assert!(reason.contains(needle), "{reason}")
                    }
                    other => panic!("exit {code} classified as {other:?}"),
                }
            }
        }

        // WO-292@v1: each class is named in the message and says the agent did not run.
        #[test]
        fn failure_messages_name_the_class() {
            for (failure, class) in [
                (FloorFailure::ApplyError("x".into()), "apply error"),
                (FloorFailure::KillOnApply(9), "kill-on-apply"),
                (FloorFailure::Timeout(Duration::from_millis(5)), "timeout"),
            ] {
                let text = failure.to_string();
                assert!(
                    text.contains(class) && text.contains("agent was not started"),
                    "{text}"
                );
            }
        }

        // WO-292@v1: the parent refuses a profile it cannot hand over intact.
        #[test]
        fn prepare_refuses_unusable_input() {
            let command = vec!["/bin/true".to_string()];
            for (profile, command) in [
                (String::new(), command.clone()),
                ("(version 1)\0".to_string(), command.clone()),
                ("x".repeat(MAX_PROFILE_BYTES + 1), command),
                ("(version 1)".to_string(), Vec::new()),
            ] {
                // WO-302@v1: an empty worker environment keeps this independent of the host's.
                assert!(FloorLaunch::prepare(profile, &command, Some(&[])).is_err());
            }
        }

        // WO-302@v1: a loader variable in the worker environment refuses by name; values and
        // other prefixes do not trigger it.
        #[test]
        fn prepare_refuses_loader_variables_by_name() {
            let command = vec!["/bin/true".to_string()];
            let env = |entries: &[&str]| -> Vec<CString> {
                entries.iter().map(|e| CString::new(*e).unwrap()).collect()
            };
            let refused = env(&[
                "PATH=/usr/bin",
                "DYLD_INSERT_LIBRARIES=/tmp/x.dylib",
                "DYLD_LIBRARY_PATH=/tmp",
            ]);
            let err = FloorLaunch::prepare("(version 1)".into(), &command, Some(&refused))
                .err()
                .expect("a DYLD_ variable must refuse")
                .to_string();
            assert!(
                err.contains("DYLD_INSERT_LIBRARIES, DYLD_LIBRARY_PATH")
                    && err.contains("before the read floor applies")
                    && err.contains("nothing was run"),
                "{err}"
            );
            assert!(
                !err.contains("/tmp/x.dylib"),
                "the refusal must not echo values: {err}"
            );
            for entries in [
                vec!["NOT_DYLD_X=1"],
                vec!["dyld_insert_libraries=/tmp/x.dylib"],
                vec!["NOTE=DYLD_INSERT_LIBRARIES=/tmp/x.dylib"],
            ] {
                assert!(
                    FloorLaunch::prepare("(version 1)".into(), &command, Some(&env(&entries)))
                        .is_ok(),
                    "{entries:?} must not refuse"
                );
            }
        }

        // WO-292@v1: the pipe ends a child inherits sit above the trampoline's fixed slots.
        #[test]
        fn prepared_pipes_sit_above_the_reserved_descriptors() {
            // WO-302@v1: an empty worker environment keeps this independent of the host's.
            let launch =
                FloorLaunch::prepare("(version 1)".into(), &["/bin/true".to_string()], Some(&[]))
                    .unwrap();
            for fd in [
                launch.profile_tx.as_ref().unwrap().as_raw_fd(),
                launch.status_rx.as_raw_fd(),
                launch.child_profile_rx.as_ref().unwrap().as_raw_fd(),
                launch.child_status_tx.as_ref().unwrap().as_raw_fd(),
            ] {
                assert!(fd >= FIRST_UNRESERVED_FD, "fd {fd}");
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                assert!(
                    flags & libc::FD_CLOEXEC != 0,
                    "fd {fd} is not close-on-exec"
                );
            }
            let (_, argv) = launch.exec_target();
            assert_eq!(argv.len(), 5);
            assert!(argv[4].is_null());
        }
    }
}

// WO-291@v3: exercise profile generation without depending on the host filesystem.
#[cfg(test)]
mod tests {
    use super::*;

    // WO-291@v3: model symlink targets, existing directory types and volume case behavior.
    struct FakeFs {
        // WO-291@v3: map lookup names to canonical names and directory flags.
        entries: &'static [(&'static str, &'static str, bool)],
        // WO-291@v3: let tests select case folding independently of the host.
        case_insensitive: bool,
    }

    // WO-291@v3: share canonical alias fixtures across file, directory and glob tests.
    const FS: FakeFs = FakeFs {
        entries: &[
            ("/", "/", true),
            ("/tmp", "/private/tmp", true),
            ("/tmp/dir", "/private/tmp/dir", true),
            ("/tmp/x", "/private/tmp/x", false),
            ("/var", "/private/var", true),
        ],
        case_insensitive: false,
    };

    // WO-291@v3: use a single fixture lookup for all three filesystem queries.
    impl FakeFs {
        // WO-291@v3: recognize both aliases and their resolved path names.
        fn lookup(&self, path: &Path) -> Option<(&str, bool)> {
            self.entries
                .iter()
                .find(|(alias, canonical, _)| {
                    path == Path::new(alias) || path == Path::new(canonical)
                })
                .map(|&(_, canonical, dir)| (canonical, dir))
        }
    }

    // WO-291@v3: expose fixture entries through the production compiler's interface.
    impl FsView for FakeFs {
        // WO-291@v3: return the simulated target of each existing path.
        fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
            self.lookup(path)
                .map(|(canonical, _)| canonical.into())
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        }

        // WO-291@v3: let unlisted paths exercise the missing-ancestor walk.
        fn exists(&self, path: &Path) -> io::Result<bool> {
            Ok(self.lookup(path).is_some())
        }

        // WO-291@v3: emulate directory detection for existing canonical paths.
        fn is_dir(&self, path: &Path) -> io::Result<bool> {
            self.lookup(path)
                .map(|(_, dir)| dir)
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        }

        // WO-291@v3: inject the reported case behavior for glob tests.
        fn volume_case_insensitive(&self, _path: &Path) -> bool {
            self.case_insensitive
        }
    }

    // WO-291@v3: check that generated profiles contain no signal rule.
    fn profile(entries: &[&str], fs: &dyn FsView) -> String {
        // WO-291@v3: pass fixtures through the same path input as the caller.
        let paths: Vec<PathBuf> = entries.iter().map(PathBuf::from).collect();
        // WO-291@v3: check the operation restriction across all successful fixtures.
        let compiled = compile_floor_profile(&paths, fs).unwrap();
        assert!(!compiled.contains("signal"));
        compiled
    }

    // WO-291@v3: independently read a quoted token to catch escaping that changes the path.
    fn quoted_token(line: &str) -> String {
        // WO-291@v3: start reading immediately after the opening delimiter.
        let mut chars = line.split_once('"').unwrap().1.chars();
        // WO-291@v3: reconstruct the string that the profile reader should see.
        let mut token = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => return token,
                '\\' => {
                    // WO-291@v3: the compiler should only escape these two token characters.
                    let escaped = chars.next().expect("trailing escape");
                    assert!(matches!(escaped, '\\' | '"'));
                    token.push(escaped);
                }
                c => token.push(c),
            }
        }
        panic!("unterminated quoted token")
    }

    // WO-291@v3: prove quote and backslash escaping preserves the literal path.
    #[test]
    fn literal_escaping_round_trips() {
        // WO-291@v3: compile a missing file whose name contains both escape characters.
        let compiled = profile(&[r#"/tmp/a"b\c"#], &FS);
        // WO-291@v3: compare both the encoded line and the path decoded from it.
        let deny = compiled.lines().nth(2).unwrap();
        assert_eq!(
            deny,
            r#"(deny file-read-data (literal "/private/tmp/a\"b\\c"))"#
        );
        assert_eq!(quoted_token(deny), r#"/private/tmp/a"b\c"#);
    }

    // WO-291@v3: prove control characters fail closed and identify the refused entry.
    #[test]
    fn refuses_control_characters() {
        for control in ['\n', '\r', '\0', '\t', '\u{7f}', '\u{85}'] {
            // WO-291@v3: place the control character in the protected leaf.
            let entry = PathBuf::from(format!("/tmp/bad{control}entry"));
            // WO-291@v3: require a diagnostic even for a path that does not exist.
            let error = compile_floor_profile(std::slice::from_ref(&entry), &FS).unwrap_err();
            assert!(error.to_string().contains(&format!("{entry:?}")));
            assert!(error.to_string().contains("control character"));
        }
    }

    // WO-291@v3: prove a file alias and a directory use canonical filters of different scope.
    #[test]
    fn existing_directories_use_subpath_and_files_use_literal() {
        assert_eq!(
            profile(&["/tmp/dir", "/tmp/x"], &FS),
            "(version 1)\n(allow default)\n\
             (deny file-read-data (literal \"/private/tmp/x\"))\n\
             (deny file-read-data (subpath \"/private/tmp/dir\"))\n"
        );
    }

    // WO-291@v3: prove absent components below an alias survive canonicalization.
    #[test]
    fn missing_leaves_keep_the_suffix_below_the_deepest_ancestor() {
        // WO-291@v3: give the deepest existing prefix a distinct target from its parent.
        let fs = FakeFs {
            entries: &[
                ("/var", "/private/var", true),
                ("/var/cache", "/secrets", true),
            ],
            case_insensitive: false,
        };
        assert_eq!(
            profile(&["/var/cache/new/leaf"], &fs),
            "(version 1)\n(allow default)\n(deny file-read-data (literal \"/secrets/new/leaf\"))\n"
        );
    }

    // WO-291@v3: pin the regex anchors, wildcard scope and escaped punctuation.
    #[test]
    fn glob_uses_an_anchored_regex() {
        // WO-291@v3: include metacharacters that are ordinary characters in the protect grammar.
        let compiled = profile(&["/tmp/a.(b)[c]+{d}^$|?/item*.key"], &FS);
        assert_eq!(
            compiled.lines().nth(2).unwrap(),
            r##"(deny file-read-data (regex #"^/private/tmp/a\.\(b\)\[c\]\+\{d\}\^\$\|[^/]/item[^/]*\.key$"))"##
        );
        assert_eq!(compiled.lines().count(), 3);
        assert!(!compiled.contains("(literal"));
    }

    // WO-291@v3: preserve both recursive glob forms used by protect policies.
    #[test]
    fn recursive_globs_span_directories() {
        // WO-291@v3: cover omitted directory levels and arbitrary descendants.
        let compiled = profile(&["**/.env", "/tmp/dir/**"], &FS);
        assert!(compiled.contains(r##"(regex #"^/(.*/)?\.env$")"##));
        assert!(compiled.contains(r##"(regex #"^/private/tmp/dir/.*$")"##));
    }

    // WO-291@v3: pin case folding in the canonical prefix and the wildcard component.
    #[test]
    fn glob_folds_case_on_a_case_insensitive_volume() {
        // WO-291@v3: change only the case behavior of the fixture volume.
        let fs = FakeFs {
            case_insensitive: true,
            ..FS
        };
        // WO-291@v3: expect both ASCII cases in literal portions of the expression.
        let compiled = profile(&["/tmp/Config?.Env"], &fs);
        assert!(compiled.contains(concat!(
            "^/[pP][rR][iI][vV][aA][tT][eE]/[tT][mM][pP]/",
            r"[cC][oO][nN][fF][iI][gG][^/]\.[eE][nN][vV]$"
        )));
    }

    // WO-291@v3: prove a quote inside a glob survives the Seatbelt string layer.
    #[test]
    fn glob_with_quotes_uses_an_escaped_string() {
        // WO-291@v3: combine a quote with both a literal backslash and an escaped regex dot.
        let compiled = profile(&[r#"/tmp/a"b\c.*"#], &FS);
        // WO-291@v3: the ordinary string carries the regex unchanged after decoding.
        let deny = compiled.lines().nth(2).unwrap();
        assert_eq!(
            deny,
            r#"(deny file-read-data (regex "^/private/tmp/a\"b\\\\c\\.[^/]*$"))"#
        );
        assert_eq!(quoted_token(deny), r#"^/private/tmp/a"b\\c\.[^/]*$"#);
    }

    // WO-291@v3: prove repeated inputs and canonical aliases do not change the profile.
    #[test]
    fn output_is_sorted_and_deduplicated() {
        // WO-291@v3: compile duplicates and two spellings of the same existing file.
        let entries = ["/tmp/y", "/tmp/x", "/private/tmp/x", "/tmp/y"];
        // WO-291@v3: pin the order of the distinct filters.
        let compiled = profile(&entries, &FS);
        assert_eq!(compiled, profile(&entries, &FS));
        assert_eq!(compiled, profile(&["/tmp/x", "/tmp/y"], &FS));
        assert_eq!(
            compiled,
            "(version 1)\n(allow default)\n\
             (deny file-read-data (literal \"/private/tmp/x\"))\n\
             (deny file-read-data (literal \"/private/tmp/y\"))\n"
        );
    }

    // WO-291@v3: pin the entire profile when no paths are protected.
    #[test]
    fn empty_input_has_only_the_preamble() {
        assert_eq!(profile(&[], &FS), "(version 1)\n(allow default)\n");
    }

    // WO-291@v3: verify actual macOS enforcement with a blocked read and an allowed control.
    #[cfg(target_os = "macos")]
    #[test]
    fn sandbox_exec_denies_decoy_allows_hosts() {
        use std::process::Command;

        // WO-291@v3: isolate the profile and decoy from other test runs.
        let dir = crate::test_scratch_dir("sandbox-floor");
        // WO-291@v3: use an existing file so the test exercises canonical file resolution.
        let decoy = dir.join("decoy.txt");
        fs::write(&decoy, b"decoy\n").unwrap();
        // WO-291@v3: pass the exact compiler output to both child processes.
        let profile_path = dir.join("floor.sb");
        fs::write(
            &profile_path,
            compile_floor_profile(std::slice::from_ref(&decoy), &RealFs).unwrap(),
        )
        .unwrap();

        // WO-291@v3: run both reads with the same executable and profile.
        let cat = |path: &Path| {
            Command::new("/usr/bin/sandbox-exec")
                .arg("-f")
                .arg(&profile_path)
                .arg("/bin/cat")
                .arg(path)
                .env("LC_ALL", "C")
                .output()
                .unwrap()
        };
        // WO-291@v3: attempt to read the protected file.
        let denied = cat(&decoy);
        // WO-291@v3: verify the same profile preserves an unrelated read.
        let allowed = cat(Path::new("/etc/hosts"));
        fs::remove_dir_all(dir).unwrap();

        // WO-291@v3: require the denial to come from opening the decoy.
        let stderr = String::from_utf8_lossy(&denied.stderr);
        assert!(
            !denied.status.success()
                && stderr.contains("decoy.txt")
                && stderr.contains("Operation not permitted"),
            "{stderr}"
        );
        assert!(
            allowed.status.success(),
            "{}",
            String::from_utf8_lossy(&allowed.stderr)
        );
    }
}
