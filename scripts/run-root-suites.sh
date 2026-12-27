#!/usr/bin/env bash
# WO-311: self-contained root-suite runner for the remote bulwark suites.
#
# WO-317: run remote_receipts alongside the deployment, hardened and lane suites.
# WO-232@v2: also run the direct gate's remote lane ownership proof.
# Runs the localhost SSH suites as root on a
# disposable test VM — nullbot (arm64) or bulwark-vm-amd64 (x86_64). It provisions
# everything the suites need so they are deterministic and never reach GitHub:
#   - passwordless `ssh <test-user>@localhost` for the root launcher,
#   - passwordless sudo for the test user (the remote gate escalates),
#   - a PINNED hivebus for the cross-tool seed/fingerprint proof, installed under a
#     script-owned root-only directory (the host's own hivebus is never modified),
#   - a script-owned known_hosts file for every localhost ssh (root's is never edited),
#   - a fault-injection build (the dist test's loopback release-URL seam).
#
# Usage (on the VM, from the repo root, as root):
#   sudo scripts/run-root-suites.sh
# Logs are written to /var/tmp/bulwark-root-suites-<timestamp>/<suite>.log.
set -euo pipefail

# --- hivebus pin (WO-311 criterion 3) ---------------------------------------
# Version determined from the hivebus repo's v0.3.2 tag, which carries the
# `answer --signing-key --print-public-key` surface the cross-tool proof needs.
# WO-311: pin the hivebus release the cross-tool proof runs against.
HIVEBUS_VERSION="0.3.2"
# sha256 of the linux release tarballs, from https://github.com/obstalabs/hivebus/releases/download/v0.3.2/checksums.txt
# WO-311: the x86_64 tarball's published checksum.
HIVEBUS_SHA256_X86_64="b5c91b815959bbe15c67c7857d2da5f10665f3dd26cb1014b2413f3618d594b7"
# WO-311: the arm64 tarball's published checksum.
HIVEBUS_SHA256_ARM64="f47d4aed7f8a6c0bde77d55780926b7086e5109c18b6e4ea664187ecb27ae971"

# WO-311: the login the localhost ssh suites use.
# WO-339@v2: keep provisioning tied to the login hard-coded in the suites.
readonly TEST_USER=nullbot

# WO-339@v2: leave ample headroom above the roughly 251-second lane safety suite.
readonly SUITE_TIME_LIMIT=900s

# WO-339@v2: protect the engine path shared by all of the remote suites.
readonly ENGINE_PATH=/usr/local/bin/bulwark

# The caller's PATH (`sudo env PATH=...`, a stripped login) often lacks the system
# admin directories that hold useradd, visudo and sshd; the runner must not depend on it.
# WO-311: do not depend on the caller's PATH for the admin tools.
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

# WO-311: prefix runner progress lines.
log() { printf '[run-root-suites] %s\n' "$*"; }
# WO-311: a setup failure stops the run with a message.
die() { printf '[run-root-suites] FATAL: %s\n' "$*" >&2; exit 1; }

# WO-339@v2: reject an incompatible login before touching the VM or running tests.
[[ "${BULWARK_TEST_USER-$TEST_USER}" == "$TEST_USER" ]] \
    || die "BULWARK_TEST_USER must be $TEST_USER (the localhost suites use $TEST_USER)"

# One temp root for everything this run stages, removed on every exit path (die included).
# WO-311: one staging root, removed on every exit path.
WORK_TMP=""
# WO-339@v2: register the original linger state before attempting to change it.
LINGER_RESTORE=""
# WO-311: remove the staging root if it was made.
# WO-339@v2: restore linger and discard private engine installs on exit.
cleanup() {
    # WO-339@v2: let restoration finish if shutdown signals reach the whole process group.
    trap '' HUP INT TERM
    if [ -n "$LINGER_RESTORE" ] && ! loginctl "$LINGER_RESTORE" "$TEST_USER"; then
        [ -z "$WORK_TMP" ] || rm -rf "$WORK_TMP"
        die "could not restore linger for $TEST_USER ($LINGER_RESTORE)"
    fi
    [ -z "$WORK_TMP" ] || rm -rf "$WORK_TMP"
}
trap cleanup EXIT
# WO-339@v2: route termination signals through cleanup as well.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

cd "$(dirname "$0")/.."

[ "$(id -u)" -eq 0 ] || die "must run as root (sudo scripts/run-root-suites.sh)"
[ "$(uname -s)" = "Linux" ] || die "the root suites need a Linux VM"
# WO-339@v2: refuse any existing engine, including a dangling symlink, before provisioning.
[[ ! -e "$ENGINE_PATH" && ! -L "$ENGINE_PATH" ]] || die "engine already installed at $ENGINE_PATH"
command -v cargo >/dev/null 2>&1 || die "cargo not on root's PATH; install the Rust toolchain for root"
# Every non-coreutils tool the runner calls, checked up front so a missing one fails at the start by name.
# WO-339@v2: require the deadline and namespace tools before provisioning the VM.
# WO-339@v2: require mount for the suite-private engine directory.
for tool in ssh ssh-keygen sshd sudo visudo getent curl sha256sum tar timeout unshare ip mount; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool not found on PATH ($PATH)"
done
# useradd is only needed when the test user does not exist yet.
id "$TEST_USER" >/dev/null 2>&1 || command -v useradd >/dev/null 2>&1 \
    || die "useradd not found on PATH ($PATH) and $TEST_USER does not exist"
# /var/tmp rather than $TMPDIR: the ssh shim is executed from here and /tmp is
# sometimes mounted noexec. mktemp makes the directory mode 0700.
WORK_TMP="$(mktemp -d /var/tmp/bulwark-root-suites-work.XXXXXX)"

# --- script-owned tools (WO-311) --------------------------------------------
# Everything the proof runs as root lives under one base that is root-owned with
# every ancestor root-owned and not group/other-writable (the guard the
# production-lane engine uses). The host's own /usr/local/bin/hivebus and
# ~/.ssh/known_hosts are never modified.
TEST_TOOLS_BASE="/usr/local/libexec/bulwark-test"

# Fail unless <path> and every ancestor up to / is root-owned and not group/other-writable.
# WO-311: refuse a tools path a non-root user could swap.
require_root_owned_chain() {
    local p="$1" st owner mode
    while :; do
        st="$(stat -L -c '%u %a' "$p")" || die "cannot stat $p"
        owner="${st%% *}"
        mode="${st##* }"
        [ "$owner" = "0" ] || die "$p must be root-owned (it is executed or trusted as root)"
        [ $((8#$mode & 8#022)) -eq 0 ] || die "$p must not be group/other-writable (mode $mode)"
        [ "$p" = "/" ] && break
        p="$(dirname "$p")"
    done
}

# WO-311: create the root-only tools base and check its chain.
ensure_tools_base() {
    install -d -m 755 -o root -g root "$TEST_TOOLS_BASE"
    require_root_owned_chain "$TEST_TOOLS_BASE"
}

# Route every ssh and scp the runner, the tests and `bulwark ssh` itself make to a
# script-owned known_hosts file, via shims first on PATH. scp needs its own shim:
# it executes /usr/bin/ssh by absolute path, so an ssh shim alone never sees it
# (`bulwark ssh --deploy scp` calls scp). Each shim execs the real tool by
# absolute path and adds ONLY `-o UserKnownHostsFile=<file>` (scp forwards -o to
# its ssh). Shims and file live in WORK_TMP, a fresh root-only (0700) directory
# removed by the EXIT trap: a stale localhost host key (a re-imaged VM) cannot
# fail the proof, root's own known_hosts is never edited, and nothing persists.
# WO-311: keep the runner's host keys out of root's known_hosts.
setup_ssh_shim() {
    local tool real bindir known_hosts
    bindir="$WORK_TMP/bin"
    known_hosts="$WORK_TMP/known_hosts"
    install -d -m 700 -o root -g root "$bindir"
    install -m 600 -o root -g root /dev/null "$known_hosts"
    for tool in ssh scp; do
        real="$(command -v "$tool" || true)"
        [ -n "$real" ] || continue # ssh is guaranteed by the preflight; scp is optional
        case "$real" in /*) ;; *) die "cannot resolve an absolute path for $tool (got '$real')" ;; esac
        printf '#!/bin/sh\nexec %q -o UserKnownHostsFile=%q "$@"\n' "$real" "$known_hosts" > "$bindir/$tool"
        chmod 700 "$bindir/$tool"
        log "$tool shim active: $bindir/$tool (execs $real; adds only UserKnownHostsFile=$known_hosts)"
    done
    export PATH="$bindir:$PATH"
}

# --- localhost-ssh + sudo for the test user (WO-311 criterion 5) ------------
# WO-311: provision the test user, key, sudo rule and sshd.
setup_ssh() {
    id "$TEST_USER" >/dev/null 2>&1 || useradd -m "$TEST_USER"
    local home grp
    home="$(getent passwd "$TEST_USER" | cut -d: -f6)"
    [ -n "$home" ] || die "cannot resolve home for $TEST_USER"
    # An existing test user need not have a same-named group or a home directory.
    grp="$(id -gn "$TEST_USER")"
    [ -d "$home" ] || install -d -m 755 -o "$TEST_USER" -g "$grp" "$home"

    # The root launcher ssh's to <test-user>@localhost; authorize root's key.
    # The private key is the source of truth: a VM can hold it without its .pub,
    # so derive the public half from it instead of assuming both files exist.
    local key=/root/.ssh/id_ed25519
    install -d -m 700 /root/.ssh
    [ -f "$key" ] || ssh-keygen -q -t ed25519 -N '' -f "$key"
    local pub
    pub="$(ssh-keygen -y -P '' -f "$key")" \
        || die "cannot derive the public key from $key (passphrase-protected?)"
    [ -f "$key.pub" ] || { printf '%s\n' "$pub" > "$key.pub"; chmod 644 "$key.pub"; }
    install -d -m 700 -o "$TEST_USER" -g "$grp" "$home/.ssh"
    local ak="$home/.ssh/authorized_keys"
    touch "$ak"
    chown "$TEST_USER:$grp" "$ak"
    chmod 600 "$ak"
    if ! grep -qxF "$pub" "$ak"; then
        # Keep an existing file's last line intact if it lacks a trailing newline.
        [ ! -s "$ak" ] || [ -z "$(tail -c1 "$ak")" ] || printf '\n' >> "$ak"
        printf '%s\n' "$pub" >> "$ak"
    fi

    # The remote gate escalates via sudo; give the test user passwordless sudo.
    # Validate a candidate BEFORE installing it: an invalid file left in
    # sudoers.d would break sudo for the whole host.
    local sudo_cand="$WORK_TMP/bulwark-root-suites.sudoers"
    printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$TEST_USER" > "$sudo_cand"
    visudo -cf "$sudo_cand" >/dev/null || die "invalid sudoers entry"
    [ -d /etc/sudoers.d ] || install -d -m 750 /etc/sudoers.d
    install -m 440 -o root -g root "$sudo_cand" /etc/sudoers.d/bulwark-root-suites

    # sshd must be listening for the localhost target; a minimal image can lack
    # host keys (-A creates only the absent ones).
    ssh-keygen -A >/dev/null 2>&1 || true
    systemctl enable --now ssh >/dev/null 2>&1 \
        || systemctl enable --now sshd >/dev/null 2>&1 \
        || service ssh start >/dev/null 2>&1 \
        || true

    # Prove the exact transport the suites use before running anything. A
    # just-started sshd needs a moment, so retry quietly and show the real ssh
    # error only if it never comes up.
    local n ssh_ok=""
    for ((n = 0; n < 10; n++)); do
        if ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new \
            "$TEST_USER@localhost" true >/dev/null 2>&1; then
            ssh_ok=1
            break
        fi
        sleep 1
    done
    if [ -z "$ssh_ok" ]; then
        ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new \
            "$TEST_USER@localhost" true || :
        die "root cannot ssh to $TEST_USER@localhost passwordlessly"
    fi
    ssh -o BatchMode=yes "$TEST_USER@localhost" 'sudo -n true' \
        || die "$TEST_USER cannot sudo passwordlessly on the remote"
    log "ssh $TEST_USER@localhost + passwordless sudo ready"
}

# True when the hivebus <bin> (a path, or a name looked up on PATH) reports exactly
# the pinned version. Reads the output into a variable and matches it with a
# here-string: `| grep -q` can close the pipe early and fail the pipeline under
# pipefail. Tolerates compact or pretty-printed JSON.
# WO-311: accept only the pinned hivebus version.
hivebus_is_pinned() {
    local bin="$1" out
    command -v "$bin" >/dev/null 2>&1 || return 1
    out="$("$bin" version --json 2>/dev/null)" || return 1
    grep -Eq "\"version\"[[:space:]]*:[[:space:]]*\"$HIVEBUS_VERSION\"" <<<"$out"
}

# --- pinned hivebus (WO-311 criterion 3): missing fails loudly, never skips --
# WO-311: install the pinned hivebus or fail loudly.
setup_hivebus() {
    local arch goarch sha
    arch="$(uname -m)"
    case "$arch" in
        x86_64) goarch="amd64"; sha="$HIVEBUS_SHA256_X86_64" ;;
        aarch64) goarch="arm64"; sha="$HIVEBUS_SHA256_ARM64" ;;
        *) die "unsupported arch for hivebus: $arch" ;;
    esac

    # The proof must run against the pinned version. A pinned hivebus already on
    # PATH is used as is; otherwise the pinned release is installed into a
    # script-owned root-only directory. The host's own hivebus (a dev build, say)
    # is never modified. The tests read the chosen binary from BULWARK_TEST_HIVEBUS.
    if hivebus_is_pinned hivebus; then
        HIVEBUS_BIN="$(command -v hivebus)"
        export BULWARK_TEST_HIVEBUS="$HIVEBUS_BIN"
        log "hivebus $HIVEBUS_VERSION found on PATH; the proof uses $HIVEBUS_BIN"
        return 0
    fi
    if command -v hivebus >/dev/null 2>&1; then
        log "$(command -v hivebus) does not report the pinned $HIVEBUS_VERSION; leaving it untouched and using the pinned release instead"
    fi

    ensure_tools_base
    local dir="$TEST_TOOLS_BASE/hivebus-$HIVEBUS_VERSION"
    HIVEBUS_BIN="$dir/hivebus"
    # A pinned copy from an earlier run is reused, but only from a root-owned chain.
    if [ -f "$HIVEBUS_BIN" ] && require_root_owned_chain "$dir" && hivebus_is_pinned "$HIVEBUS_BIN"; then
        export BULWARK_TEST_HIVEBUS="$HIVEBUS_BIN"
        log "hivebus $HIVEBUS_VERSION already installed at $HIVEBUS_BIN; the proof uses it"
        return 0
    fi

    # Install the pinned release, but only against a real pin.
    if [ "$sha" = "TODO" ] || [ -z "$sha" ]; then
        die "hivebus $HIVEBUS_VERSION is not available at the pin and its sha256 is unset; \
fill HIVEBUS_SHA256_* in this script"
    fi
    local asset="hivebus_${HIVEBUS_VERSION}_linux_${goarch}.tar.gz"
    local url="https://github.com/obstalabs/hivebus/releases/download/v${HIVEBUS_VERSION}/${asset}"
    local tmp="$WORK_TMP/hivebus"
    mkdir -p "$tmp"
    curl -fsSL "$url" -o "$tmp/$asset" || die "cannot download $url"
    echo "$sha  $tmp/$asset" | sha256sum -c - || die "hivebus checksum mismatch (pin vs download)"
    tar xzf "$tmp/$asset" -C "$tmp"
    local found
    found="$(find "$tmp" -type f -name hivebus -print -quit)"
    [ -n "$found" ] || die "hivebus archive did not contain a hivebus binary"
    install -d -m 755 -o root -g root "$dir"
    install -m 755 -o root -g root "$found" "$HIVEBUS_BIN"
    require_root_owned_chain "$HIVEBUS_BIN"
    hivebus_is_pinned "$HIVEBUS_BIN" || die "installed hivebus does not report the pinned version"
    export BULWARK_TEST_HIVEBUS="$HIVEBUS_BIN"
    log "hivebus $HIVEBUS_VERSION installed (checksum verified) at $HIVEBUS_BIN; the proof uses it"
}

# WO-339@v2: keep the test user's shared memory alive across namespaced SSH sessions.
setup_linger() {
    if ! command -v loginctl >/dev/null 2>&1 || ! loginctl list-users >/dev/null 2>&1; then
        log "loginctl or logind unavailable; continuing without enabling linger"
        return
    fi

    # WO-339@v2: logind's persistent marker also works for a user without an active session.
    LINGER_RESTORE=disable-linger
    if [ -e "/var/lib/systemd/linger/$TEST_USER" ]; then
        LINGER_RESTORE=enable-linger
    fi
    loginctl enable-linger "$TEST_USER" || die "could not enable linger for $TEST_USER"
}

# WO-339@v2: kill the process group at the deadline and contain detached SSH jobs
# and watchers in a PID namespace. Private mounts vanish when its processes die.
run_suite() {
    # WO-339@v2: put installs in a fresh runner-owned directory for each suite.
    local engine_stage
    engine_stage="$(mktemp -d "$WORK_TMP/engine.XXXXXX")" || return
    mkdir -m 755 "$engine_stage/upper" "$engine_stage/work" || return

    # WO-339@v2: expand the suite command only inside the namespace.
    # shellcheck disable=SC2016
    timeout --signal=KILL "$SUITE_TIME_LIMIT" \
        unshare --fork --kill-child --mount-proc --net --pid bash -euc '
            # WO-339@v2: direct writes to the engine path into the suite overlay.
            mount -t overlay overlay -o "lowerdir=/usr/local/bin,upperdir=$2/upper,workdir=$2/work" /usr/local/bin
            # WO-339@v2: keep the localhost SSH server inside the suite namespace.
            ip link set lo up
            "$(command -v sshd)" -D -o ListenAddress=127.0.0.1 -o PidFile=none &
            until ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
                "$1@localhost" true >/dev/null 2>&1; do
                kill -0 "$!"
                sleep 1
            done
            # WO-339@v2: pass only test arguments on to cargo.
            shift 2
            # WO-339@v2: keep the shell as PID 1 until the suite exits.
            cargo test "$@"
        ' bash "$TEST_USER" "$engine_stage" "$@"
}

# --- build + run the remote suites (WO-311 criterion 5) --------------------
# WO-311: build, then run each remote suite in turn.
run_suites() {
    local logdir
    logdir="/var/tmp/bulwark-root-suites-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$logdir"
    # WO-317: build the remote receipt writer stall probe alongside the dist seam.
    # Fault injection is debug-only.
    cargo build --tests --features fault-injection
    local suite
    # WO-317: capture the receipt-to-observation proof in the VM log.
    for suite in remote_deploy remote_hardened remote_lane_safety remote_lane_ownership remote_receipts; do
        log "=== $suite ==="
        # WO-317: show the receipt suite's successful guest and receipt output.
        local -a test_args=(--ignored --test-threads=1)
        if [ "$suite" = remote_receipts ]; then
            test_args+=(--show-output)
        fi
        # WO-339@v2: preserve the pipeline failure and identify a timed-out suite.
        run_suite --features fault-injection --test "$suite" -- "${test_args[@]}" 2>&1 \
            | tee "$logdir/$suite.log" || {
                # WO-339@v2: distinguish the deadline's SIGKILL from test failures.
                local status=$?
                if [ "$status" -eq 137 ]; then
                    die "$suite exceeded its time limit ($SUITE_TIME_LIMIT); log: $logdir/$suite.log"
                fi
                return "$status"
            }
    done
    log "all remote suites passed; logs: $logdir"
}

setup_ssh_shim
setup_ssh
# WO-339@v2: enable linger after the account exists and before it runs suites.
setup_linger
setup_hivebus
run_suites
