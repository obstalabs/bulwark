# macOS: permissions, how the gate is wired, and common problems

Bulwark's macOS gate runs as a **root-launched, signed Endpoint Security (ES)
process** — no kernel extension, no system extension, nothing installed into the OS.
That design needs two privileges, and getting them right is the difference between
"it works" and "it silently does nothing." This page explains *why* each is needed,
the one setup gotcha worth knowing, and how to diagnose the handful of errors people
actually hit.

## What the gate needs, and why

**1. Root.** Endpoint Security clients must be privileged — macOS only lets a root
process subscribe to `ES_EVENT_TYPE_AUTH_OPEN` (the event Bulwark answers to allow or
deny a file open). This is an Apple platform rule, not a Bulwark choice. So you run
`sudo bulwark run ...`. (Tempted to make that passwordless? Read
[docs/macos-sudo.md](macos-sudo.md) first — the agent drops to the invoking user
by default, but `--allow-root` and setuid-root re-escalation still leave a root path.
A `NOPASSWD` rule for `bulwark` is a root-shell hole.)

Root must also never execute a **user-writable** binary: a Homebrew-installed Bulwark
is owned by your user, so any process you run (or a confined agent, during a run) can
overwrite it and own the next root launch. Bulwark refuses to start as root from a
non-root-owned (or group/other-writable) binary or ancestor. Run `sudo bulwark
install-root` once to install a root-owned copy, and use the path it prints — see
[docs/macos-sudo.md](macos-sudo.md).

**2. Full Disk Access (FDA) for the terminal that launches Bulwark.** This is the one
that surprises people — *"a security tool is asking for Full Disk Access?"* Here's the
honest reason: macOS gates the **creation of an ES client** behind FDA. Without FDA,
`es_new_client()` returns `ERR_NOT_PERMITTED` and the gate can't start at all. It is
not that Bulwark wants to read your disk — it never reads file *contents*; it decides
*allow/deny on inode* and the bytes never flow through it. FDA is simply the TCC
permission Apple attaches to the ES capability. No FDA → no gate.

> Bulwark reports FDA as an **advisory** in `bulwark doctor`, because macOS only
> *proves* the grant when `es_new_client()` actually runs. A green doctor with the FDA
> advisory still means "grant it or the gate won't start."

## The one gotcha: FDA is granted per *terminal app*, and `sudo` complicates it

Full Disk Access is granted to an **application** (Terminal.app, iTerm, Ghostty,
WezTerm, …), not to a shell or a window. Two consequences:

- The grant applies to the **terminal app you launch Bulwark from**. If you run
  Bulwark from iTerm, iTerm needs FDA — granting it to Apple's Terminal.app does
  nothing for iTerm.
- After granting FDA, **fully quit and reopen** the terminal app. The permission only
  applies to newly-launched processes; an already-running terminal won't pick it up.
- Under `sudo`, macOS may attribute the FDA grant to a different *responsible process*
  than your terminal. If `sudo bulwark ...` still reports `ERR_NOT_PERMITTED` even
  though the terminal has FDA, either grant FDA to your shell binary
  (e.g. `/bin/zsh`), or start a root login shell first (`sudo -i`) and run Bulwark
  from there.

### Recommended (not required): a dedicated terminal for gated runs

You do **not** need a separate terminal — your normal one with FDA works. But granting
Full Disk Access to your everyday terminal is a broad permission, and an ES client in
AUTH mode holds each `open()` until it answers. Many people prefer a **dedicated
terminal profile/app used only for `bulwark run`**: it keeps the FDA grant off your
daily driver and keeps gated sessions separate from the agent sessions you're running
elsewhere. Treat it as hygiene, not a requirement.

## How the wiring fits together (so nothing surprises you)

```
sudo bulwark run --protect <path> -- <agent>
      │
      ├─ launches the signed ES edge (bulwark_es_gate.app) as root
      │     └─ es_new_client()      ← needs FDA; fails with code 4 (ERR_NOT_PERMITTED) without it
      ├─ subscribes to AUTH_OPEN     ← the kernel now pauses each open() by the tree
      ├─ starts <agent> STOPPED, resumes it only once the edge is ready
      └─ each open() by the tree → edge answers allow/deny by inode → kernel proceeds
```

- **Which process gets gated is decided by membership, not by FDA.** The edge reads the
  opening process's PID from the kernel **audit token** and checks it against the set of
  supervised PIDs it tracks from fork/exec/exit events (a parent-chain walk is the
  fallback); the supervised tree is what is judged (in a deny-list run, a process
  whose ancestry cannot be read, or is more than 16 parents deep, is denied too). So FDA is what lets the *gate*
  exist — it is not what confines the agent. A supervised child (even a deep grandchild)
  inheriting FDA is still gated, because membership is by process, which the process
  cannot forge. (See [docs/containment-boundaries.md](containment-boundaries.md).)
- **No system extension is installed.** The gate is a normal (privileged) process.
  Recovery is just `sudo pkill bulwark_es_gate` — there is no OS state to clean up.
- **Crash posture (honest):** if the ES edge dies mid-run, the kernel releases its
  AUTH_OPEN subscription and opens are allowed. The supervisor then kills only the
  main agent process; its descendants can keep running ungated. macOS has no
  Landlock-style floor, so unlike Linux `--hardened`, a killed gate fails *open*.
  The agent cannot trigger this itself:
  by default it runs unprivileged (dropped to the invoking user) and cannot kill the
  root edge; only an *external* root process can do this. See
  [docs/macos.md](macos.md) for the full crash-posture discussion.

## Common problems → what they mean

| You see | Cause | Fix |
|---|---|---|
| `sudo: bulwark: command not found` (right after `brew install`) | `sudo` uses a locked-down `secure_path` that does **not** include Homebrew's bin (`/opt/homebrew/bin` on Apple Silicon, `/usr/local/bin` on Intel), so it can't find the CLI. | Run by full path: `sudo "$(which bulwark)" doctor`. `run` as root refuses the Homebrew copy: install a root-owned one once with `sudo "$(which bulwark)" install-root` and use the path it prints. With a Homebrew-installed agent (e.g. a Node-based CLI), also carry your PATH so the agent's runtime is found: `sudo env "PATH=$PATH" <installed> run --protect <path> -- <agent>`. (Plain `sudo -E` does **not** fix the command lookup — it preserves env vars but still resolves the command via `secure_path`.) |
| `es_new_client failed: 4` and `ES edge exited before readiness: exit status: 66` | The launching terminal lacks **Full Disk Access** (`ERR_NOT_PERMITTED`). | Grant FDA to the terminal app (System Settings → Privacy & Security → Full Disk Access), **fully quit + reopen** it. If still failing under `sudo`, grant FDA to the shell binary or use `sudo -i`. |
| `... is not an executable file` with a `~` in the path | The shell didn't expand `~` (it stays literal inside double quotes). | Use `$HOME` instead of `~` inside quotes, or don't quote the path. With a packaged install you normally don't set this at all (the CLI finds the gate automatically). |
| `cat: <file>: No such file or directory` | The file you tried to read **doesn't exist** — this is not a gate result. | Test `--protect` against a file that actually exists. A gate denial reads `Operation not permitted`, not `No such file`. |
| `doctor` says `no ES edge found` | Neither auto-discovery nor `BULWARK_MACOS_ES_GATE` located the gate bundle. | Use the packaged install (`brew install obstalabs/tap/bulwark`) so the gate ships beside the CLI, or set `BULWARK_MACOS_ES_GATE` to the gate binary. |
| The agent read a protected file anyway | The gate never started (check for the `AUTH_OPEN gate live` line), or the path wasn't actually protected. | Confirm `bulwark doctor` is fully green and you see `[bulwark-es] AUTH_OPEN gate live ...` before the agent runs. No live line → the gate isn't enforcing. |

## The 30-second sanity check

```sh
sudo "$(which bulwark)" install-root   # once; <installed> = the path it prints
sudo <installed> doctor                # every line [ok]; FDA advisory is fine
echo decoy > /tmp/bulwark-decoy        # a throwaway file, never a real key
sudo <installed> run --protect /tmp/bulwark-decoy -- bash -c 'cat /tmp/bulwark-decoy'
# expect:  ... Operation not permitted
```

If `doctor` is green and the read is denied, your setup is correct. If the read is
*allowed*, it's almost always the FDA grant not reaching the gate process — re-read the
`sudo`/FDA note above.
