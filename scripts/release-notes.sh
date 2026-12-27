#!/usr/bin/env bash
set -euo pipefail

# WO-346@v2: Select one changelog section by its release version.
if [[ $# -ne 1 || -z $1 ]]; then
  printf 'Usage: %s <version>\n' "${0##*/}" >&2
  exit 1
fi
version=$1

# WO-346@v2: Read the adjacent project changelog and allow a stream for fixtures.
changelog=${RELEASE_CHANGELOG:-$(dirname "$0")/../CHANGELOG.md}

# WO-346@v2: Buffer the selected section so an absent or empty release emits no page.
if ! entries=$(awk -v heading="## [$version]" '
  # WO-346@v2: Remove inline and multiline comments before checking headings or entries.
  function strip_comments(line,    clean, marker) {
    while (1) {
      if (in_comment) {
        marker = index(line, "-->")
        if (!marker) return clean
        line = substr(line, marker + 3)
        in_comment = 0
      }
      marker = index(line, "<!--")
      if (!marker) return clean line
      clean = clean substr(line, 1, marker - 1)
      line = substr(line, marker + 4)
      in_comment = 1
    }
  }

  # WO-346@v2: Match the exact release heading and stop at the next level-two heading.
  {
    line = strip_comments($0)
    if (line ~ /^##[[:space:]]/) {
      if (selected) exit
      suffix = substr(line, length(heading) + 1)
      selected = index(line, heading) == 1 && suffix ~ /^([[:space:]]|$)/
      next
    }
    if (!selected) next

    # WO-346@v2: Ignore comment-only lines and count only list items with content.
    if (line ~ /^[[:space:]]*$/ && $0 !~ /^[[:space:]]*$/) next
    # WO-346@v2: Drop list markers whose content was entirely a comment.
    if (line != $0 && line ~ /^[[:space:]]*[-+*][[:space:]]*$/) next
    if (line ~ /^[-+*][[:space:]]+[^[:space:]]/) has_entry = 1
    if (line != $0) sub(/^([-+*])[[:space:]]+/, substr(line, 1, 1) " ", line)
    section = section line "\n"
  }

  # WO-346@v2: Fail a release with no entries even if it has category headings.
  END {
    if (!has_entry) exit 1
    sub(/^\n+/, "", section)
    sub(/\n+$/, "", section)
    print section
  }
' "$changelog"); then
  printf 'CHANGELOG.md section [%s] is missing or has no entries.\n' "$version" >&2
  exit 1
fi

# WO-346@v2: Prepend changelog entries to the existing installation instructions.
printf "## What's new in %s\n\n%s\n\n" "$version" "$entries"
cat <<NOTES
**Bulwark v${version}** — a kernel-boundary file-read gate for AI agent process trees. Linux (fanotify) & macOS (Endpoint Security).

## Install

**Homebrew (recommended, Linux & macOS):**
\`\`\`sh
brew install obstalabs/tap/bulwark
\`\`\`

**macOS installer package (signed & notarized):**
\`\`\`sh
brew install --cask obstalabs/tap/bulwark
\`\`\`

**Manual download:** grab the archive for your platform below, then:
\`\`\`sh
tar xzf bulwark-${version}-<target>.tar.gz
sudo install -m 0755 bulwark-${version}-<target>/bulwark /usr/local/bin/bulwark
\`\`\`
On macOS the archive also bundles the signed \`bulwark_es_gate.app\` (the Endpoint Security gate); keep it alongside the binary.

## Quick start
\`\`\`sh
# Run an agent, but deny it any read of your SSH keys — enforced by the kernel.
sudo bulwark run --protect ~/.ssh -- claude
\`\`\`

## Which archive?
| Platform | Archive |
|----------|---------|
| Linux x86_64 | \`bulwark-${version}-x86_64-unknown-linux-musl.tar.gz\` (static, runs on any distro; \`-gnu\` needs glibc 2.31 or newer) |
| Linux aarch64 | \`bulwark-${version}-aarch64-unknown-linux-musl.tar.gz\` (static; \`-gnu\` needs glibc 2.31 or newer) |
| macOS Apple Silicon | \`bulwark-${version}-aarch64-apple-darwin.tar.gz\` (or \`.pkg\`) |
| macOS Intel | \`bulwark-${version}-x86_64-apple-darwin.tar.gz\` (or \`.pkg\`) |

Every archive ships with a \`.sha256\` checksum. See the [README](https://github.com/obstalabs/bulwark#readme) for usage, the boundary model, and what Bulwark does **not** do.
NOTES
