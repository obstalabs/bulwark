#!/usr/bin/env bash
set -euo pipefail

# WO-346@v2: Run the generator with the same Bash version as this test.
scripts_dir=$(cd "$(dirname "$0")" && pwd)

# WO-346@v2: Compare every released heading and entry against the source in order.
check_release() {
  # WO-346@v2: Keep the independent extraction bounded to the requested release.
  local version=$1 pattern expected actual release_page
  pattern=${version//./[.]}
  expected=$(sed -n "/^## \\[$pattern\\]/,/^## /p" "$scripts_dir/../CHANGELOG.md" |
    sed -E '/^## /d; /^[[:space:]]*<!--.*-->[[:space:]]*$/d; s/<!--[^>]*-->[[:space:]]*//g' |
    awk 'NF {started = 1} started {print}')

  # WO-346@v2: Check comments across the full page and diff the complete changelog block.
  release_page=$("$BASH" "$scripts_dir/release-notes.sh" "$version")
  if [[ $release_page == *'<!--'* ]]; then
    printf 'Release %s contains an HTML comment.\n' "$version" >&2
    return 1
  fi
  actual=$(printf '%s\n' "$release_page" | awk '/^\*\*Bulwark v/ {exit} {print}')
  diff -u <(printf "## What's new in %s\n\n%s\n" "$version" "$expected") \
    <(printf '%s\n' "$actual")

  # WO-346@v2: Checksum the entire existing install heredoc with its version normalized.
  local install_checksum
  install_checksum=$(printf '%s\n' "$release_page" |
    sed -n "/^\*\*Bulwark v/,\$ { s/$pattern/@VERSION@/g; p; }" | cksum)
  if [[ $install_checksum != '3970022571 1473' ]]; then
    printf 'Release %s install text differs from the preserved instructions.\n' "$version" >&2
    return 1
  fi
  printf '%s\n\n' "$actual"
}

# WO-346@v2: Require the diagnostic and a failure status without any release page.
check_failure() {
  # WO-346@v2: Capture both output streams and retain the generator exit status.
  local version=$1 label=$2 output status
  if output=$("$BASH" "$scripts_dir/release-notes.sh" "$version" 2>&1); then
    printf 'Expected %s section [%s] to fail.\n' "$label" "$version" >&2
    return 1
  else
    status=$?
  fi
  if [[ $output != "CHANGELOG.md section [$version] is missing or has no entries." ]]; then
    printf 'Unexpected output for %s section [%s]: %s\n' "$label" "$version" "$output" >&2
    return 1
  fi
  printf '%s section (exit %s): %s\n' "$label" "$status" "$output"
}

# WO-346@v2: Print the verified historical entries and exercise both failure cases.
check_release 0.13.1
check_release 0.13.0
check_failure 999.999.999 Missing
RELEASE_CHANGELOG=/dev/stdin check_failure 1.0.0 Empty <<'CHANGELOG'
## [1.0.0] - 2026-12-27

### Fixed

<!--
- This entry is hidden in a comment.
-->
- <!-- This entry has no visible text. -->

## [0.9.0]

- This entry belongs to another release.
CHANGELOG

# WO-346@v2: A comment-only bullet must disappear even when the section has a visible entry.
fixture_page=$(RELEASE_CHANGELOG=/dev/stdin "$BASH" "$scripts_dir/release-notes.sh" 1.0.0 <<'CHANGELOG'
## [1.0.0]

### Fixed

- Kept entry.
- <!-- This entry has no visible text. -->
CHANGELOG
)
diff -u <(printf "## What's new in 1.0.0\n\n### Fixed\n\n- Kept entry.\n\n") \
  <(printf '%s\n' "$fixture_page" | awk '/^\*\*Bulwark v/ {exit} {print}')
printf 'Install text preserved and comment-only bullet omitted.\n'
