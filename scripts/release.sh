#!/usr/bin/env bash
# Builds and describes rex-mcp releases. The Distribution and Release workflows call it,
# and it runs the same way locally.
#
#   scripts/release.sh version                 the version in Cargo.toml
#   scripts/release.sh bump 0.2.0              set the version in Cargo.toml and Cargo.lock
#   scripts/release.sh targets                 the release targets, one per line
#   scripts/release.sh package TARGET BINARY   archive a built binary into dist/release
#   scripts/release.sh checksums               write dist/release/SHA256SUMS
#   scripts/release.sh formula                 write dist/release/rex-mcp.rb from SHA256SUMS
#   scripts/release.sh nix                     write nix/release.json from SHA256SUMS
#   scripts/release.sh notes COMMIT            release notes for COMMIT since the last release
#   scripts/release.sh assets                  the files a release has, one per line
#
# Archives are named rex-mcp-vVERSION-TARGET.tar.gz, which the install script, mise's
# github backend and cargo-binstall all look for.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
dist="$root/dist/release"
repo="phongndo/rex-mcp"

# Keep in step with the matrix in .github/workflows/dist.yml.
targets=(
  aarch64-apple-darwin
  x86_64-apple-darwin
  aarch64-unknown-linux-musl
  x86_64-unknown-linux-musl
)

fail() {
  echo "release.sh: $*" >&2
  exit 1
}

version() {
  # The [workspace.package] version, which every crate inherits.
  awk '
    /^\[/ { section = $0 }
    section == "[workspace.package]" && $1 == "version" {
      gsub(/"/, "", $3); print $3; exit
    }' "$root/Cargo.toml"
}

semver() {
  [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "not a version: $1"
}

sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | awk '{ print $1 }'
  else
    shasum -a 256 "$1" | awk '{ print $1 }'
  fi
}

archive_name() {
  echo "rex-mcp-v$(version)-$1"
}

cmd_bump() {
  local to=${1:-}
  semver "$to"
  local from
  from=$(version)
  [[ $to != "$from" ]] || fail "already at $to"
  # Only the [workspace.package] version line changes.
  awk -v to="$to" '
    /^\[/ { section = $0 }
    section == "[workspace.package]" && $1 == "version" && !done {
      print "version = \"" to "\""; done = 1; next
    }
    { print }' "$root/Cargo.toml" >"$root/Cargo.toml.new"
  mv "$root/Cargo.toml.new" "$root/Cargo.toml"
  (cd "$root" && cargo update --workspace --quiet)
  [[ $(version) == "$to" ]] || fail "could not set the version to $to"
  echo "$from -> $to. Commit, push to main, then: gh workflow run release.yml"
}

cmd_package() {
  local target=${1:-} binary=${2:-}
  [[ " ${targets[*]} " == *" $target "* ]] || fail "unknown target: $target"
  [[ -x $binary ]] || fail "not an executable: $binary"

  local name
  name=$(archive_name "$target")
  local stage="$dist/$name"
  rm -rf "$stage"
  mkdir -p "$stage"
  cp "$binary" "$stage/rex-mcp"
  cp "$root/LICENSE" "$root/README.md" "$stage/"
  if [[ -f $root/dist/THIRD_PARTY_LICENSES.html ]]; then
    cp "$root/dist/THIRD_PARTY_LICENSES.html" "$stage/"
  fi

  # The same inputs give the same archive: fixed order, owner and times.
  local epoch=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}
  local tar=tar
  command -v gtar >/dev/null && tar=gtar
  if "$tar" --version 2>/dev/null | grep -q 'GNU tar'; then
    "$tar" -C "$dist" --sort=name --owner=0 --group=0 --numeric-owner \
      --mtime="@$epoch" --format=ustar -cf - "$name" | gzip -9n >"$dist/$name.tar.gz"
  else
    # bsdtar, for a local run on macOS without GNU tar.
    find "$stage" -exec touch -h -t "$(date -r "$epoch" +%Y%m%d%H%M.%S)" {} +
    "$tar" -C "$dist" --uid 0 --gid 0 --uname root --gname root -cf - "$name" | gzip -9n >"$dist/$name.tar.gz"
  fi
  rm -rf "$stage"
  (cd "$dist" && printf '%s  %s\n' "$(sha256 "$name.tar.gz")" "$name.tar.gz" >"$name.tar.gz.sha256")
  echo "$dist/$name.tar.gz"
}

cmd_checksums() {
  local missing=() target
  for target in "${targets[@]}"; do
    [[ -f "$dist/$(archive_name "$target").tar.gz" ]] || missing+=("$target")
  done
  ((${#missing[@]} == 0)) || fail "no archive for: ${missing[*]}"
  (cd "$dist" && for file in *.tar.gz; do
    printf '%s  %s\n' "$(sha256 "$file")" "$file"
  done) >"$dist/SHA256SUMS"
  # Each archive's own .sha256 must agree with the combined list.
  (cd "$dist" && cat ./*.tar.gz.sha256 | diff - SHA256SUMS >/dev/null) ||
    fail "SHA256SUMS disagrees with the per-archive .sha256 files"
  cat "$dist/SHA256SUMS"
}

checksum_of() {
  local asset sum
  asset="$(archive_name "$1").tar.gz"
  sum=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$dist/SHA256SUMS")
  [[ $sum =~ ^[0-9a-f]{64}$ ]] || fail "no checksum for $asset in SHA256SUMS"
  echo "$sum"
}

url_of() {
  echo "https://github.com/$repo/releases/download/v$(version)/$(archive_name "$1").tar.gz"
}

cmd_formula() {
  local target
  for target in "${targets[@]}"; do checksum_of "$target" >/dev/null; done
  source_for() {
    printf '      url "%s"\n      sha256 "%s"\n' "$(url_of "$1")" "$(checksum_of "$1")"
  }
  cat >"$dist/rex-mcp.rb" <<RUBY
class RexMcp < Formula
  desc "MCP server for the Rex terminal multiplexer"
  homepage "https://github.com/$repo"
  version "$(version)"
  license "MIT"

  on_macos do
    on_arm do
$(source_for aarch64-apple-darwin)
    end

    on_intel do
$(source_for x86_64-apple-darwin)
    end
  end

  on_linux do
    on_arm do
$(source_for aarch64-unknown-linux-musl)
    end

    on_intel do
$(source_for x86_64-unknown-linux-musl)
    end
  end

  def install
    bin.install "rex-mcp"
  end

  def caveats
    <<~EOS
      To add rex-mcp to the AI agents on this machine, run:
        rex-mcp setup
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/rex-mcp --version")
  end
end
RUBY
  echo "$dist/rex-mcp.rb"
}

cmd_nix() {
  # Nix system:release target. The flake installs these binaries.
  local pairs=(
    aarch64-darwin:aarch64-apple-darwin
    x86_64-darwin:x86_64-apple-darwin
    aarch64-linux:aarch64-unknown-linux-musl
    x86_64-linux:x86_64-unknown-linux-musl
  )
  local pair separator=""
  mkdir -p "$root/nix"
  {
    printf '{\n  "version": "%s",\n  "systems": {' "$(version)"
    for pair in "${pairs[@]}"; do
      printf '%s\n    "%s": {\n      "url": "%s",\n      "sha256": "%s"\n    }' \
        "$separator" "${pair%%:*}" "$(url_of "${pair#*:}")" "$(checksum_of "${pair#*:}")"
      separator=","
    done
    printf '\n  }\n}\n'
  } >"$root/nix/release.json"
  echo "$root/nix/release.json"
}

cmd_notes() {
  local commit=${1:-HEAD}
  local previous range
  # The newest release before this version. A tag is the source plus nix/release.json, a
  # commit main never contains, so `git describe` from main would not find it.
  previous=$(git -C "$root" tag --list 'v[0-9]*' --sort=-v:refname |
    grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' |
    awk -v current="v$(version)" '$0 != current' |
    while read -r tag; do
      [[ $(printf '%s\n' "$tag" "v$(version)" | sort -V | head -1) == "$tag" ]] && { echo "$tag"; break; }
    done || true)
  range=${previous:+$previous..}$commit

  section() {
    local title=$1 pattern=$2 lines
    lines=$(git -C "$root" log --no-merges --format='%s' "$range" |
      grep -E "$pattern" |
      grep -vE '^chore\(nix\): rex-mcp ' |
      sed -E 's/^[a-z]+(\(([^)]*)\))?!?: (.*)$/- \3 (\2)/; s/ \(\)$//' || true)
    [[ -z $lines ]] || printf '### %s\n\n%s\n\n' "$title" "$lines"
  }
  section "Breaking changes" '^[a-z]+(\([^)]*\))?!:'
  section "Features" '^feat(\([^)]*\))?:'
  section "Fixes" '^fix(\([^)]*\))?:'
  section "Performance" '^perf(\([^)]*\))?:'
  section "Documentation" '^docs(\([^)]*\))?:'

  cat <<EOF
### Install

\`\`\`sh
curl -fsSL https://github.com/$repo/releases/download/v$(version)/install.sh | sh
\`\`\`

Or \`brew install phongndo/tap/rex-mcp\`, \`mise use -g github:$repo\`, or \`nix profile add github:$repo\`. Then run \`rex-mcp setup\`.

Every archive has a build provenance attestation. To check one:

\`\`\`sh
gh attestation verify rex-mcp-v$(version)-aarch64-apple-darwin.tar.gz --repo $repo
\`\`\`
EOF
  if [[ -n $previous ]]; then
    printf '\n**Full changelog:** https://github.com/%s/compare/%s...v%s\n' "$repo" "$previous" "$(version)"
  fi
}

cmd_assets() {
  local target
  for target in "${targets[@]}"; do
    echo "$(archive_name "$target").tar.gz"
    echo "$(archive_name "$target").tar.gz.sha256"
  done
  echo SHA256SUMS
  echo rex-mcp.rb
  echo install.sh
}

command=${1:-}
shift || true
case $command in
  version) version ;;
  bump) cmd_bump "$@" ;;
  targets) printf '%s\n' "${targets[@]}" ;;
  package) cmd_package "$@" ;;
  checksums) cmd_checksums ;;
  formula) cmd_formula ;;
  nix) cmd_nix ;;
  notes) cmd_notes "$@" ;;
  assets) cmd_assets ;;
  *) sed -n '2,13p' "${BASH_SOURCE[0]}" >&2 && exit 2 ;;
esac
