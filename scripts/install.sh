#!/bin/sh
# Installs rex-mcp from a GitHub release, then offers to add it to your AI agents.
#
#   curl -fsSL https://github.com/phongndo/rex-mcp/releases/latest/download/install.sh | sh
#
# Each release carries a copy of this script that installs that release by default.
#
# Environment:
#   REX_MCP_VERSION           release to install, such as 0.1.0 [default: latest]
#   REX_MCP_INSTALL_DIR       where to put the binary [default: $XDG_BIN_HOME or ~/.local/bin]
#   REX_MCP_NO_SETUP=1        don't run `rex-mcp setup` afterwards
#   REX_MCP_NO_ATTESTATION=1  don't check the archive's build attestation, even with `gh`
#   REX_MCP_RELEASE_BASE_URL  download from here instead of GitHub (for testing)
set -eu

repo="phongndo/rex-mcp"
version="${REX_MCP_VERSION:-latest}"
install_dir="${REX_MCP_INSTALL_DIR:-${XDG_BIN_HOME:-$HOME/.local/bin}}"

say() { printf '%s\n' "$*"; }
fail() {
  printf 'rex-mcp install: %s\n' "$*" >&2
  exit 1
}
need() { command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"; }

need curl
need tar
need uname
need mktemp

# Package managers own their directories; don't write into them.
managed_by() {
  case "$1" in
    /opt/homebrew/* | /usr/local/Cellar/* | /home/linuxbrew/* | */.linuxbrew/*) echo Homebrew ;;
    */.cargo/bin | */.cargo/bin/*) echo Cargo ;;
    */mise/shims* | */mise/installs*) echo mise ;;
    /nix/* | */.nix-profile/* | /run/current-system/*) echo Nix ;;
    *) return 1 ;;
  esac
}
if manager="$(managed_by "$install_dir")"; then
  fail "$install_dir is managed by $manager. Set REX_MCP_INSTALL_DIR to another directory, such as ~/.local/bin."
fi

case "$(uname -s)" in
  Darwin) os="apple-darwin" ;;
  # Static musl builds run on any Linux distribution, including NixOS.
  Linux) os="unknown-linux-musl" ;;
  *) fail "unsupported OS: $(uname -s). Build from source instead: https://github.com/$repo" ;;
esac
case "$(uname -m)" in
  arm64 | aarch64) arch="aarch64" ;;
  x86_64 | amd64) arch="x86_64" ;;
  *) fail "unsupported architecture: $(uname -m)" ;;
esac
# An x86_64 shell under Rosetta still runs the native arm64 build.
if [ "$os" = "apple-darwin" ] && [ "$arch" = "x86_64" ] &&
  [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
  arch="aarch64"
fi
target="$arch-$os"

if [ "$version" = "latest" ]; then
  # The redirect avoids GitHub's API rate limit.
  url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest")" ||
    fail "could not reach GitHub"
  tag="${url##*/}"
  case "$tag" in
    v[0-9]*) ;;
    *) fail "no release of $repo found" ;;
  esac
else
  tag="v${version#v}"
fi

package="rex-mcp-$tag-$target"
base_url="${REX_MCP_RELEASE_BASE_URL:-https://github.com/$repo/releases/download/$tag}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Installing rex-mcp $tag ($target) to $install_dir"
curl -fsSL "$base_url/$package.tar.gz" -o "$tmp/$package.tar.gz" ||
  fail "could not download $package.tar.gz"
curl -fsSL "$base_url/SHA256SUMS" -o "$tmp/SHA256SUMS" ||
  fail "could not download SHA256SUMS"

expected="$(awk -v asset="$package.tar.gz" '$2 == asset { print $1 }' "$tmp/SHA256SUMS")"
[ -n "$expected" ] || fail "SHA256SUMS has no entry for $package.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$tmp/$package.tar.gz" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "$tmp/$package.tar.gz" | awk '{ print $1 }')"
else
  fail "sha256sum or shasum is needed to verify the download"
fi
[ "$actual" = "$expected" ] || fail "checksum mismatch for $package.tar.gz"
say "✓ Checksum matches SHA256SUMS"

# With the GitHub CLI signed in, also check that this repository's release workflow built the
# archive. A checksum only shows the download matches SHA256SUMS from the same place.
if [ -z "${REX_MCP_NO_ATTESTATION:-}" ] && [ -z "${REX_MCP_RELEASE_BASE_URL:-}" ] &&
  command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  gh attestation verify "$tmp/$package.tar.gz" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" --source-ref refs/heads/main >/dev/null 2>&1 ||
    fail "$package.tar.gz has no valid build attestation from $repo. Set REX_MCP_NO_ATTESTATION=1 to install it anyway."
  say "✓ Build attestation verified with gh"
fi

tar -xzf "$tmp/$package.tar.gz" -C "$tmp"
[ -x "$tmp/$package/rex-mcp" ] || fail "the archive does not contain rex-mcp"
"$tmp/$package/rex-mcp" --version >/dev/null 2>&1 || fail "the downloaded rex-mcp does not run on this machine"

mkdir -p "$install_dir"
# Replace the binary with a rename so a running rex-mcp keeps its file.
cp "$tmp/$package/rex-mcp" "$install_dir/.rex-mcp.new"
chmod 755 "$install_dir/.rex-mcp.new"
mv -f "$install_dir/.rex-mcp.new" "$install_dir/rex-mcp"
say "✓ Installed $("$install_dir/rex-mcp" --version)"

case ":$PATH:" in
  *":$install_dir:"*) ;;
  *)
    say ""
    say "$install_dir is not on your PATH. Add it to your shell profile:"
    say "  export PATH=\"$install_dir:\$PATH\""
    ;;
esac

if [ -n "${REX_MCP_NO_SETUP:-}" ]; then
  say ""
  say "Next, add rex-mcp to your agents:  rex-mcp setup"
  exit 0
fi
say ""
# `setup` previews its changes and asks before writing anything. It reads the answer from the
# terminal, since `curl … | sh` gives this script's stdin to sh.
if ! PATH="$install_dir:$PATH" "$install_dir/rex-mcp" setup; then
  # The binary is in place; only adding it to some agents failed.
  printf '\n' >&2
  printf 'rex-mcp install: rex-mcp %s is installed at %s, but setup could not configure every agent.\n' \
    "$tag" "$install_dir/rex-mcp" >&2
  printf '  The agents marked "skipped" above, or the error just before this, say which and why.\n' >&2
  printf '  Once that is fixed, run setup again; it changes only what is out of date:\n' >&2
  printf '    rex-mcp setup                    # every agent it finds\n' >&2
  printf '    rex-mcp setup --target <agent>   # just one, such as claude or codex\n' >&2
  printf '  To configure an agent by hand: https://github.com/%s/blob/main/docs/agents.md\n' "$repo" >&2
  exit 1
fi
