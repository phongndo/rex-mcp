#!/usr/bin/env bash
# Writes the Homebrew formula for a release from its SHA256SUMS. The release workflow
# attaches it to the release, and phongndo/homebrew-tap copies it into the tap.
#
#   scripts/formula.sh v0.1.0 dist/SHA256SUMS > dist/rex-mcp.rb
set -euo pipefail

tag=$1
checksums=$2
version=${tag#v}
base="https://github.com/phongndo/rex-mcp/releases/download/$tag"

source_for() {
  local asset="rex-mcp-$tag-$1.tar.gz" sum
  sum=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$checksums")
  if [[ ! $sum =~ ^[0-9a-f]{64}$ ]]; then
    echo "no checksum for $asset in $checksums" >&2
    exit 1
  fi
  printf '      url "%s/%s"\n      sha256 "%s"\n' "$base" "$asset" "$sum"
}

# Assigned first: under set -e a failed lookup stops the script here, which it
# wouldn't inside the heredoc.
mac_arm=$(source_for aarch64-apple-darwin)
mac_intel=$(source_for x86_64-apple-darwin)
linux_arm=$(source_for aarch64-unknown-linux-musl)
linux_intel=$(source_for x86_64-unknown-linux-musl)

cat <<RUBY
class RexMcp < Formula
  desc "MCP server for the Rex terminal multiplexer"
  homepage "https://github.com/phongndo/rex-mcp"
  version "$version"
  license "MIT"

  on_macos do
    on_arm do
$mac_arm
    end

    on_intel do
$mac_intel
    end
  end

  on_linux do
    on_arm do
$linux_arm
    end

    on_intel do
$linux_intel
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
