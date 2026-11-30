# Releasing

A release is one set of archives, built once from one commit and published everywhere: the GitHub release, the install script, Homebrew, mise and Nix.

## Cut a release

```sh
scripts/release.sh bump 0.2.0      # Cargo.toml and Cargo.lock
git commit -am "chore: release 0.2.0" && git push
gh workflow run release.yml
gh run watch
```

The workflow runs on `main` only and releases the version in `Cargo.toml`.

Before a release, refresh the snapshot of Rex's output schemas from an up-to-date Rex server, and commit any change:

```sh
scripts/update-rex-schemas.sh
```

The tools that return Rex's responses unchanged advertise these schemas. A test fails if a tool's Rex method is missing from the snapshot.

## What the workflow does

| Job | What happens |
|---|---|
| Find what to release | Reads the version, and looks for a draft or published release of it to carry on with. |
| CI and Distribution | Runs the full test suite. Builds the four archives without any build cache, then installs and runs each one on its own kind of machine: Apple silicon, Intel Mac, x86_64 and arm64 Linux. Tests the install script, including that it rejects a bad checksum, and the Homebrew formula from a local tap. |
| Stage the release | Writes `SHA256SUMS`, the Homebrew formula and a copy of `install.sh` that defaults to this version. Attests the build provenance of the archives, the script and the formula. Uploads everything to a **draft** release, then pushes the tag: the source commit plus `nix/release.json`. |
| Publish | Makes the draft public. It's marked latest unless a newer version is already out. |
| Point the flake at the release | Commits `nix/release.json` to `main`, so `nix profile add github:phongndo/rex-mcp` installs the binary. |
| Notify the Homebrew tap | Dispatches `phongndo/homebrew-tap`, which verifies the formula's attestation and commits it. Without `HOMEBREW_TAP_TOKEN`, the tap's hourly check picks it up instead. |
| Check published installs | Installs the release with the script, mise, Homebrew and Nix on all four kinds of machine, and checks every archive's attestation. It also runs daily. |

The workflow is safe to run again. Once a draft is staged, that draft *is* the release. A later run, or one for an older version (`gh workflow run release.yml -f version=0.1.0`), takes the staged files instead of building new ones, and skips steps that are already done. A draft with missing files, from an interrupted upload, is deleted and staged again.

## Each release contains

| File | Purpose |
|---|---|
| `rex-mcp-vX.Y.Z-<target>.tar.gz` | `rex-mcp`, `LICENSE`, `README.md` and `THIRD_PARTY_LICENSES.html`. Targets: `aarch64-apple-darwin`, `x86_64-apple-darwin`, `aarch64-unknown-linux-musl` and `x86_64-unknown-linux-musl`. Linux builds are static. |
| `….tar.gz.sha256` | That archive's checksum, in `sha256sum` format. |
| `SHA256SUMS` | Every archive's checksum, which the install script checks. |
| `install.sh` | The install script, defaulting to this version. |
| `rex-mcp.rb` | The Homebrew formula the tap takes. |

Archives are reproducible: `scripts/release.sh package` fixes file order, owners and timestamps (`SOURCE_DATE_EPOCH`, or the commit time).

## Verify a release

```sh
gh release download v0.1.0 --repo phongndo/rex-mcp --pattern '*.tar.gz' --pattern SHA256SUMS
sha256sum --check SHA256SUMS
gh attestation verify rex-mcp-v0.1.0-aarch64-apple-darwin.tar.gz --repo phongndo/rex-mcp \
  --signer-workflow phongndo/rex-mcp/.github/workflows/release.yml
```

When `gh` is installed and signed in, the install script runs this check itself.

## Settings and secrets

- **`release` environment.** Every job that writes runs in it. Add required reviewers there to have each release wait for approval.
- **`HOMEBREW_TAP_TOKEN`** (optional). A fine-grained token that can dispatch `phongndo/homebrew-tap`. It makes the tap update immediately.
- **Immutable releases** (recommended, in Settings → General → Releases). GitHub then locks each published release's tag and files. The workflow is compatible: it uploads to a draft and only publishes once the draft is complete.

## Try it locally

```sh
cargo build --release -p rex-mcp
for target in $(scripts/release.sh targets); do
  scripts/release.sh package "$target" target/release/rex-mcp   # the host binary under every name
done
scripts/release.sh checksums && scripts/release.sh formula
REX_MCP_VERSION=$(scripts/release.sh version) REX_MCP_RELEASE_BASE_URL="file://$PWD/dist/release" \
  REX_MCP_INSTALL_DIR="$(mktemp -d)" sh scripts/install.sh
scripts/release.sh notes HEAD
```
