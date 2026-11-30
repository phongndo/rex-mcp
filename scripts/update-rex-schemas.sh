#!/bin/sh
# Refresh the snapshot of Rex's API output schemas that rex-mcp advertises as the result
# schemas of tools that return Rex's response unchanged.
#
# Run it against an up-to-date Rex server, then review and commit the diff:
#   scripts/update-rex-schemas.sh            # the server `rex` connects to
#   scripts/update-rex-schemas.sh -S z       # another host
set -eu
out="$(dirname "$0")/../crates/rex-mcp-server/schemas/rex-output-schemas.json"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Each step is checked on its own: in a pipeline, sh only sees the last command's status.
rex "$@" api call server.version > "$tmp/version.json"
rex "$@" api call help.all > "$tmp/help.json"
jq -S --slurpfile server "$tmp/version.json" '{
  rex_version: $server[0].rex_version,
  api_revision: $server[0].api_revision,
  methods: (
    [.methods[] | {key: .name, value: .output_schema}]
    + [.block_types[].methods[] | {key: .invoke.method, value: .output_schema}]
    | map(select(.value != null)) | from_entries
  )
}' "$tmp/help.json" > "$tmp/schemas.json"

# Never replace the snapshot with an empty or partial one.
count=$(jq '.methods | length' "$tmp/schemas.json")
if [ "$count" -lt 1 ] || ! jq -e '.rex_version and .api_revision' "$tmp/schemas.json" > /dev/null; then
  echo "error: Rex returned no method schemas or no version; the snapshot is unchanged" >&2
  exit 1
fi
mv "$tmp/schemas.json" "$out"
echo "wrote $out: $count methods (Rex $(jq -r .rex_version "$out"), API revision $(jq -r .api_revision "$out"))"
