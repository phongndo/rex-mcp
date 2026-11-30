#!/bin/sh
# Refresh the snapshot of Rex's API output schemas that rex-mcp advertises as the result
# schemas of tools that return Rex's response unchanged.
#
# Run it against an up-to-date Rex server, then review and commit the diff:
#   scripts/update-rex-schemas.sh            # the server `rex` connects to
#   scripts/update-rex-schemas.sh -S z       # another host
set -eu
out="$(dirname "$0")/../crates/rex-mcp-server/schemas/rex-output-schemas.json"
version=$(rex "$@" version | sed -n 's/^rex //p')
revision=$(rex "$@" version | sed -n 's/^api: revision \([0-9]*\).*/\1/p')
rex "$@" api call help.all | jq -S --arg version "$version" --argjson revision "$revision" '{
  rex_version: $version,
  api_revision: $revision,
  methods: (
    [.methods[] | {key: .name, value: .output_schema}]
    + [.block_types[].methods[] | {key: .invoke.method, value: .output_schema}]
    | map(select(.value != null)) | from_entries
  )
}' > "$out.tmp"
mv "$out.tmp" "$out"
echo "wrote $out (Rex $version, API revision $revision)"
