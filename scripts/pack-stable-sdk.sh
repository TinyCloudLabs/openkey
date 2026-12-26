#!/usr/bin/env bash
set -euo pipefail

# Build @openkey/sdk and its workspace dependencies before calling this script.
# Run from the repository root in a disposable checkout: the resolver rewrites manifests.
dest=${1:?usage: pack-stable-sdk.sh <output-directory>}
mkdir -p "$dest"
bash scripts/resolve-workspace-deps.sh
jq -e '.name == "@openkey/sdk" and .version == "0.12.3" and .dependencies == {"@openkey/core":"^0.12.2"}' packages/sdk/package.json >/dev/null

npm pack ./packages/sdk --pack-destination "$dest" --ignore-scripts --json > "$dest/pack.json"
jq -e '.[0].id == "@openkey/sdk@0.12.3" and (.[0].files | map(.path) | sort) == ["README.md","dist/index.d.mts","dist/index.d.ts","dist/index.js","dist/index.js.map","dist/index.mjs","dist/index.mjs.map","package.json"]' "$dest/pack.json" >/dev/null
npm pack @openkey/sdk@0.12.2 --pack-destination "$dest" --ignore-scripts --json >/dev/null
for declaration in index.d.ts index.d.mts; do
  cmp <(tar -xzOf "$dest/openkey-sdk-0.12.2.tgz" "package/dist/$declaration") "packages/sdk/dist/$declaration"
done
printf '%s\n' "$dest/openkey-sdk-0.12.3.tgz"
