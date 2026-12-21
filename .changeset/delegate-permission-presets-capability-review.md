---
"@openkey/capability-review": minor
---

Adds a frozen table of named permission presets, starting with `courier-manager.1` (the Courier room-manager permissions, 30 days by default and at most). `PERMISSION_PRESETS`, `permissionPreset(id)`, `presetPermissionEntries(preset)`, `permissionPresetCanonicalJson(preset)` and `PRESET_LINK_PARAMS` let the approval page and the API expand the same preset. `ed25519JwkFromDidKey(did)` turns an Ed25519 `did:key` into its public JWK, and `linkExpiryMs` reads a link expiry such as `30d`.
