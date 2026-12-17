---
"@openkey/api": minor
---

The API follows the owner's signed location record (registry v2, `registry.tinycloud.xyz/v2/locations/<address>`), read and verified through `@tinycloud/sdk-core`, the way TinyCloud's SDKs route. An answer is reused for a minute; a registry that does not answer within 3 s is not cached. `TINYCLOUD_REGISTRY_PLACEMENT=off` turns both uses off.

- The TinyCloud bootstrap no longer sets an account up on TinyCloud hosting when the owner's record places the account spaces only on other nodes (the owner's own node, say): it is skipped before any row is claimed (status `skipped`, logged as `tinycloud_bootstrap_skipped_registry_placement`). A record that lists the configured node read-write for the account spaces (alone, or beside the owner's own node), no record, a record that places none of them, or no answer from the registry: the bootstrap runs on the configured node as before. It never sets up anywhere else.
- `GET /api/delegate/activation-hosts?space=<space id>` answers `{ hosts }`: the nodes the space owner's record lists read-write for the space (`[]` with no record, no place for the space, or no answer). The delegate page activates a new delegation on each.

`@tinycloud/node-sdk` stays at 2.11.0: 3.x routes sign-in by the registry and changes the session manifests, which needs its own change.
