---
"@openkey/web": minor
---

The delegate page activates a new delegation on the nodes the space owner's signed location record lists read-write for the requested space (from `GET /api/delegate/activation-hosts`), for example both TinyCloud hosting and the owner's own node when the two sync. A node the API already activated on is not asked again. An owner with no record, a space the record does not place, or no answer keeps the existing behaviour: the requested host (or `node.tinycloud.xyz`).
