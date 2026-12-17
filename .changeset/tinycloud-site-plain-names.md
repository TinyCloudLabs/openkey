---
"@openkey/capability-review": minor
---

Add the `site-publishing` family for tinycloud.site. A ReCap that gives `tinycloud.site/claim`, `tinycloud.site/publish` or `tinycloud.site/delete` on the signer's own publisher prefix `tinycloud:site:did:pkh:eip155:<chain>:<address>/*` reads as one plain row, such as "Claim names for your sites, and publish, update and delete them on tinycloud.site", at the same tier as publishing your own public data. `tinycloud:site:<did>/<path>` resources are split into a space and a path, with no service segment. Any other owner, chain, path or ability keeps the generic rows.
