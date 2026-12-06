---
"@openkey/api": patch
---

Refresh requests that name a resource succeed for refresh tokens issued before the resources column was added. A stored empty list reads as no resource recorded, the rotated token records the requested resource, and tokens that record a resource are checked against it.
