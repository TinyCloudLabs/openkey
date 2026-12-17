---
"@openkey/api": minor
"@openkey/web": minor
"@openkey/db": minor
---

Add the self-correcting TinyCloud space registration popup flow (`/api/space-registration`, `/widget/space-register`, and `/widget/embed/space-register`) backed by the new `space_registration_request` table (`20261214_0001_space_registration_request`). Inspects the owner's live v2 location record to skip already-registered spaces cleanly, auto-select TinyCloud's default server when applicable, or let multi-host and custom-server owners pick an eligible host (restricting `credentials` to confirmed TinyCloud servers) before confirming via step-up and publishing the updated location record.
