---
"@openkey/sdk": patch
---

The `OWN_PAGE_APPROVAL` lines in `@openkey/sdk/approval-copy` say that approving sets up the owner's TinyCloud account, including the spaces where their data is kept. When OpenKey can't tell whether the account is fully set up, the line says that approving may finish a partial setup. Neither names a single space.

Details: TC-4153
