---
"@openkey/api": minor
"@openkey/web": minor
---

The OpenKey sign approval can offer "Make your TinyCloud findable" (TC-3657). For a managed key that already has hosting on node.tinycloud.xyz and has no location record in either registry table, the passkey offers from `POST /api/keys/:id/sign/passkey` and `POST /api/delegate/authorize-sign-preview` carry a second challenge, `findable`, bound to that choice. `POST /api/keys/:id/sign` and `POST /api/delegate/authorize-sign` accept `publishFindable: true`, and then verify the passkey against the `findable` challenge; any other combination is refused. After the signature, the API publishes a create-only, sequence-0 record naming `https://node.tinycloud.xyz` only, chosen by the server. Publication follows the sign response, so the record may not be readable the moment the sign returns. The v1 and v2 registry tables are independent: there is no atomic check across them, a same-format record at sequence 0 is rejected by the registry, and v2 wins over v1 on read. Nothing is offered or written for external keys, approvals without a fresh passkey, or unknown registry state.

Details: TC-3657
