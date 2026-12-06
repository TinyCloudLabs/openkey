---
"@openkey/api": minor
"@openkey/web": minor
---

The OpenKey sign approval can offer "Make your TinyCloud findable" (TC-3657), whatever the account's passkey setting. For a managed key that already has hosting on node.tinycloud.xyz and has no location record in either registry table, the row shows ticked, and the one Approve tap is the same approval as today: no extra prompt, and no passkey where the setting asks for none.

- Prepared sign-ins: `POST /api/delegate/authorize-sign-preview` accepts `publishFindable` and seals the tick in the preview approval, like renewal; its reply carries `findable: { checked }` when the row is offered. `POST /api/delegate/authorize-sign` may only repeat the sealed choice; a different value is refused with `findable_choice_invalid`. A passkey, where the account asks for one, is bound to that same preview.
- Exact-byte sign-ins: where the approval needs a passkey, the offer from `POST /api/keys/:id/sign/passkey` carries a second challenge, `findable`, bound to the choice. Where it needs none (the account's setting, a sign-in cover), the offer carries `findable: { intent }`, a one-use token for this session, key and exact request. `POST /api/keys/:id/sign` accepts `publishFindable: true` with that `findableIntent`; a missing, spent, expired or mismatched intent is refused with `findable_choice_invalid` before anything is signed.
- After the signature, the API publishes a create-only, sequence-0 record naming `https://node.tinycloud.xyz` only, chosen by the server, when neither registry table has a record. Handoff, embedded and external-key sign-ins never publish. Publication follows the sign response, so the record may not be readable the moment the sign-in returns.

Details: TC-3657
