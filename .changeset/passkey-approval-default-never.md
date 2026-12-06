---
"@openkey/db": minor
"@openkey/web": patch
---

New accounts start with "Passkey for approvals" set to Never: approving app access, sign-in consents, message and typed-data signing, signing grants, manage-key mode and enabling an app no longer ask for the passkey on a new account. Lowering this setting, deleting the account and adding or removing a passkey still ask in every mode. Existing accounts keep the mode they have. Settings no longer marks "Only for sensitive access" as recommended.
