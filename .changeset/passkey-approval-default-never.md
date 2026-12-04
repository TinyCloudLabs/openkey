---
"@openkey/db": minor
"@openkey/web": patch
---

New accounts start with "Passkey for approvals" set to Never: an approval asks for the passkey only where OpenKey always asks (lowering this setting, manage-key mode, enabling an app, account deletion, passkey enrolment, key export and recovery). Existing accounts keep the mode they have. Settings no longer marks "Only for sensitive access" as recommended.
