---
"@openkey/api": minor
"@openkey/web": minor
---

OpenKey sets up a managed account's default TinyCloud spaces and location record with no screen: for every new account at sign-up, and for an account with Auto-Sign on that never chose its own node when its owner is signed in to OpenKey (account setup prepare, the key list, an approval from any app). Owners who still confirm see one inline step in the same OpenKey view ("Register where your TinyCloud lives", Approve, Skip, More options); the sign widgets never open a second window, and Skip always lets the owner continue (`TC-4593`).
