---
"@openkey/sdk": patch
---

With `passkeysSupported: false` the SDK adds `passkeys=false` to OpenKey URLs, which hides the passkey sign-in offer on sign-in pages. Approval pages detect the runtime from the browser (user agent, Electron, WebAuthn APIs, or a desktop app user-agent token the app's own webview sets) and ignore this option.
