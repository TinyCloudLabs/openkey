---
"@openkey/web": patch
---

Embed the one-screen TinyCloud account setup flow inline inside the sign widgets (`/widget/sign` and `/widget/embed/sign`) so users complete setup without opening a nested popup window, falling back to the top-level account setup window only when embedded passkey confirmation requires a top-level browser context and honoring the unsupported-runtime passkey fallback.
