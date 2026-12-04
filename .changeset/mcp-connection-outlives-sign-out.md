---
"@openkey/api": minor
"@openkey/db": minor
---

A connected MCP app now survives signing out of OpenKey, as the consent screen says: "Stay connected for up to 30 days, or until you disconnect it." The connection is recorded in a new `mcp_connection` table when the authorization code is exchanged, with its end fixed at 30 days after the approving sign-in, and token introspection, userinfo and the refresh guard read that row instead of requiring the approving web session to be alive. It still ends on Disconnect, at the 30-day cap, when the account is locked, held or deleted, on `/revoke-session`, `/revoke-sessions`, "sign out other devices", an Apple revocation or a mailbox review answered "not mine", and when the client, consent or scope guards fail. A refresh no longer extends the web session. The migration `20261204_0001_mcp_connection` is additive (one new table) and records the existing live connections with their existing 30-day bound; connections whose sign-in had already ended stay ended until the user connects again. `docs/web-session-lifetime.md` is updated.

`/revoke-sessions` ends all of the user's connections and "sign out other devices" all but the current sign-in's, including connections whose approving session had already signed out. To roll back, roll the API image back first and then run `down.sql`; the reverse order fails open for revocations.
