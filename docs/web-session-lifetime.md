# Web session lifetime

An OpenKey web sign-in session lasts 7 days. Using it after it is a day old extends it by 7 days from that use, so a session that is used regularly keeps going.

A web session ends at most 30 days after the sign-in that created it, however often it is used. The limit is `WEB_SESSION_ABSOLUTE_CAP_SECONDS` in `apps/api/src/services/session-cap.ts`, applied by a Better Auth `databaseHooks.session.update.before` hook in `apps/api/src/auth.ts`.

- A refresh moves the session's expiry to 7 days from now, or to 30 days after the session was created, whichever is earlier.
- A session that is already more than 30 days old is not extended. Its expiry is set to the 30-day mark, which has passed, so the next use finds it expired and it is removed like any expired session. The use that finds it still gets its response, and the cookie is not given a positive lifetime.
- Signing in again creates a new session with a new creation time, so it has its own 7 days and its own 30 days.
- The cookie's lifetime follows the session on `/api/auth/get-session`: a young session's cookie has the usual 7 days, and a session close to its cap has a cookie that ends with it. On every other route, including the routes that require a session (such as `/api/account`), the database row decides: the session's expiry is capped the same way there, but the response sets no new cookie.

Sessions created before this applied are covered too: the first refresh after it applies cuts a session older than 30 days to its 30-day mark.

The hook reads the session being refreshed from Better Auth's request context (`context.context.session`), because the update itself carries only the changed fields. If that session or its creation time is missing, the cap cannot be applied, so the session is ended: its expiry is set to now and `session_cap_unapplied` is logged. The update is not refused, because a refused update makes `/api/auth/get-session` answer 401 and the routes that require a session answer 500 while the row stays; an ended session is a plain "not signed in" for every caller. A change in Better Auth that hides the creation time therefore ends sessions at their next refresh and does not extend them without a cap. The real-auth test `session-cap-web.test.ts` fails first.

The session cookie cache must stay off unless the cap is applied there too. The cap runs on the database refresh; a cookie cache answers from the cookie and refreshes its own copy, which this hook does not see. `session-cap-web.test.ts` checks that `session.cookieCache` is not enabled.

## Connected MCP apps

A connected MCP app stays connected for up to 30 days from the sign-in that approved it, or until you disconnect it, whichever comes first. Signing out of OpenKey does not end it: the app keeps working after you sign out on the device you connected from. Disconnecting the app in settings ends only the app's access (your sign-in is not affected), and the app usually stops within a minute and always within 5 minutes. The 30 days are counted from the sign-in that approved the connection, are fixed when the connection is made, and do not move when the app refreshes, when you use OpenKey on the web, or when you sign in again. To keep an app connected after that, connect it again.

How it works: when an MCP app's authorization code is exchanged (`customTokenResponseFields` in `apps/api/src/auth.ts`), one `mcp_connection` row is written for the approving session and the client (`apps/api/src/services/mcp-connection.ts`). It holds the user, the client, the approving session's creation time (`approvedAt`) and `expiresAt`, which is `approvedAt` plus `WEB_SESSION_ABSOLUTE_CAP_SECONDS`. The row is inserted once and never updated, so nothing can extend it. Every token of the connection carries the approving session's id (`sid`); `sessionId` in the row is not a foreign key, so the row outlives the session. The token status check (`mcp-token-status.ts`, used by token introspection and userinfo) and the refresh guard (`mcp-refresh-session.ts`) treat the connection as standing while its row exists, `expiresAt` is in the future and the account is not locked or held. Once a token's connection has a row, the approving session is not consulted, and a row past its end is not a reason to fall back to the session. A refresh no longer touches the web session. The existing guards still apply: the client must be enabled, the consent must exist and cover the scopes, and a token issued before the current consent is refused.

A connection ends at the first of:

- Disconnect in settings (the consent, the tokens and the connection rows for that app are deleted);
- 30 days after the approving sign-in;
- the account being deleted (the rows cascade), locked or held;
- an explicit revocation: `/revoke-sessions` ("sign out everywhere") ends all of the user's connections, including those whose approving session had already signed out; "sign out other devices" (`/revoke-other-sessions`) ends all except those the current sign-in approved, signed-out approvers included; `/revoke-session` ends the connections the one revoked session approved; an Apple revocation and a mailbox review answered "not mine" end the account's connections too. Deleting a session no longer ends a connection, so these delete the rows by name (before the session row, so a failure leaves the request repeatable);
- the existing client, scope and consent guards failing.

The TinyCloud access approved on the consent page (`mcp_oauth_grant`) belongs to that connection: the MCP server can collect it only with a token of the same connection, it is removed whenever the connection's row is removed (a database trigger), and it is collectable no later than the connection's end.

Plain sign-out (`/sign-out`) and a session expiring are not revocations and leave the connection alone. App-review accounts are not recorded: their tokens keep requiring the live approving session.

Connections made before this existed: the migration `20261223_0001_mcp_connection` records every connection whose refresh token is live and still carries the MCP scope and whose approving session is still signed in and under 30 days old, with the same 30-day end it already had. Those keep working after you sign out. A connection whose approving session had already ended is not recreated; it stays ended until you connect again. A token with no row (a connection made between the migration and the API deploy, or one that only has an access token) still ends with its sign-in, as before.

Rolling back (`down.sql`): roll the API image back first, then drop the table. The previous API ends connections with their sign-in again, which fails closed. The reverse order fails open: with the table gone and the new API still serving, token checks fail with 503, and Disconnect, "sign out other devices", Apple revocation and the mailbox review roll back inside their transaction, so those revocations do not take effect until the old API is back. Do not roll the API forward again over a kept table: leftover rows would revive connections the old API ended by deleting their sessions. Keep the gap between the migration and the API deploy short.
