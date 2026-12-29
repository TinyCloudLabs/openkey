# Token status check for resource servers

A hosted resource, such as the TinyCloud MCP server, can ask OpenKey whether an access token issued for it is still active. OpenKey's provider endpoint `/oauth2/introspect` only answers for the client a token was issued to, and JWT access tokens carry no state there, so this is a separate endpoint.

## Request

`POST /api/oauth/resource/introspect`, `application/x-www-form-urlencoded`, RFC 7662 shaped:

- `token`: the JWT access token. At most 8 KiB.
- `token_type_hint`: accepted and ignored.
- Client authentication, one of: HTTP Basic (`client_secret_basic`), or the form fields `client_id` and `client_secret` (`client_secret_post`). Not both.

## Response

- `200 {"active": true, "scope", "client_id", "sub", "aud", "exp", "iat", "iss", "token_type": "Bearer"}`. Only these fields. `aud` is the intersection of the token's own `aud` with this server's allowed resources, an array if the token's `aud` is an array and a string if it is a string. If the intersection is empty the answer is `active: false`; a non-empty one may be a subset of what the token carries.
- `200 {"active": false}` for any token that is not active, whatever the reason: not a JWT, bad signature, wrong issuer, expired or not yet valid, no `iat`, an audience this server may not check, the issuing client disabled or deleted, the user's consent for the issuing client withdrawn or not holding the token's scope, the consent was granted again after the token was issued, the token was revoked at `/oauth2/revoke`, or the OpenKey sign-in that authorized the token has ended. A bad token is never a 400 or 500.
- `401 {"error": "invalid_client", ...}`: missing or wrong credentials, a public client, a disabled client, or a client that is not a registered resource server.
- `429 {"error": "too_many_requests"}` with `Retry-After`: rate limited. The limit is per authenticated client: 3000 requests per minute unless the client's registration sets another (1 to 100000); about 20 failed authentications per minute per source address.
- `503 {"error": "temporarily_unavailable"}`: OpenKey could not answer.

429 and 503 are not answers about the token. A caller may keep serving a token it was told is active, at most until that token's `exp`; it must not serve a token it has not seen active.

All responses are `Cache-Control: no-store`. A caller may cache `active: true` for a short fixed time, which bounds how long a withdrawn token stays usable.

A token is active only while the OpenKey sign-in that authorized it is active; a successful refresh extends that sign-in up to 30 days after it began.

A token is not active if it is older than the user's current consent. Disconnecting deletes the consent and connecting again creates a new one, so a token issued before the new consent stays inactive after the user reconnects: it is `active: false` when the token's `iat` is earlier than the consent's creation time. Both are compared in whole seconds (consent times have second precision), so a token issued in the same second as the consent is active, which is the token of the sign-in that created it. A consent time OpenKey cannot read ends the token.

## Connection status for the hosted MCP server

`POST /api/oauth/resource/mcp-connection` answers for a person and an OAuth client, for a server that has no token of theirs at hand. Same client authentication, body limit, `401`, `429` and `503` as above, with its own rate-limit counter. The registration must allow at least one hosted MCP resource; one that allows only other resources gets `403 {"error": "access_denied"}`.

The body is `application/x-www-form-urlencoded` with `sub` (the user id, a token's `sub`) and `app_client_id` (the OAuth client the tokens are issued to, a token's `azp`), each exactly once. A missing, repeated, empty or garbled id (broken percent-encoding, or characters no id has), another media type and a body over the limit are `400 {"error": "invalid_request"}`. Other fields are ignored.

It answers only for apps that may ask for MCP access, that is, whose registration allows `tinycloud:mcp`. Any other app gets `422 {"error": "not_an_mcp_app"}`. That is decided from the app's registration alone, before anything about the person is read, so the answer is the same whoever is named. Apps that register themselves may ask for `tinycloud:mcp` unless they register with a narrower `scope`, so a self-registered app counts as an MCP app even if it never uses MCP access: for such an app, `consent` also shows an approval without it.

A registration for one hosted MCP resource is answered about the apps of all of them: a consent is given to an app, not to an address. OpenKey alone registers these servers.

`200 {"consent": <string or null>, "active": <boolean>}`:

- `consent` is an opaque value for the consent the person gave this client: 43 base64url characters, the SHA-256 of a fixed label and the id of the stored consent. Approving again keeps it, whatever scopes are approved, and so do signing out, the end of the 30 days and a locked account. Disconnecting removes the consent, and connecting again makes a new one with a new value. `null` means that there is no consent; an unknown person and an unknown or removed client get the same answer.
- `active` is true while the consent includes `tinycloud:mcp`, a recorded MCP connection of the two is within its 30 days, the account is neither locked nor held, and the client is enabled. App-review accounts, and connections that were never recorded (see [Web session lifetime](web-session-lifetime.md)), are `active: false` here while their tokens may still be active, so `active` does not replace the token status check. After a consent was withdrawn at the provider directly (`/oauth2/delete-consent`, which Settings does not use), `active` can be true too early for the next one, before its code is exchanged; use it for notices, not to decide about access.

Only a `200` says anything about the consent. Every other status, including a `404` from an OpenKey version without this route, means there is no answer: keep what you have and ask again later.

## Registering a resource server

A resource server is a confidential client (`public: false`, `type: web`, `client_secret_basic`) whose `metadata` holds `tinycloudResourceServer.allowedResources`, the canonical resource URLs (token audiences) it may check, and optionally `rateLimitPerMinute`. It may hold several resources, for example `https://mcp.tinycloud.xyz/mcp` and `https://mcp.tinycloud.xyz/chatgpt/mcp`. Each must be an audience OpenKey issues tokens for (`OAUTH_VALID_AUDIENCES`, plus the built-in ones); registration names any that is not.

Every first-party MCP resource is a built-in audience: `/mcp`, `/chatgpt/mcp`, `/claude/mcp`, `/grok/mcp` and `/muse/mcp` on `https://mcp.tinycloud.xyz`. Registering them does not require an `OAUTH_VALID_AUDIENCES` override; that setting is for additional resources the deployed API is configured to issue tokens for.

Run the "Register Resource Server" workflow (`scripts/ci-register-resource-server.ts`) with the name, the allowed resources (comma-separated; locally, repeat `--allowed-resource <url>`), optionally `rate_limit_per_minute`, and the RSA public key (2048 bits or more) of whoever will hold the secret. The client secret is generated in the job and never printed; only its RSA-OAEP (SHA-256) ciphertext is, and the key holder decrypts it:

```sh
echo "$CIPHERTEXT" | base64 -d | openssl pkeyutl -decrypt -inkey private.pem \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256
```

The secret cannot be shown again. To rotate it, disable the client and register again. Registering a name that already exists changes nothing, so give every resource at the first run, or once the last audience is deployed.

To add a resource to a server that is already registered, register a second client under a new name with every resource, old and new, and the same rate limit. Give the hosted server the new id and the decrypted secret, confirm that an authenticated request to one of the old resources still succeeds, and only then disable the old client. Until the hosted server runs with the new client, OpenKey answers `active: false` for tokens of the new resource, so the hosted server refuses them, while the resources of the old registration keep working. A hosted server given the wrong secret (the ciphertext instead of the decrypted secret, or the old secret with the new id) gets `401 invalid_client`, and the TinyCloud MCP server then answers 500 to every authenticated request on every resource; the old id and secret are the way back until the old client is disabled.

## Revocation at `/oauth2/revoke`

A JWT access token revoked at `POST /api/auth/oauth2/revoke` is `active: false` here until it expires. (The provider's own revoke changes nothing for a JWT access token, which has no stored row, so OpenKey keeps a small table of revoked tokens, `revoked_access_token`, until each token's own `exp`.)

- **When it is recorded.** The provider answered the revoke with 200, and the token verifies as it does for this check (signature, issuer, an audience OpenKey issues tokens for, not expired, at most 8 KiB), and its `azp` is the client that sent the revoke, as the provider resolves it (a Basic header first, else `client_id`). Anything else records nothing, and the answer to the revoke is the provider's, as for any unknown token (RFC 7009: 200). The request always goes to the provider unchanged.
- **What is stored.** The SHA-256 of the token's signing input (`header.payload`), base64url, with the client id and the token's expiry. Never the token. The signing input is the key because the last character of a signature has spare bits and an ES256 signature has a second valid form, so a re-encoded signature of a revoked token is the same revoked token.
- **Who may revoke.** A client revokes tokens issued to itself. A public client has only its `client_id`, so anyone holding a public client's token can revoke it; that is acceptable, because holding the token already lets them use it and revoking only ends it.
- **A revoke that cannot be recorded** is answered `503 {"error": "temporarily_unavailable"}` with `Retry-After`, in place of the provider's answer, and the token stays active. The client retries; revoking again is idempotent. A lookup that fails at this check is the `503` above, never `active: true`.
- **How long a revoked token can still be served.** A caller that caches `active: true` (the MCP server, for up to 30 s) may serve it for that long. During an OpenKey outage (`429` or `503`), a caller may serve a token it saw active until the token's own `exp`. That is at most 300 s for every audience except the hosted MCP's: an access token issued for any first-party MCP resource listed above lasts 12 hours (TC-1366), so a caller of those resources MUST cap how long it serves an unconfirmed token itself (the MCP server's TC-2395) rather than rely on `exp`. OpenKey's own `/oauth2/userinfo` applies the same consent, session and revoke checks to a JWT whose audience is an MCP resource (`401 invalid_token` once it is withdrawn; `503` if the check cannot be read); other tokens are answered by the provider as before. The provider's own `/oauth2/introspect` still answers `active` for a withdrawn JWT, but only to the confidential client the token was issued to (a public client gets 401), which already holds the token; nothing in OpenKey relies on it. A token request that names an MCP resource without the `tinycloud:mcp` scope is refused (`400 invalid_scope`). The 30 s cache above and the revoke denylist (kept until the token's own `exp`) are unchanged. The lifetime follows the `resource` named in the token request, so an MCP client MUST send `resource` on a refresh too; a refresh that omits it yields a 5-minute token.
- **Refresh tokens.** Revoking a refresh token is the provider's, as before. It does not end access tokens already issued from it; they end when they expire or when the consent or sign-in ends.
