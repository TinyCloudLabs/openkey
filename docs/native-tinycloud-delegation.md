# Native TinyCloud delegation

This is the protocol contract that lets a public native OAuth client get a
TinyCloud session delegation from OpenKey (TC-773; TC-520 option 2). The app
holds an Ed25519 session key on the device. After the user approves in the
system browser, OpenKey signs a capability-limited SIWE with the user's
canonical key, delegating to that session key. A refresh token, used together
with a proof from the same session key, renews the delegation within the
approved capabilities. It can never get a new signature for anything else or
widen the grant.

This document is normative for the OpenKey API (O2–O5), the client SDKs
(TC-774) and Exo (TC-775).

Conventions:

- `b64url` is unpadded base64url (RFC 4648 §5).
- Times in OpenKey-defined JSON members (`issuedAt`, `expiresAt`,
  `renewableUntil` and the like) are ISO-8601 UTC strings. JWT claims and the
  provider's token-response `expires_at` are Unix seconds as JSON numbers.
  Every `expires_in` is a number of seconds.
- Every error body is `{"error": "<code>", "error_description"?: "<text>"}`.
  Clients branch on `error`, never on `error_description`.

## Flow

1. The app reads the discovery metadata and generates an Ed25519 session key,
   a PKCE verifier and a `state` value.
2. **PAR:** the app posts the authorization parameters, including the session
   public key and the requested permissions, and gets a `request_uri`.
3. **Authorize:** the app opens the authorization endpoint with `client_id`
   and `request_uri` in ASWebAuthenticationSession (iOS) or a Custom Tab
   (Android).
4. The user signs in to OpenKey (passkey, email OTP or social login).
5. **Consent:** the consent page prepares an immutable preview, the user
   approves or denies it, and OpenKey signs only after approval.
6. **Callback:** the browser returns `code`, `state` and `iss` to the
   registered redirect URI, or `error=access_denied`.
7. **Code exchange:** the app redeems the code with the PKCE verifier and an
   `OpenKey-Session-Proof`. The response contains the OAuth tokens and
   `tinycloud_delegation`.
8. **Renew** before the delegation expires; **revoke** at sign-out. Both
   require a session proof.

PAR is a design choice: the alternative was putting these parameters on the
authorization URL. RAR (RFC 9396) is used only to encode the request.

## Discovery and issuer

The issuer is `https://api.openkey.so/api/auth`, not the server origin. Clients
are configured with `{issuer, clientId, redirectUri}` and fetch RFC 8414
metadata using path insertion:

```text
GET https://api.openkey.so/.well-known/oauth-authorization-server/api/auth
```

The relevant fields, as published in production:

```json
{
  "issuer": "https://api.openkey.so/api/auth",
  "authorization_endpoint": "https://api.openkey.so/api/auth/oauth2/authorize",
  "token_endpoint": "https://api.openkey.so/api/auth/oauth2/token",
  "pushed_authorization_request_endpoint": "https://api.openkey.so/api/auth/oauth2/par",
  "tinycloud_delegation_renew_endpoint": "https://api.openkey.so/api/auth/oauth2/tinycloud/renew",
  "tinycloud_delegation_revocation_endpoint": "https://api.openkey.so/api/auth/oauth2/tinycloud/revoke",
  "code_challenge_methods_supported": ["S256"],
  "authorization_response_iss_parameter_supported": true
}
```

The last three endpoint fields are OpenKey extensions that the API adds to the
provider metadata. The client must refuse the metadata unless:

- `issuer` is byte-for-byte equal to the configured issuer;
- every URL uses HTTPS;
- every endpoint is on the issuer's origin.

The client uses the discovered URLs as they are. It does not build them from
the issuer. Each session proof's `htu` is the exact discovered URL of the
endpoint it is sent to. OpenKey compares it with the URL built from
`BETTER_AUTH_URL` + `/api/auth` + the endpoint path.

## Client enablement and ceiling

### Who can request a delegation

`tinycloud:delegation` is restricted and is **never** in a default scope set:
not in `DEFAULT_OAUTH_SCOPES`, `PUBLIC_CLIENT_SCOPES`,
`DYNAMIC_CLIENT_REGISTRATION_ALLOWED_SCOPES`, or the tenant console's fixed
list. `RESTRICTED_SCOPES` (`tinycloud:session`, `tinycloud:manage-key`,
`tinycloud:delegation`, `tinycloud:identity`) is subtracted from every derived
default.

### Identity-only scope

`tinycloud:identity` returns the owner's canonical primary wallet address,
chain ID, and DID in the signed ID token and userinfo response. It omits key
and TinyCloud space identifiers and grants no signing, key access, or ReCap
capability. Identity clients are admin-managed, confidential web clients
registered with exactly `openid`, `email`, and `tinycloud:identity`. They are
never auto-approved and receive no key list. The scope is excluded from
defaults, public clients, and dynamic registration.

A client becomes able to request a delegation only when an OpenKey admin
**enables** it. Enabling writes `OauthClient.tinycloudNativeDelegation` and
adds `tinycloud:delegation` to the client's scopes in the same write. One
shared validator (`services/native-delegation/policy.ts`) serves both
enablement paths:

- the admin route;
- `scripts/ci-register-oauth-client.ts`, run by the
  `register-oauth-client.yml` workflow. This is the production path, because
  `ADMIN_API_KEY` exists only inside the CVM.

Enablement is refused unless the client is `type: "native"`, public, uses
`token_endpoint_auth_method: "none"`, and is not disabled. An admin PATCH that
adds or removes `tinycloud:delegation` on its own is refused. Dynamic client
registration and console-registered SPAs cannot get the scope.

Further scope isolation:

- The authorize guard refuses `tinycloud:delegation` unless the request
  either carries a `request_uri` or carries a `tinycloud_request` that passes
  the server-side [binding check](#tinycloud_request-binding). The query
  parameter alone is never trusted. For a delegation-enabled client, the
  guard also refuses an authorize request that omits `scope` and has no
  `request_uri`, because the provider would otherwise fall back to all of
  the client's scopes.
- An access token issued with `tinycloud:delegation` grants no signing.
  `/api/delegate/sign` returns 403 for it, and stays limited to confidential
  `web` clients.
- An ordinary SPA sign-in is unchanged.

### Ceiling

`OauthClient.tinycloudNativeDelegation` is the client's ceiling. Only admins
can set it, and the request can never exceed it.

```json
{
  "version": 1,
  "appId": "xyz.tinycloud.tinychat",
  "tinycloudHost": "https://tee.node.tinycloud.xyz",
  "kv": {
    "paths": ["xyz.tinycloud.tinychat/threads/", "xyz.tinycloud.tinychat/connectors/"],
    "actions": ["get", "put", "list", "del", "metadata"]
  },
  "sql": {
    "databases": [
      "xyz.tinycloud.tinychat/threads",
      "xyz.tinycloud.tinychat/canvas",
      "xyz.tinycloud.tinychat/connectors"
    ],
    "actions": ["read", "write", "schema"]
  },
  "maxDelegationTtlSeconds": 3600,
  "grantLifetimeSeconds": 2592000,
  "siweDomain": "openkey.so"
}
```

| Field | Rule |
|---|---|
| `version` | `1`. |
| `appId` | Reverse-DNS style. `[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]`, at most 128 characters. Every path is confined to `<appId>/`. |
| `tinycloudHost` | Must be in `TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS` (`tinycloud-bootstrap.ts`). This is the only node the delegation is activated on and the only host a hosting signature can name. Requests cannot supply a host. |
| `kv.paths` | Paths under `<appId>/`, using the device-flow path grammar (`[A-Za-z0-9._~@+=,:-]` segments; no `.` or `..` segments; `secrets` and `vault` roots refused). A trailing `/` makes it a prefix grant. |
| `kv.actions` | A subset of `get`, `put`, `list`, `del`, `metadata`, meaning `tinycloud.kv/<action>`. |
| `kv.root` | Optional, only `true`. Also admits the whole applications-space KV (path `""`) with `kv.actions`. TinyCloud Home's web sign-in grants it, so its native client does too (TC-2720). |
| `sql` | `null`, or an object. Validates under the same rules as `kv`: databases confined to `<appId>/`. SQL delegates to the TinyCloud node exactly like KV — isolating databases by full path is the node's job. |
| `sql.databases` | Exact database identities `<appId>/<name>`, with exactly one segment after the `appId` and no trailing `/`. |
| `sql.prefixes` | Optional. Database prefixes `<appId>/<name>/` (one segment, trailing `/`): a request path equal to or under one is admitted. |
| `sql.foreignDatabases` | Optional. Exact databases in another app's folder, `<otherAppId>/<name>`, each named explicitly; never the client's own `appId`, a `secrets` or `vault` root, or a prefix. |
| `sql.actions` | A subset of `read`, `write`, `schema`, meaning `tinycloud.sql/<action>`. |
| `hooks` | Optional. `{ "paths": [...], "actions": ["subscribe"] }`. Every path is `sql/<x>` where `<x>` is already in `sql.databases`, `sql.prefixes` or `sql.foreignDatabases`; `subscribe` is the only action. |
| `maxDelegationTtlSeconds` | 300–86400, default 3600. The lifetime of each signed delegation. |
| `grantLifetimeSeconds` | 300–2592000, default 2592000 (30 days). The absolute lifetime of a grant, after which a browser sign-in is required. |
| `siweDomain` | Optional, default `openkey.so`. The SIWE `domain`. |

The example above is the original Exo ceiling. Since TC-2720 the TinyCloud
Home client (`ok_e1d13d0b220379f37a553aa0391d28a4`) has the applications-space
entries of Home's served manifest, matching its web sign-in: KV `threads/`,
`connectors/`, `exo/v1/requests/`, `exo/v1/jobs/` and the whole-space KV
(`kv.root`); SQL `threads`, `canvas`, `connectors`, `home_feed`, `details`,
`summaries`, `transcripts`, the `feed/` prefix and the catalog databases
`xyz.tinycloud.sample.healthlog/healthlog` and
`xyz.tinycloud.sample.recipes/recipes`; and hook subscriptions on
`sql/xyz.tinycloud.tinychat/feed/`, `.../home_feed` and `.../threads`. It
never covers secrets, encryption or `tinycloud.space`.

To replace an existing client's ceiling, run `register-oauth-client.yml` with
`client_id` and `tinycloud_native_delegation`; the run log prints the ceiling
before and after.

### Step-up ceilings (TC-3569)

A client's ceiling may carry an optional `stepUps` section: for each framed
app of a host application (TinyCloud One), what the owner may add on top of
the sign-in grant, by space. It is admin-set, like the rest of the ceiling, and
enforced by `validateNativeDelegationConfig`. The step-up endpoint that reads
it is not built yet; until it ships the section is stored and ignored.

```json
"stepUps": {
  "explorer": {
    "public": { "kv": { "paths": [""], "actions": ["get", "list", "metadata"] } },
    "applications": { "sql": { "databases": ["default"], "actions": ["read", "schema"] } }
  },
  "account": { "account": { "kv": { "paths": ["applications/", "spaces/"], "actions": ["get", "list"] } } },
  "courier": { "agents": { "kv": { "paths": ["xyz.tinycloud.courier/"], "actions": ["get", "list"] } } }
}
```

| Rule | |
|---|---|
| App key | 1 to 16 apps; the same grammar as `appId`; never a secrets root. |
| Spaces | `public`, `account`, `agents`, `applications`. The secrets space and `tinycloud.encryption` are refused until a separate ruling enables them. |
| `kv.actions` | A subset of `get`, `list`, `metadata`. No write action, ever. |
| `sql.actions` | A subset of `read`, `schema`. |
| `kv.paths` | Relative paths, no dot segments. `""` (the whole space) is admitted only in `public`. The roots `secrets`, `vault` and `variables` are refused. |
| `sql.databases` | Exact names: one segment, or `<folder>/<name>`. No prefix and no pattern. |

The `tinycloud_native_stepup` table holds one row per (grant, app). Two
database triggers keep a step-up inside its grant. When a grant becomes
`REVOKED`, by sign-out, consent withdrawal or direct SQL, every step-up of it
becomes `REVOKED` (`grant_revoked`) in the same transaction. In the other
direction, a guard refuses (`TC773`) an `ACTIVE` step-up on a grant that is not
`ACTIVE`, and a step-up that was revoked with its grant can never become
`ACTIVE` again. The guard locks the grant row `FOR SHARE`, so an approval racing
a revocation either commits first and is then revoked, or waits and is
refused. A step-up revoked on its own may be approved again while the grant is
`ACTIVE`.

A grant that expires keeps the status `ACTIVE`, so the database does not
enforce expiry: issuing a step-up and renewing one must sit behind the same live
and expiry check as grant renewal.

Rollback: an API build that predates this section refuses a ceiling that
contains `stepUps` as having an unknown field, and a malformed ceiling disables
delegation for the client. Apply a ceiling with `stepUps` only once this
version is deployed, and do not roll the API back past it while one is set.

### Request kind

`tinycloud_native_request` has a `kind`: `SIGNIN` (every request today; `grantId`
and `appId` are null) or `STEPUP` (a request to add an app's step-up to an
existing grant; `grantId` and `appId` are set). A check constraint enforces the
pairing, `grantId` references the grant with `ON DELETE CASCADE`, and the schema
guard checks the three columns, the constraint and the cascade. Nothing writes a
`STEPUP` row until the step-up endpoint (below) is enabled; the migration only
adds the columns. A step-up request takes its session key from the grant, never
from the caller. The sign-in consent path refuses any other non-`SIGNIN` kind
(`409 unsupported_request_kind` from prepare and approve), `STEPUP` requests
are handled by their own branch (below), and the code exchange sends a `STEPUP`
request to its own branch, which can never create a grant, so a `STEPUP` row can
never be completed as a sign-in.

### Step-up request endpoint (TC-3569)

`POST /api/auth/oauth2/tinycloud/stepup` records a step-up request for an app
inside the Home grant. It is behind `OPENKEY_NATIVE_STEPUP_ENABLED` (`1` or
`true`; default off). While off the path answers `404 not_found`, writes
nothing, and discovery omits `tinycloud_delegation_stepup_endpoint`.

It signs nothing, issues no token, creates no grant and does not rotate the
refresh token. It returns `201 {"request_uri", "expires_in": 90}`; the app then
opens `/authorize` with that `request_uri` as for sign-in. The consent step is
described under "Step-up consent" below, and its code exchange under "Step-up
code exchange".

Credentials are the Home grant's current refresh token plus an
`OpenKey-Session-Proof` signed by the grant's key for this endpoint
(`htu` = issuer + `/oauth2/tinycloud/stepup`). Only the grant's current
refresh-token hash matches; the proof's `jti` is committed before any other
work, so a replay is refused. The delegate (`sessionDid`, JWK, JKT) is copied
from the grant; a request body carrying a `session_key`, `session_did` or
`authorization_details` member is `invalid_request`.

Form body (urlencoded, no other keys): `client_id`, `refresh_token`, `app_id`,
`permissions` (a JSON array of `{service, space, path, actions}`), `redirect_uri`
(registered on the client), `state`, `code_challenge`,
`code_challenge_method=S256`.

Accepted when, in one transaction under the native lock order (reviewer, user,
consent, generation, grant `FOR NO KEY UPDATE`, token row; the request is
inserted last): the grant is `ACTIVE` and its consent scope and generation
match; now is before `absoluteExpiresAt` less 300 s (the renewal rule); the
account is not locked, on reviewer hold or a reviewer, and has not taken key
control exclusively or switched the app off (as renewal); the grant's key is
still the account's canonical key; the refresh-token row is live; the client's
ceiling has `stepUps` and the same host as the grant; and every entry is covered
by `stepUps[app_id][space]` (exact app id, case-sensitive; exact path or a
`/`-terminated prefix for KV, `""` being the root and overlapping every other
path in its space; exact database for SQL; read-only vocabulary
`kv: get|list|metadata`, `sql: read|schema`). At most 8 live step-up requests
exist per grant (a request URI that expired unopened, or an expired request,
frees its slot; the grant lock serialises concurrent requests so the cap
holds). The request stores the grant's consent generation and expires no later
than the grant's cutoff (`absoluteExpiresAt` less 300 s).

| HTTP | `error` |
|---|---|
| 404 | `not_found` (flag off) |
| 401 | `invalid_session_proof` (bad proof, replay, unknown or previous token) |
| 400 | `invalid_request` (body, redirect URI, PKCE) |
| 400 | `invalid_grant` (revoked grant, dead refresh token) |
| 400 | `consent_required` (consent changed, grant near its end, client disabled) |
| 400 | `access_denied` (account locked, key control exclusive to the user, app switched off, no step-up ceiling, entry beyond the ceiling) |
| 400 | `invalid_authorization_details` (malformed `permissions`, including any write action) |
| 429 | `slow_down` (`Retry-After: 10`) |

### Step-up consent (TC-3569)

The consent page's `prepare` and `approve` calls accept a `STEPUP` request.
Both re-check, under the native lock order (reviewer, then the user row `FOR SHARE`,
so a concurrent switch to user-controlled keys cannot land after the gate) and in one transaction, everything
`/stepup` checked: the grant is `ACTIVE`, the same user, client, consent
generation, session key and DID, and before its cutoff; the grant's refresh
token is still live; the account is usable (not locked, no reviewer hold, not
a reviewer) and has neither taken key control exclusively nor switched the
app off; the canonical key is the grant's key and address; the client's
ceiling is enabled for the grant's host and still covers every entry; and the
request's consent generation still matches. A reviewer is refused with `403
reviewer_stepup_refused`.

Consent is all-or-nothing: there is no narrowing of the entries and no host
plan. The step-up never hosts a space. `prepare` refuses with `409
space_not_hosted` ("Spaces not hosted on this node: ...") unless the key's
TinyCloud bootstrap is `complete` for the grant's host. It builds one
multi-space SIWE for the grant's session key, with a lifetime no longer than
the client ceiling allows or the grant has left, and returns the preview
(`kind: "STEPUP"`, `spaces`, `stepUp: {grantId, appId}`, `grantLifetimeSeconds`,
`reactivation`: a revoked step-up exists for this app). `approve` signs with
the grant's key and activates the delegation on the node. The node's receipt
must list every requested space as activated: a space it skipped refuses the
whole step-up with `409 space_not_hosted` naming it (`prepare` already refuses
this way, naming the spaces, whenever the key's bootstrap is not complete, so
the consent screen does not offer Allow for a step-up that cannot succeed). The
node call is bounded to 10 s. A
node failure is `503 temporarily_unavailable`. In both cases the approval is
withdrawn at once (`DENIED`, signature cleared) and the delegation is revoked
on the node. The response carries only `error` and `error_description`: no
signature, delegation, CID or header. If the revoke fails, the request keeps
`{revokePending, delegationCid, tinycloudHost, address, grantId, appId,
expiresAt, siweDomain}` (an identifier, not authority). The revoke sweeper
retries it (see [Revoking one app's step-up](#revoking-one-apps-step-up-tc-3569)).
A node refusal is logged as `native_consent_stale_session_revoke_failed` on this
path and `native_stepup_revoke_pending_refused` from the sweeper.

Accepted residual risk: a node that keeps a delegation for the spaces it did
activate after we deny the request holds a delegation that is user-approved,
read-only, bounded by its TTL (no longer than the grant's remaining life),
delegated to the user's own session key, and whose CID is never returned.

Consent creates no grant and no token, writes no step-up row, and changes
nothing in the user's consent or its generation. The step-up row is written
only by the code exchange of an approved request.

**The flag stays off until the step-up screen is live.** The consent page chooses
its screen from an explicit `kind`, with no default: `STEPUP` renders the
step-up screen, `SIGNIN` renders the sign-in screen, and anything else shows a
screen with no Allow, including no `kind` at all (a preview that carries `stepUp`
or `spaces` without one is never shown as a sign-in). That screen says the request
needs a newer version of the app and that nothing was allowed, and its "Back to the
app" button denies the current request and returns to the app, the way the
"space not set up" screen does; if that fails the screen stays, with the error. The
API sends a `kind` on every preview, so the web must not be deployed before the
API that sends it.
Order of rollout: API with `kind` live, then the web with the step-up screen, then
the refusal screen with its way back, then the ceiling diff (see "Parity with
TinyCloud One"), then the flag. `OPENKEY_NATIVE_STEPUP_ENABLED` must not be turned
on in any environment before the step-up screen, the refusal screen and the revoke
sweeper are deployed and the Home client's `stepUps` has been diffed against the
reference.

### Step-up code exchange (TC-3569)

After consent the app finishes `/authorize` (the provider's consent accept), then
redeems the code at `POST /api/auth/oauth2/token` with the PKCE verifier and an
`OpenKey-Session-Proof` as for sign-in, except that the proof is verified against
the **Home grant's** session key (`request.grantId`), never a key the caller
supplies. A step-up code can never mint a grant: the exchange for a `STEPUP`
request has its own branch that creates no grant and no refresh token and never
touches `oauth_consent` or its generation.

Under the locks (reviewer, user `FOR SHARE`, consent, generation, request,
grant, refresh-token row) the exchange redeems the request only when it is
`APPROVED` with `hosting = 'existing'` and its `delegation` has the shape of an
approval (a `DENIED` request reuses the column for its revoke record). It then
re-runs the gate: grant ACTIVE for this user and client, same session key and
DID, generation unchanged, before the renewal cutoff, refresh token live, account
not locked or on reviewer hold, key control not `USER_CONTROLLED_EXCLUSIVE`, app
not switched off, same canonical key, ceiling still enabled for the grant's host,
and the approved entries still inside the current `stepUps` ceiling. The
delegation's `expiresAt` must still be in the future and no later than the grant's
`absoluteExpiresAt`. Any failure leaves the request unredeemed; the provider has
already spent the code (as for sign-in), so the app starts a new request.

The step-up row is created for a new `(grantId, appId)`, replaced in place
(same row, new entries) when it is `ACTIVE`, and re-activated when it was revoked
by the app (`app_revoked`): this approved, full browser consent is the user's
approval to bring it back, and `grantId` is never changed. A row revoked with
its grant (`grant_revoked`) can never be re-activated.

The response carries the signed delegation under `tinycloud_stepup`:
`{version, appId, grantId, address, chainId, ownerDid, spaces: [{space,
spaceId}], verificationMethod, siwe, signature, delegationHeader,
delegationCid, issuedAt, expiresAt, renewableUntil, permissions, tinycloudHost,
hosting: "existing"}`. `renewableUntil` is the grant's renewal cutoff
(`absoluteExpiresAt` minus 300 s). The response is `Cache-Control: no-store`.

**Consent is not changed.** The provider's consent accept rewrites the user's
`oauth_consent` scopes to the accepted request's scopes. A step-up request carries
only `tinycloud:delegation`, which would shrink the Home sign-in's `openid
offline_access tinycloud:delegation`. The provider interceptor for
`/oauth2/consent` therefore puts the row's `scopes` and `updatedAt` back for a
`STEPUP` request, whatever the provider answered. The restore is one conditional
`UPDATE`: it applies only if the row still holds exactly what the provider wrote
for a step-up (`['tinycloud:delegation']`) and the user's consent generation is
still the one read before the provider ran. A consent withdrawal (row deleted) or
an update-consent that removes the delegation scope (generation moves) after the
provider's write is therefore never undone, and nothing withdrawn is recreated. A
snapshot without the delegation scope is never restored.

The provider's write and the restore are two statements, not one transaction: the
provider writes through its own connection. A crash between them leaves the
narrower scopes. That costs nothing for the Home grant: renewal reads only the
`tinycloud:delegation` scope (and the consent generation, which a scope change
that keeps the delegation scope does not move), and the provider's refresh never
reads consent. A test renews Home twice with the consent narrowed to
`tinycloud:delegation`. The narrower scopes heal at the next sign-in's consent.
An update-consent to exactly `['tinycloud:delegation']` in the same instant is
indistinguishable from the provider's write and is restored (the delegation scope
stays either way).

**The access token.** The step-up request's scope is `tinycloud:delegation` only
(no `openid`, no `offline_access`), so the provider writes one access token of
300 s with that scope alone, no refresh token (`refreshId` null) and no ID token.
The token opens nothing: the delegate signer, userinfo and the OpenKey account
APIs, `/stepup`, renew and revoke all refuse it (they need a session or a refresh
token plus a session proof, or other scopes). Withdrawing consent deletes it
(`tinycloud_native_withdraw_consent()`, migration `20261121_0003`: access tokens of
that user and client with no refresh token and the delegation scope, which the
grant's own refresh-token-based delete never reached); otherwise it expires on its
own within 300 s. It holds no capability either way.

## Permissions and the signed session SIWE

Requests and responses list permissions as manifest entries with
fully-qualified abilities:

```json
{ "service": "tinycloud.kv", "space": "applications", "path": "xyz.tinycloud.tinychat/threads/", "actions": ["tinycloud.kv/get", "tinycloud.kv/put"] }
```

- `space` is always `applications`; any other space is refused.
- `service` is `tinycloud.kv`, `tinycloud.sql`, `tinycloud.hooks` or `tinycloud.capabilities`.
- Every request includes
  `{"service":"tinycloud.capabilities","space":"applications","path":"","actions":["tinycloud.capabilities/read"]}`.
  The user cannot remove it.
- A KV entry's path must equal or lie under one of the ceiling's `kv.paths`,
  or be `""` when the ceiling has `kv.root`, and its actions must be in
  `kv.actions`.
- A SQL entry's path must equal one of the ceiling's `sql.databases` or
  `sql.foreignDatabases`, or lie under one of its `sql.prefixes`, and its
  actions must be in `sql.actions`.
- A hooks entry's path must equal one of the ceiling's `hooks.paths`, and its
  only action is `tinycloud.hooks/subscribe`.
- No two entries for the same service may overlap.

OpenKey signs exactly one message: the **session SIWE** (EIP-4361 with an
EIP-5573 ReCap). The canonical key signs it with EIP-191. The bytes are built
by `prepareDelegationSession`, the same builder used for web sessions.

| Field | Value |
|---|---|
| `domain` | Ceiling `siweDomain`, default `openkey.so` |
| address | The user's canonical key address (`primaryKeyWhere`) |
| `URI` | The session `did:key` derived from the PAR `session_key` |
| `Version` / `Chain ID` | `1` / `1` |
| `Nonce` | The request's `siwe_nonce` if given, otherwise a random server nonce |
| `Issued At` / `Expiration Time` | The moment OpenKey signs / that moment + the delegation TTL ([TTL rules](#ttl-rules)). Prepare previews them with prepare-time values; approve sets them at signing ([Approve](#approve)). |
| `Resources` | One `urn:recap:` resource covering exactly the approved permissions in the user's `applications` space |

The only other signature in this flow is the optional, separately disclosed
hosting delegation ([Host plan](#host-plan)). There is no path to signing
arbitrary messages. Only Ed25519 session keys are supported, because the
TinyCloud session manager accepts no other type.

## Pushed authorization request

```text
POST /api/auth/oauth2/par
Content-Type: application/x-www-form-urlencoded
```

No cookies or credentials are sent. Fields:

| Field | Required | Value |
|---|---|---|
| `client_id` | yes | The delegation-enabled native client. |
| `response_type` | yes | `code` |
| `redirect_uri` | yes | Exactly equal to a registered redirect URI. |
| `state` | yes | Fresh and unguessable. |
| `code_challenge` | yes | `b64url(SHA-256(code_verifier))` |
| `code_challenge_method` | yes | `S256` |
| `scope` | yes | Space-separated. Must contain `tinycloud:delegation` and `offline_access`, and may add `openid`, `email` and `keys`. |
| `authorization_details` | yes | A JSON array holding exactly one `tinycloud_delegation` object (below), encoded as the field's string value. |
| `login_hint` | no | Optional email UX hint. Trimmed, at most 254 characters, no whitespace, exactly one `@` with non-empty sides; OpenKey lowercases it. May be used only with `login_method=email` or without a method. |
| `login_method` | no | `email`, `passkey`, `google` or `apple`; selects the initial sign-in UX only. `google` and `apple` take effect only when that provider is listed by `GET /api/auth/providers`. |

Every form key may appear at most once; a duplicated key fails the whole
request. Any other field, including any host field, is refused. Hints never
authorize a user or change the client's scopes, redirect URI, permissions,
delegation ceiling, or consent requirements. OpenKey validates all authorization
fields and binds supplied hints into the signed authorize query.

`authorization_details[0]`:

| Member | Required | Value |
|---|---|---|
| `type` | yes | `"tinycloud_delegation"` |
| `session_key` | yes | Public Ed25519 JWK: `{"kty":"OKP","crv":"Ed25519","x":"<b64url 32 bytes>"}`, optionally with a non-empty string `kid` (ignored by the [thumbprint](#session-key-thumbprint)). `x` must decode to exactly 32 bytes and re-encode to the same string. Private (`d`), `null`-valued or other members are refused. |
| `permissions` | yes | A non-empty array of permission entries ([Permissions](#permissions-and-the-signed-session-siwe)), all inside the ceiling. |
| `ttl_seconds` | no | 300 to the ceiling's `maxDelegationTtlSeconds`. Defaults to the ceiling value. |
| `siwe_nonce` | no | `[A-Za-z0-9]{8,64}`. Lets the app bind its own backend nonce into the SIWE. |

Any other member is refused. Example (shown on separate lines; on the wire it
is one form-encoded body):

```text
client_id=exo-native
response_type=code
redirect_uri=xyz.tinycloud.exo://openkey/callback
state=Xb2q…
code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
code_challenge_method=S256
scope=openid offline_access tinycloud:delegation
authorization_details=[{"type":"tinycloud_delegation","session_key":{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},"permissions":[{"service":"tinycloud.capabilities","space":"applications","path":"","actions":["tinycloud.capabilities/read"]},{"service":"tinycloud.kv","space":"applications","path":"xyz.tinycloud.tinychat/threads/","actions":["tinycloud.kv/get","tinycloud.kv/put","tinycloud.kv/list"]},{"service":"tinycloud.sql","space":"applications","path":"xyz.tinycloud.tinychat/threads","actions":["tinycloud.sql/read","tinycloud.sql/write"]}],"ttl_seconds":3600,"siwe_nonce":"n0nce4exo"}]
```

Native authorize pages may read the optional client theme from
`GET /api/oauth/tinycloud/clients/:clientId/branding`. It returns the enabled
client's ID, name, HTTPS icon, organization name, and nullable background and
accent colors. This endpoint is public and cached for five minutes. Admins set
colors with `themeBackgroundColor` and `themeAccentColor` on client create or
PATCH; each accepts `#rrggbb` or `null` to clear it. The
`register-oauth-client.yml` workflow accepts `icon`,
`theme_background_color`, and `theme_accent_color` when creating a client. Set
`client_id` to update only that enabled client's name and branding; redirect
URIs, scopes, type, and delegation ceiling stay untouched. Icons must use HTTPS.

On success OpenKey stores a `PENDING` request holding the public JWK, its
thumbprint `sessionJkt` ([Session key thumbprint](#session-key-thumbprint)),
the session DID, the validated
permissions, the TTL, the nonce and the PKCE challenge. It responds:

```http
HTTP/1.1 201 Created
Cache-Control: no-store
Content-Type: application/json

{"request_uri":"urn:ietf:params:oauth:request_uri:<opaque id>","expires_in":90}
```

The request as a whole expires 10 minutes after PAR. PAR errors are
synchronous JSON:

| HTTP | `error` | Cause |
|---|---|---|
| 401 | `invalid_client` | Unknown or disabled client. |
| 400 | `unauthorized_client` | The client is not native, public and `none`-auth, or delegation isn't enabled for it. |
| 400 | `invalid_request` | Missing or duplicated field, an unknown field, a redirect URI mismatch, a non-S256 or malformed challenge. |
| 400 | `invalid_request` | Invalid login hint or method, or a login hint paired with `passkey` or `google`. |
| 400 | `invalid_scope` | `tinycloud:delegation` or `offline_access` missing, or a scope the client doesn't have. |
| 400 | `invalid_authorization_details` | Not exactly one `tinycloud_delegation` object, an unknown member, an invalid JWK, permissions outside the ceiling, `space` other than `applications`, missing `tinycloud.capabilities/read`, an out-of-range TTL, or a malformed nonce. |

## Authorization and callback

The app opens:

```text
GET {authorization_endpoint}?client_id=<client_id>&request_uri=<urlencoded request_uri>
```

The `requestUriResolver` loads the request, requires the same `client_id`,
status `PENDING`, and a `request_uri` no older than 90 seconds. It then marks
the request `RESOLVED`, so the URI is single-use. It returns the stored
parameters plus `prompt=consent` and `tinycloud_request=<id>`. `prompt=consent`
overrides the client's `skipConsent` and any saved provider consent, so the
consent screen always appears.

An unknown, expired or reused `request_uri` does not redirect to the app. The
provider redirects the browser to its own error page:

```text
https://api.openkey.so/api/auth/error?error=invalid_request_uri&error_description=request_uri+is+invalid+or+expired
```

That is the provider default (`${baseURL}/error`), because OpenKey sets no
`onAPIError.errorURL`, and this spec does not require one. The SDK reports a
sheet that closes without a callback as `USER_CANCELLED`.

If the user isn't signed in, OpenKey sends them to `/auth/login` and then
resumes with the stored, resolved query. Login and the consent page run on
`https://openkey.so`.

### `tinycloud_request` binding

The post-login re-entry is a plain `GET` to the authorize endpoint carrying
the resolved query. `tinycloud_request` therefore arrives as an ordinary query
parameter, and the provider does not check the query's `sig` or `exp` on a
`GET`. Anyone can put `tinycloud_request=<id>` on an authorize URL, so the
authorize guard checks it on the server, against stored values.

When there is no `request_uri` and the query carries `tinycloud_request=<id>`,
the guard loads request row `<id>`. The row must exist, have status
`RESOLVED`, and be unexpired. Only OpenKey's own `requestUriResolver` sets
`RESOLVED`, so a row that was never resolved (`PENDING`) or has moved past
`RESOLVED` is refused.

The guard then **rebuilds the authoritative query** from the row, exactly as
the resolver produced it:

```text
client_id=<row.clientId>
response_type=code
redirect_uri=<row.redirectUri>
state=<row.state>
scope=<row.scopes, space-separated, stored order>
code_challenge=<row.codeChallenge>
code_challenge_method=S256
prompt=consent
tinycloud_request=<row.id>
```

The incoming query must contain every one of these keys exactly once, with
exactly these values. The only other keys allowed are the provider's
signed-query envelope (`exp`, `ba_iat`, `ba_pl`, `sig`), which the guard
never trusts. A missing key (for example a replay without `prompt=consent`),
a changed value (for example a different `state`), a duplicated key or any
extra key is refused. The guard redirects to the same error page with
`error=invalid_request`, never to the app.

**The guard replaces the query; it doesn't just compare it.** When the check
passes, the guard hands `auth.handler` a request whose URL query is
**exactly the rebuilt query above**, in that order, with `exp`, `ba_iat`,
`ba_pl` and `sig` removed. The envelope must be removed: the provider's
`signParams` serializes the whole incoming query and then *appends* a new
`sig`. If the old `sig` survived, the consent-page query would carry two
`sig` values, and consent verification (`verifyOAuthQueryParams`) would fail.
The envelope stays intact up to this point: the login page passes it to
sign-in verification unchanged and forwards it on the `GET` re-entry. Only
the guard strips it.

Required end-to-end test of the whole path, signed out at the start:

1. PAR, then `GET` authorize with `request_uri`;
2. redirect to `/auth/login` and sign in, with the envelope verified;
3. `GET` re-entry with the forwarded query;
4. the guard replaces the query;
5. redirect to `/oauth/consent` with one fresh `sig`;
6. prepare and approve;
7. `POST /oauth2/consent` with `accept: true` verifies and issues a code.

The same test, with `prompt` removed or `state` changed at step 3, must end
on the error page. An authorize
request that has `tinycloud:delegation` in its scope but neither a
`request_uri` nor a passing binding is refused the same way. Because
`prompt=consent` cannot be dropped, saved provider consent can never skip the
consent page for a native request.

The login page forwards only an allowlist of authorize parameters
(`OAUTH_AUTHORIZE_KEYS` in `apps/web/src/lib/auth-flow.ts`). That list must
include `tinycloud_request`; otherwise the post-login re-entry loses the
binding and is refused.

Callbacks to the registered redirect URI:

```text
xyz.tinycloud.exo://openkey/callback?code=<code>&state=<state>&iss=https%3A%2F%2Fapi.openkey.so%2Fapi%2Fauth
xyz.tinycloud.exo://openkey/callback?error=access_denied&state=<state>&iss=https%3A%2F%2Fapi.openkey.so%2Fapi%2Fauth
```

For every callback, including error callbacks, the client:

1. requires `iss` to equal the configured issuer (RFC 9207);
2. requires `state` to equal the value it sent (otherwise `STATE_MISMATCH`);
3. treats `error=access_denied` as a terminal, user-visible denial
   (`ACCESS_DENIED`). Any other `error` is a failed sign-in.

The authorization code is valid for 10 minutes.

## Consent: prepare, approve, deny

The consent page (`/oauth/consent` on `openkey.so`) reads `tinycloud_request`
from the provider's signed consent query and calls three routes. They
authenticate with the browser's OpenKey session cookie, accept only OpenKey
origins, and are not under the public CORS policy.

### Prepare

```text
POST /api/oauth/tinycloud/requests/:id/prepare
Content-Type: application/json

{}
```

Under the [lock order](#global-lock-order), OpenKey:

1. requires the request to be `RESOLVED` and unexpired;
2. binds `request.userId` to the session user on the first prepare, and
   returns 403 if a different user prepares it later;
3. resolves the user's canonical key;
4. builds a preview of the session SIWE. Its TTL is min(requested TTL,
   `maxDelegationTtlSeconds`, `grantLifetimeSeconds`) from the current
   ceiling, and its nonce is the request's `siwe_nonce`, or a server nonce
   generated on the first prepare and reused by later revisions. Its
   `Issued At` and `Expiration Time` hold prepare-time values that approval
   replaces ([Approve](#approve));
5. builds the [host plan](#host-plan) if one is needed;
6. inserts an immutable `TinyCloudNativePreparation` with the next
   `revision`, and sets `request.currentRevision` to it.

The digest is `b64url(SHA-256(JCS(preview)))`. `preview` is
`{requestId, revision, userId, keyId, address, sessionSiwe, permissions, hostPlan}`
and JCS is RFC 8785 canonical JSON. Each prepare creates a new revision; an
older revision is never changed.

```json
{
  "requestId": "<id>",
  "revision": 2,
  "digest": "<b64url SHA-256>",
  "client": {
    "clientId": "exo-native",
    "name": "Exo",
    "icon": "https://…/icon.png",
    "organization": "TinyCloud Labs"
  },
  "redirectScheme": "xyz.tinycloud.exo",
  "address": "0x…",
  "keyId": "<canonical key id>",
  "sessionDid": "did:key:z6Mk…",
  "sessionSiwe": "<exact SIWE bytes to be signed>",
  "permissions": [ … ],
  "tinycloudHost": "https://tee.node.tinycloud.xyz",
  "ttlSeconds": 3600,
  "grantLifetimeSeconds": 2592000,
  "hostPlan": null
}
```

The page renders **only** this server data (`@openkey/capability-review` and
`SigningApproval`). It shows:

- the app's name and icon, and its owning organization;
- the return scheme;
- the node;
- every permission, as path and actions;
- the delegation lifetime, as a duration from approval ("1 hour"), never
  the preview's timestamps, and how long the app may keep renewing;
- the host plan, as its own item, when it is present.

### Approve

```text
POST /api/oauth/tinycloud/requests/:id/approve
Content-Type: application/json

{"revision":2,"digest":"<digest>","sessionSiwe":"<echoed bytes>","hostSiwe":"<echoed bytes>"}
```

`hostSiwe` is required if and only if `hostPlan` is non-null. Under the same
lock order, OpenKey requires:

- status `RESOLVED`;
- `now < request.expiresAt`, i.e. within 10 minutes of PAR;
- `userId` equal to the session user;
- `revision === currentRevision`;
- a digest equal to the stored one;
- echoed bytes identical to the stored `sessionSiwe` and `hostSiwe`;
- the same canonical key;
- the revision's TTL ≤ min(`maxDelegationTtlSeconds`,
  `grantLifetimeSeconds`) of the **current** ceiling. If the ceiling has
  shrunk since prepare, approve returns 409 `preparation_superseded` and the
  page prepares again.

It then records `request.consentGeneration` as the current
[consent generation](#consent-generation-and-withdrawal).

**Signing-time timestamps.** At signing time `t`, OpenKey rebuilds the session
SIWE with `prepareDelegationSession` from the approved revision's inputs
(address, chain ID, domain, session JWK, permissions and nonce), with
`Issued At = t` and `Expiration Time = t + ttlSeconds`. The rebuilt message
must match the approved `sessionSiwe` line for line, except for those two
lines. Otherwise approval fails with 409 `preparation_mismatch` and nothing is
signed. The canonical key signs the rebuilt bytes. OpenKey builds the
delegation from them (`completeSessionSetup`), stores it, sets `APPROVED` and
`approvedRevision`, and commits. **No canonical-key signature happens before
this point.**

The user therefore approves every signed field except the two timestamps, and
those are fixed relative to approval: their difference is the approved TTL. A
slow consent no longer eats into the delegation's lifetime. The host SIWE has
no expiry and is signed exactly as approved.

After the commit, OpenKey activates the delegation on `tinycloudHost`
([Host plan](#host-plan)) and responds:

```json
{"status":"APPROVED","revision":2,"hosting":"existing"}
```

The page then posts provider consent `{accept: true, oauth_query}` to
`/api/auth/oauth2/consent`. That issues the code, and the code's stored query
keeps `tinycloud_request`.

### Deny

```text
POST /api/oauth/tinycloud/requests/:id/deny
Content-Type: application/json

{}
```

Deny sets a `RESOLVED` request to `DENIED` and returns `{"status":"DENIED"}`.
The page then posts provider consent `{accept: false, oauth_query}`, which
redirects with `error=access_denied&state=…&iss=…`.

### One passkey per interaction (TC-3596)

When the account's passkey setting asks for a passkey on Approve, `prepare` returns a challenge and `approve`
verifies an assertion bound to that revision's digest (`passkey_approval_required` otherwise). A user who has
just signed in with a passkey would see two prompts back to back, so a passkey sign-in made **for this request**
counts as that request's approval passkey:

- The login page sends `x-openkey-passkey-flow: <tinycloud_request id>` with its passkey sign-in. After the
  sign-in verifies, OpenKey records a cover only when **all** of these hold: the request id has the exact PAR id
  shape (`^[A-Za-z0-9_-]{32}$`); the request exists, is `RESOLVED` (the state `/authorize` leaves it in when it
  sends the user to sign in), and is unowned or the signer's; it was created
  before the assertion; the assertion carries the user-verified flag; and the passkey is one that counts for
  step-up, the same bar as an approval passkey. Otherwise nothing is recorded and the sign-in still succeeds.
- The cover is one `verification` row, `openkey-flow-passkey:<session id>:<request id>`, valid for five minutes
  and for that session and that request only. It is not shared with another session of the account or another
  request, and a request that has no cover gets the usual challenge.
- While it exists, `prepare` returns `passkey: {required: false}` and `approve` needs no assertion, for sign-in
  and step-up requests alike. A re-prepare of the same request (a changed selection) is covered too. Approve or
  deny ends every session's cover for that request; an expired one gets the existing `passkey_approval_required`
  refusal and a new challenge.
- `tinycloud_native_request.approvalPasskeyMethod` records which gate let the approval through:
  `NOT_REQUIRED`, `FLOW_PASSKEY` or `REQUEST_PASSKEY`.
- Only these two routes read the cover. Lowering the approval setting, TinyCloud manage-key mode, enabling an
  app, account deletion, passkey enrolment and removal, and key export or recovery keep asking for their own
  passkey. Email-code and social sign-ins make no cover and are asked once, at Approve.

### One passkey per web sign interaction

The web sign pop-up (`/widget/sign`) and the sign iframe (`/widget/embed/sign`) follow the same rule: a passkey
sign-in made **for this sign request** counts as that request's approval passkey.

- Each sign page draws its own flow id, `w.` and 24 random bytes in base64url (`^w\.[A-Za-z0-9_-]{32}$`), when it
  loads. The id is never read from the app's request or its `postMessage`. The `w.` prefix keeps the web ids apart
  from native request ids, which are checked against a resolved request row; a web id has no server row.
- The page names the id in `x-openkey-passkey-flow` on its passkey sign-in: the iframe's own
  `/api/passkey/verify-authentication` call, the cookie sign-in inside the page and the pop-up's login page. The
  pop-up leaves for `/auth/login` and comes back as a new page, so it keeps its id in the tab's `sessionStorage`
  (`openkey_sign_flow`) when the user selects Sign In. The login page sends it only when the redirect target is
  `/widget/sign` and the stored value has the web shape; the pop-up removes it when it loads, so one visit to the
  login page serves one sign page.
- OpenKey records the same cover as for a native request (`openkey-flow-passkey:<session id>:<flow id>`, five
  minutes, that session and that flow only) when the assertion carries the user-verified flag, the passkey counts
  for step-up and the sign-in issued the session. A web id is recorded only in the `w.` shape; a native-shaped id
  sent by a web page records nothing, and an id sent in a body, a query string or `postMessage` is never read.
- The sign pages send the id on the calls that offer or check the approval passkey:
  `POST /api/delegate/authorize-sign-preview` (offer), `POST /api/delegate/authorize-sign` (check),
  `POST /api/keys/:id/sign/passkey` (offer) and `POST /api/keys/:id/sign` (check). `authorize-sign-prepare` offers
  no passkey. The user's approval-passkey setting still decides whether Approve asks for a passkey; the cover only
  replaces the second prompt.
- The check that lets an approval through on the cover spends it with one delete that reports whether it removed
  the row, so it covers one approval: of parallel approvals for one flow exactly one passes on the cover and the
  others need their own passkey. The offers only read the cover. The native consent routes keep their cover until
  the request is approved or denied, so an approve that fails after the gate can be retried. A request that ends
  without approval (cancel, refusal, reconnect) calls `POST /api/delegate/authorize-sign-release` with the id, which
  deletes that session's cover for that id; otherwise it expires after five minutes.
- The digest, token and selection checks of the approval are unchanged. Account-level actions (lowering the
  approval setting, TinyCloud manage-key mode, enabling an app, account deletion, passkey enrolment and removal,
  key export or recovery) never read the cover.
- An offer that the cover waives carries `flowCover: true` (never on a native offer, nor on an offer the setting
  waives). A sign page inside a frame (its window's top is another window, or cannot be read) uses that cover only
  while Approve is in plain view: it watches the button with an intersection observer v2 (`trackVisibility`,
  `delay: 100`, threshold 1.0, `lib/approve-visibility.ts`) and honours the cover after the observer has reported
  the button fully in view, not covered and not faded for 500 ms without a break, and only while the latest
  report still says so. The 500 ms restarts whenever Approve becomes actionable again. The button is watched only
  while the offer on screen is a `flowCover` offer; an offer that is not one is never observed and its tap goes
  straight through.
- When a tap arrives on a `flowCover` offer without that, the page asks for the passkey on that tap: it stops naming
  the flow, fetches the offer again without the flow header and runs the passkey prompt for the same tap (in the
  iframe once the host has applied the review's layout). The tap goes on only when the fresh offer is for exactly
  the request shown at the tap: the same key, message and selection, chosen expiry, allowed extra permissions,
  sealed bytes and renewal lease. A different request is left on screen and waits for a new tap, which then asks for
  the passkey. If the fetch fails, the page shows the offer failure and the next tap tries again. A browser without
  observer v2 (Safari, Firefox) never names the flow in a frame, so it asks for the passkey at once. A page that is
  not framed, such as the pop-up window, is not gated.
- The observer samples at most every 100 ms, so an element placed over Approve between two samples is not seen
  until the next one, so that 100 ms is a gap the check cannot see. Observer v2 is available in Chrome only.
- The web server answers `/auth/login` with `Content-Security-Policy: frame-ancestors 'none'`
  (`apps/web/src/hooks.server.ts`, `lib/frame-policy.ts`), so no page can frame the login page. `/widget/sign`,
  `/widget/embed/sign` and every other page keep their headers.
- Not covered: typed-data signing, Nostr approval, the connect page and the delegate handoff pages. Their Approve
  keeps asking for its own passkey.

### Consent errors

| HTTP | `error` | Cause |
|---|---|---|
| 401 | `unauthorized` | No OpenKey session. |
| 403 | `request_user_mismatch` | The request is bound to a different user. |
| 404 | `request_not_found` | Unknown id. |
| 409 | `request_not_pending` | The status isn't `RESOLVED`, or `now ≥ request.expiresAt` (10 minutes after PAR). |
| 409 | `preparation_superseded` | `revision` isn't current (another tab prepared again, or the host plan was refreshed), or the ceiling shrank below the revision's TTL. Prepare again. |
| 409 | `preparation_mismatch` | Wrong digest, changed echoed bytes, changed canonical key, or a signing-time rebuild that differs from the approved SIWE in a line other than `Issued At` / `Expiration Time`. |
| 503 | `temporarily_unavailable` | Lock contention ([Global lock order](#global-lock-order)). |

All of these are refused before anything is signed.

## Host plan

A first-time user may not have an `applications` space on the client's node
yet. Creating it needs a second signature: a permanent hosting delegation for
that node. This signature is the only one OpenKey makes beyond the session
SIWE, and it is limited as follows:

- **Host:** always the ceiling's `tinycloudHost`, which must be in
  `TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS`. Neither the app nor the request can
  name a host.
- **When planned:** at prepare, unless `TinyCloudBootstrapState` already
  records completion for this key and host.
- **Contents:** `{host, spaceId, peerId, hostSiwe}`, where
  `peerId = fetchPeerId(host, spaceId)` and `hostSiwe` comes from
  `generateHostSIWEMessage`. The plan is included in the preparation digest,
  and approval echoes `hostSiwe`.
- **Disclosure:** the consent page shows the plan as a separate item:
  "If your `applications` space doesn't exist on `<node>` yet, OpenKey will
  also create it there. This is a permanent hosting authorization for that
  node."
- **Execution, after approval commits:**
  - Activate the session delegation on `host`. If the space is activated,
    `hosting` is `existing` and the host SIWE is **never signed**.
  - If activation is `skipped`, sign the approved `hostSiwe` bytes exactly
    once (recording `hostSignedAt`), submit the hosting delegation, and
    activate again. `hosting` is then `created`, or `failed` if that fails.
- **Stale cache:** a cached `complete` row means prepare plans no hosting. If
  the approval's activation then lists the space as `skipped` and no plan was
  shown, the host SIWE is never signed. Approve marks the bootstrap row
  not-complete, returns the request to `RESOLVED` and answers 409
  `preparation_superseded`; the consent page prepares again, and that prepare
  carries a hosting plan. Because the row is no longer `complete`, the second
  approval is never refused this way.
- **Freshness:** if the node's staged `peerId` can expire before approval,
  prepare refreshes a plan older than the observed lifetime, and approve
  returns 409 `preparation_superseded`.
- **Scope:** the account bootstrap is not part of this flow.

`hosting: "failed"` never leads to a further signature. The code is still
issued, and the app reports the space as unavailable (`SPACE_UNAVAILABLE`).

## Session proof

The code exchange, renewal and revocation each require one header:

```text
OpenKey-Session-Proof: <compact JWS>
```

Protected header:

```json
{"typ":"openkey-session-proof+jwt","alg":"EdDSA","kid":"<sessionJkt>"}
```

Payload (exactly these claims):

| Claim | Value |
|---|---|
| `jti` | Fresh random value, 16–128 characters. |
| `iat` | Unix seconds; accepted within ±60 s of server time. |
| `htm` | `POST` |
| `htu` | The exact discovered URL of the endpoint receiving the request. |
| `client_id` | The request's client. |
| `cred_hash` | `b64url(SHA-256(<credential>))`, where the credential is the literal `code` (code exchange) or `refresh_token` (renew, revoke). |

OpenKey verifies the signature against the public JWK **stored** at PAR, and
requires `kid` to equal the stored `sessionJkt`. A key supplied at redemption
is never used. The proof binds one credential, one endpoint and one client.
Renew and native revoke commit the hash of each verified `jti` before unsealing
or starting the operation transaction, including requests that later fail.
Rows remain for two proof windows after `iat`, and the operation transaction
checks proof freshness again after locking the grant. A repeated `jti` or a
proof that expired while waiting gets 401 `invalid_session_proof`. Code
exchange replay is prevented by consuming its single-use authorization code
under lock. A missing or invalid proof gets 401 `invalid_session_proof`.

### Session key thumbprint

`sessionJkt` is the RFC 7638 JWK thumbprint of the session key. This spec
fixes every choice RFC 7638 leaves open:

- **Input:** the RFC 8785 (JCS) serialization of exactly
  `{"crv":"Ed25519","kty":"OKP","x":"<x>"}`. These are the three required
  OKP members (RFC 8037 §2), in lexicographic order, with no whitespace. The
  JWK's optional `kid`, and any other member, is **excluded**.
- **Hash:** SHA-256.
- **Encoding:** unpadded base64url.

Test vector (RFC 8037 Appendix A.3):

```text
x          = 11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo
input      = {"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
sessionJkt = kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k
```

The same value results whether or not the PAR `session_key` carried a `kid`.

## Code exchange and token response

```text
POST /api/auth/oauth2/token
Content-Type: application/x-www-form-urlencoded
OpenKey-Session-Proof: <proof over the code>

grant_type=authorization_code&client_id=exo-native&code=<code>&redirect_uri=<uri>&code_verifier=<verifier>
```

better-auth deletes the code before it checks PKCE or runs OpenKey's token
hook. **Any failed exchange spends the code**, and the app must start a new
sign-in.

In the `customTokenResponseFields` hook, OpenKey:

1. loads the request from the code's stored `tinycloud_request`. A code with
   the delegation scope but no request reference gets `invalid_grant`;
2. verifies the session proof (401 `invalid_session_proof`);
3. locks consent `FOR SHARE`, which must exist and include
   `tinycloud:delegation`, then generation `FOR SHARE`, which must equal
   `request.consentGeneration`. Otherwise it returns `invalid_grant`;
4. redeems the request atomically:
   `UPDATE … SET status = 'REDEEMED' WHERE id = ? AND status = 'APPROVED' AND userId = ? AND clientId = ? AND codeChallenge = ? AND redirectUri = ?`.
   Zero rows gets `invalid_grant`, so of two concurrent redemptions exactly
   one succeeds;
5. computes `absoluteExpiresAt = now + grantLifetimeSeconds` from the
   **current** ceiling, and requires the approved delegation's `expiresAt ≤
   absoluteExpiresAt`. If the grant lifetime shrank after approval so that
   the delegation would outlive its grant, it returns `invalid_grant`. It then
   inserts a `TinyCloudNativeGrant` (consent id, consent generation, key,
   session JWK, permissions, TTL, host, `absoluteExpiresAt`), and commits. After the hook returns, the provider
   creates the refresh-token row itself, outside OpenKey's transaction. Its
   `generateRefreshToken` callback writes the new token's hash to
   `grant.refreshTokenHash` (`WHERE refreshTokenHash IS NULL`). OpenKey
   neither locks nor inserts token rows during code exchange.

If anything fails after step 4, the grant is left unlinked or pointing at no
token. Renewal requires a live matching token row, so it fails closed, and
the user signs in again.

Success (`Cache-Control: no-store`):

```json
{
  "access_token": "<opaque>",
  "token_type": "Bearer",
  "expires_in": 300,
  "expires_at": 1791374700,
  "refresh_token": "<opaque>",
  "scope": "openid offline_access tinycloud:delegation",
  "id_token": "<JWT, when openid was granted>",
  "authorization_details": [{
    "type": "tinycloud_delegation",
    "session_key": {"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
    "permissions": [ … approved entries … ],
    "ttl_seconds": 3600
  }],
  "tinycloud_delegation": {
    "version": 1,
    "grantId": "<id>",
    "address": "0x…",
    "chainId": 1,
    "ownerDid": "did:pkh:eip155:1:0x…",
    "spaceId": "tinycloud:pkh:eip155:1:0x…:applications",
    "verificationMethod": "did:key:z6Mk…#z6Mk…",
    "siwe": "<exact signed SIWE>",
    "signature": "0x<EIP-191 signature>",
    "delegationHeader": {"Authorization": "<TinyCloud delegation>"},
    "delegationCid": "<CID>",
    "issuedAt": "2026-10-07T12:00:00.000Z",
    "expiresAt": "2026-10-07T13:00:00.000Z",
    "renewableUntil": "2026-11-06T11:55:00.000Z",
    "permissions": [ … approved entries … ],
    "tinycloudHost": "https://tee.node.tinycloud.xyz",
    "hosting": "existing"
  }
}
```

- `expires_in` and `expires_at` describe the access token, which lasts 300
  seconds. The refresh token lasts 7 days.
- `renewableUntil` is `absoluteExpiresAt − 300 s`, the last time a renewal can
  succeed.
- `hosting` is `existing`, `created` or `failed`.
- OpenKey never returns or stores the session private key.

**Native delegation clients cannot refresh the OpenKey access token.** The
provider's `refresh_token` grant refuses their refresh tokens
([interception](#provider-refresh-and-revoke-interception)). Renewal returns
only a new refresh token and delegation, with no access token or ID token.
After `expires_in` (300 s), an app that needs OpenKey API access (for example
`userinfo`) must sign in again through the browser. The refresh token is used
only to renew and revoke the TinyCloud delegation. SDKs must not offer an
access-token refresh for these clients.

Before using the delegation, the client checks that:

- `verificationMethod` is the DID of its own session key;
- `expiresAt` is in the future. If less than the renewal lead remains, it
  renews immediately;
- `permissions` is a subset of what it requested;
- `tinycloudHost` is the host it expects;
- `siwe` and `signature` reproduce `delegationHeader` and `delegationCid`.
  This needs TinyCloud's serialization and CID code, so **`@openkey/core`
  does not do it**. `@openkey/sdk-capacitor` (S2) does it, using the
  TinyCloud web SDK, before it persists a delegation from sign-in or renewal.
  Core checks only the DID, expiry, permission subset and host.

Code-exchange errors:

| HTTP | `error` | Cause |
|---|---|---|
| 400 / 401 | provider errors (`invalid_request`, `invalid_client`, `invalid_verification`) | Unknown, expired or reused code; PKCE failure; redirect URI mismatch. |
| 401 | `invalid_session_proof` | Missing, malformed, wrongly signed or stale proof; wrong `htu`, `client_id` or `cred_hash`. |
| 400 | `invalid_grant` | No approved request, already redeemed, consent missing or withdrawn, generation changed. |
| 503 | `temporarily_unavailable` | Lock contention. The provider has already deleted the code, so **this code cannot be retried**: the client starts a new browser authorization. |

## Renewal

```text
POST /api/auth/oauth2/tinycloud/renew
Content-Type: application/x-www-form-urlencoded
OpenKey-Session-Proof: <proof over the refresh token, htu = renew endpoint>

client_id=exo-native&refresh_token=<current refresh token>[&siwe_nonce=<nonce>][&authorization_details=<JSON>]
```

- The optional `authorization_details` is a JSON array holding one object
  with exactly the members `type` (`"tinycloud_delegation"`), `session_key`
  and `permissions`. `session_key` must equal the grant's key, and
  `permissions` must be a subset of the approved set. `ttl_seconds` and
  `siwe_nonce` are refused inside it (`invalid_authorization_details`).
- `siwe_nonce` is sent **only** as a top-level form field and follows the PAR
  rules (`[A-Za-z0-9]{8,64}`). If absent, OpenKey generates one.
- Duplicate form keys are refused.

Operators can set `OPENKEY_NATIVE_RENEW_DISABLED=true` (case-insensitive) or
`1` to refuse syntactically valid renewal requests with HTTP 400
`{"error":"consent_required"}` before proof verification, key unsealing, signing,
token rotation, grant writes, or decision logging. The environment is read per
request; changing it requires recreating the API container with the new value.
Unset, empty, `false`, `0`, or any other value leaves renewals enabled. Native
revoke remains available. Provider `/api/auth/oauth2/token` refresh handling
is independent. In the TinyChat path, the SDK treats `consent_required` as
terminal and signs out, which revokes the delegation grant; turning the switch
off later does not restore that grant. The owner must approve a new
authorization.

`GET /api/internal/metrics/native-renewals` uses the `INTERNAL_METRICS_TOKEN`
bearer and reports successful renewal counts per public `clientId` for 24 hours
and 7 days. It reads allowed `native_renew` and `native_renew_recovered`
decisions; `lastRenewalAt` is rounded down to the hour. Response contains no
user, grant, or token identifiers. Refusals are not counted.

Processing:

1. Hash the token. Look up the grant without a lock by
   `refreshTokenHash = h OR previousRefreshTokenHash = h`. No grant →
   401 `invalid_session_proof`, no side effects. This is the same response as
   a bad proof in step 2, so a caller without a valid proof cannot learn
   whether a token is a live native token. Native revoke behaves the same
   way.
2. Verify the proof against the grant's stored JWK, and `client_id` against
   the grant. Failure → 401 `invalid_session_proof`, no side effects.
3. Lock consent by `(userId, clientId)` `FOR SHARE`; if it is missing, return
   `consent_required`. Then lock generation `FOR SHARE`; it must equal
   `grant.consentGeneration`, otherwise `consent_required`. Then lock the
   grant `FOR UPDATE` and **revalidate**: the hash must still be current or
   previous, and the status `ACTIVE`. Otherwise `invalid_grant`.
4. If `h` is the **previous** hash:
   - within 30 s of `rotatedAt` → 409 `renewal_conflict`, no side effects
     (two renewals raced; reload the stored token);
   - otherwise treat it as recovery from a lost renewal response. The valid
     session proof binds the request to the device key, so run the same
     consent, generation, status, expiry, ceiling, key, user-mode, preference,
     interval and permission checks as a current-token renewal. The previous
     token's OAuth row must still exist as a revoked row, and the current
     token's row must be live. A consumed recovery token whose row was deleted
     returns `invalid_grant`.
5. For a current-token renewal, its OAuth row must exist, be unrevoked and
   unexpired, and match the grant. For recovery, use the current row only as
   the source of the new row's client, user, session, reference, scope and
   authentication metadata; never make the revoked previous row live again.
6. Policy, rechecked on every renewal:
   - `now < absoluteExpiresAt − 300 s`, otherwise `consent_required`;
   - the client is still enabled and has a ceiling, and the approved (or
     requested) permissions are still inside the **current** ceiling.
     Otherwise `consent_required`;
   - the canonical key is still `grant.keyId`, otherwise `consent_required`;
   - the user's key-control mode is not `USER_CONTROLLED_EXCLUSIVE`, and the
     app isn't blocked ("block new signatures"). Otherwise `access_denied`;
   - `now ≥ lastRenewedAt + min(60 s, ttl/4)`. Otherwise the response is
     429 `renewal_too_soon` with `Retry-After: <n>`, where `n` is the whole
     number of seconds until that time, rounded up and at least 1. Nothing
     changes, and the presented token stays current. The SDK reports
     `RENEWAL_TOO_SOON` with `retryAfterSeconds = n`; the client waits `n`
     seconds and retries with the same token, without the generic backoff;
   - any requested subset is within the approved set, otherwise
     `consent_required`.
7. Sign a fresh session SIWE for the **same** session DID, covering the
   approved set or the requested subset, with the
   [renewal TTL](#ttl-rules). Signing happens inside the transaction.
8. Rotate:
   - mark the old token row revoked;
   - insert a new row in better-auth's format (stored token = SHA-256
     b64url, 7-day expiry), with the same `clientId`, `userId` and scopes as
     the original row, including `tinycloud:delegation`;
   - on the grant, set `previousRefreshTokenHash = h`, set
     `refreshTokenHash` to the new hash, and update `rotatedAt`,
     `lastRenewedAt` and `renewCount`;
   - write the audit row `native_renew`, or `native_renew_recovered` when
     recovering a lost response.
   - during lost-response recovery, delete the presented previous row and the
     never-delivered current row, including access-token rows attached to the
     either row. Keep the presented hash only as the grant's previous hash so
     native revoke still accepts it; renew refuses it because its OAuth row
     is gone. The newly issued token is then the only token usable for renewal.
9. Commit and respond:

```json
{
  "refresh_token": "<new opaque token>",
  "expires_in": 604800,
  "tinycloud_delegation": {
    "version": 1,
    "grantId": "<same id>",
    "verificationMethod": "<same session did:key URL>",
    "siwe": "<new signed SIWE>",
    "signature": "0x…",
    "delegationHeader": {"Authorization": "<new delegation>"},
    "delegationCid": "<new CID>",
    "issuedAt": "…",
    "expiresAt": "…",
    "renewableUntil": "<unchanged>",
    "permissions": [ … ],
    "tinycloudHost": "https://tee.node.tinycloud.xyz",
    "hosting": "existing",
    "address": "0x…",
    "chainId": 1,
    "ownerDid": "…",
    "spaceId": "…"
  }
}
```

The `tinycloud_delegation` object has the same shape as in the token response.
Here `expires_in` is the new refresh token's lifetime. The client must persist
the new refresh token before it reports the renewal as done.

There is no response replay. If a renewal response is lost, retrying the old
token within 30 s gets `renewal_conflict`; after that window it performs one
normal renewal using the current row's metadata and policy checks. The
never-delivered token and its access-token rows are deleted. The old token's
revoked row is then deleted too, so it cannot recover twice; only the fresh
token can renew. Native revoke continues to accept the current or immediately
previous grant hash.

Renewal never accepts a new session key, a broader permission set or a longer
TTL. Any of those requires a new browser authorization.

### Renewal of step-ups (TC-3569)

While `OPENKEY_NATIVE_STEPUP_ENABLED` is on, a renewal also re-signs each `ACTIVE`
step-up of the grant, in the same transaction and under the same locks (grant,
then its step-up rows, then the token rows). Each is a fresh delegation for the
grant's own session key, with the same TTL cap as Home's. It is signed only if the
step-up's stored entries still pass the client's **current** `stepUps` ceiling;
renewal never widens a step-up and never re-reads what the app asked for. The
response gains:

- `tinycloud_stepups`: an array of objects in the same shape as the code-exchange
  `tinycloud_stepup`, one per renewed app (`[]` if none could be renewed);
- `tinycloud_stepups_dropped`: the app ids the ceiling no longer covers. Their
  rows stay `ACTIVE` and as approved (the ceiling may return), but nothing is
  signed for them;
- `tinycloud_stepups_failed`: the app ids whose delegation could not be prepared
  or signed this time. One failing step-up never fails Home's own renewal; it is
  skipped (logged as `native_stepup_renew_failed`, with no SIWE, signature or
  header) and the next renewal tries again.

None of these fields is present when the grant has no `ACTIVE` step-up, or when
the switch is off, so the response is then exactly the sign-in renewal's. A
step-up row's `lastRenewedAt` is set when it is re-signed. Revoked and
`app_revoked` rows are not renewed, and a reviewer's grant never renews a
step-up (every step-up path refuses a reviewer). Home's delegation in the same
response is unchanged and does not carry the step-up's entries.

An app that is no longer in the ceiling's `stepUps` at all ends its step-up at
the renewal that notices: the row becomes `REVOKED` with `revokedReason`
`ceiling_removed`, its delegations are marked for the revoke sweep, and the
response lists the app id in `tinycloud_stepups_removed`. Bringing it back takes a
full browser consent and an approved request, as after `app_revoked`; a renewal
never reactivates it. Removal is only noticed at a renewal: an admin who removes
and re-adds an app id between two renewals leaves the row `ACTIVE`, as approved
(a ceiling only ever narrows what was approved, so nothing widens).

## Native revocation

```text
POST /api/auth/oauth2/tinycloud/revoke
Content-Type: application/x-www-form-urlencoded
OpenKey-Session-Proof: <proof over the refresh token, htu = revoke endpoint>

client_id=exo-native&refresh_token=<current or previous refresh token>
```

- No grant, or no valid proof → 401 `invalid_session_proof`, with **no side
  effects**.
- With a valid proof, OpenKey uses the renewal lock order (consent if present
  → generation → grant `FOR UPDATE`, revalidated by current or previous
  hash). It sets the grant to `REVOKED` (`client_signout`), deletes its
  current and previous refresh-token rows and their access tokens, and
  returns `200 {}`.
- Revoking an already revoked grant with a valid proof returns `200 {}`.
- Only this device's grant is affected. Other devices of the same user and
  client keep working.

SDK `signOut()` calls this endpoint and then wipes the stored session key and
tokens. Already-issued delegations stay valid until `expiresAt`
([Remaining limits](#remaining-limits)).

### Revoking one app's step-up (TC-3569)

While `OPENKEY_NATIVE_STEPUP_ENABLED` is on, the same endpoint takes one more
field, `app_id=<reverse-DNS app id>`. With it the request ends that app's
step-up only:

- the grant, its refresh tokens and every other app's step-up are untouched,
  and the response is `200 {}`;
- the app's `ACTIVE` row becomes `REVOKED` with `revokedReason` `app_revoked`
  and is no longer renewed. An app with no step-up gets the same `200 {}`;
- the app's open step-up requests (`PENDING`, `RESOLVED`, `APPROVED`) become
  `DENIED`. An `APPROVED` one has already put its delegation on the node, so it
  keeps a `revokePending` record: an identifier and where to send the
  revocation, never the signature or the delegation header.

`app_id` is refused with `400 invalid_request` on a renew, when it is not a
well-formed app id, and while the switch is off. Without `app_id` the request is
the sign-out above.

#### Delegations already on the node

Every delegation a step-up signs, at the exchange and at each renewal, is kept
in `tinycloud_native_stepup_delegation` (delegation CID, host, owner address,
SIWE domain, `expiresAt`; no signature, no header) until it expires. Rows that
have expired are dropped at the next exchange or renewal and by the sweep.

When a step-up becomes `REVOKED`, by any path (the app's revoke, the ceiling
removing the app, or its grant being revoked by sign-out, an Apple revoke or a
consent withdrawal), a database trigger marks its unexpired delegations
(`revokeRequestedAt`) in the same transaction. The revoke sweep, an in-process
timer in the API (not behind the switch), asks the node to revoke each marked
delegation with the owner's signature and the `revokePending` records above. An
entry is cleared only when the node answers OK or the delegation has expired by
itself. It runs every 60 s and logs `native_stepup_revoke_pending` with the
number still waiting. The sweep signs unattended with the account's key, so it
signs exactly one thing, the owner revocation of that one delegation CID, and
only when all of these hold; otherwise the entry is left until it expires:

- the recorded host is a node OpenKey may talk to (`isKnownTinyCloudActivationHost`);
- the account is not `USER_CONTROLLED_EXCLUSIVE` (the user took the key back: the
  server does not sign for it);
- the recorded owner address is the account's current primary key, never
  another key.

Until the sweep reaches the node, a revoked step-up's delegations are still
valid there, for at most their TTL. The sweep keeps going when entries cannot
be revoked: an entry with no owner, or a request record that is not one, is
dropped; one that is gated (host, exclusive mode, key) or that the node refuses
stays and moves to the back of the queue (`tinycloud_native_stepup_delegation.lastAttemptAt`,
and `updatedAt` on a request record), so a stuck entry never starves the rest.
It logs a node refusal as `native_stepup_revoke_pending_refused`.

An approved step-up request that is never redeemed has already put its delegation
on the node. Whatever ends it (sign-out, an Apple revoke, a consent withdrawal,
direct SQL) is caught by the sweep itself: it selects approved step-up requests
that are `WITHDRAWN`, or `APPROVED` on a `REVOKED` grant, and in one conditional
update drops the signature, sets `hosting` to `failed`, and leaves only the
`revokePending` record (`DENIED`, or still `WITHDRAWN`). A request redeemed in
the meantime no longer matches and is left alone.

Ceiling narrowing is not a revoke: delegations already signed with wider
entries stay live on the node until their TTL (an admin action, bounded by the
TTL). An app removed from the ceiling entirely is a revoke (`ceiling_removed`).

Three paths drop the rows without a revoke: deleting the account (its keys are
deleted first, so nothing could sign), deleting an OAuth client (its grants
cascade, Home's own delegations included; `DELETE /api/admin/oauth/clients/:clientId`
and the organization-admin delete in `tenant-console.ts`), and the
reviewer-account cleanup (a reviewer's grant never carries a step-up). In each
the delegations expire by themselves within their TTL.

Runbook: before deleting a client that has a `stepUps` ceiling, disable it and
let the sweep drain (no `tinycloud_native_stepup_delegation` row with
`revokeRequestedAt` set, no request with a `revokePending` record for that
client), or wait out the longest TTL. The tenant-console route has no way to set a
`stepUps` ceiling today (it does not write `tinycloudNativeDelegation`); if a
tenant client ever gets one, the delete route must first refuse with `409` while
unexpired delegation rows or `revokePending` records exist for it.

## TTL rules

| Quantity | Rule |
|---|---|
| `request_uri` | 90 s, single use |
| Native request (`request.expiresAt`) | 10 min after PAR. Prepare, approve and deny refuse an expired request. |
| Authorization code | 10 min, single use; spent by any exchange attempt |
| Access token | 300 s |
| Refresh token | 7 days per token. Every renewal issues a new 7-day token, so the real bound on renewal is the grant's `absoluteExpiresAt`, not any one token's expiry. |
| Grant (`absoluteExpiresAt`) | Code exchange + the ceiling's `grantLifetimeSeconds` (default 30 days). Fixed; renewal never extends it. |
| Last renewal | Before `absoluteExpiresAt − 300 s` (`renewableUntil`) |
| Initial delegation TTL | `min(ttl_seconds or ceiling, ceiling.maxDelegationTtlSeconds, ceiling.grantLifetimeSeconds)`, computed at prepare and rechecked against the current ceiling at approve. Counted from the moment of signing at approve. Stored as `grant.ttlSeconds`. Code exchange refuses a delegation whose `expiresAt` is past the new grant's `absoluteExpiresAt`. |
| Renewal `Retry-After` (429) | Whole seconds until `lastRenewedAt + min(60 s, ttl/4)`, rounded up, at least 1 |
| Renewed delegation TTL | `min(grant.ttlSeconds, current ceiling.maxDelegationTtlSeconds, absoluteExpiresAt − now)` |
| Minimum renewal interval | `min(60 s, ttl/4)` after `lastRenewedAt` |
| Rotation conflict window | 30 s after `rotatedAt` |
| Session proof `iat` | ±60 s |

The renewal formula means:

- raising the ceiling later never lengthens a grant's delegations: an
  approved 300 s stays 300 s under a 24 h ceiling;
- lowering the ceiling shortens the next renewal;
- no delegation outlives its grant. That holds for the first delegation
  too: its TTL is capped by the grant lifetime, and code exchange checks it
  again against the current lifetime.

Clients schedule renewal at `max(expiresAt − lead, lastRenewAt + 60 s)` plus
0–10 s of jitter, where `lead = min(10 min, lifetime/4)`.

## Consent generation and withdrawal

The table `tinycloud_native_consent_generation (userId, clientId, generation
BIGINT, PRIMARY KEY (userId, clientId))` holds one counter for each user and
client. It ties every code and grant to the consent that was current when the
user approved.

- **Approve** records the current generation on the request. Doing this at
  approval rather than at code exchange is deliberate: it stops a code
  approved under one consent from attaching to a later consent.
- **Code exchange** requires the request's generation to still be current,
  and copies it to the grant.
- **Renewal** requires the grant's generation to still be current.

Database triggers implement withdrawal:

- `AFTER DELETE ON oauth_consent`;
- `AFTER UPDATE OF scopes ON oauth_consent … WHEN NOT ('tinycloud:delegation' = ANY(NEW.scopes))`.

While holding the consent row lock, each trigger does the following in one
transaction, in this order:

1. increments the generation for `(userId, clientId)`;
2. sets that user and client's `RESOLVED` and `APPROVED` requests to
   `WITHDRAWN`;
3. sets their grants to `REVOKED` (`consent_withdrawn`);
4. deletes those grants' current and previous refresh-token rows, and the
   access tokens whose `refreshId` points at them.

The triggers fire on every path: the provider's consent delete and update
endpoints, a user-deletion cascade, account controls, and direct SQL.
`TinyCloudNativeGrant.clientId` references `oauth_client.clientId` with
`ON DELETE CASCADE`, so deleting the client removes its grants.

Consequences:

- After a delete and re-consent, the new consent has a new generation. An old
  code, an old refresh token or a pending approved request cannot use it.
- A renewal in flight is serialized against withdrawal by the lock order. If
  renewal commits first, withdrawal then deletes the token renewal just
  created.
- The "block new signatures" account control (extended to delegation
  consents) stops renewals without deleting consent.
- Withdrawal cannot recall a delegation that was already signed. It stays
  usable at the node until `expiresAt`.

The deploy verifier (`scripts/verify-tc-488-cutover.ts`) checks that the
generation table and both triggers exist.

## Global lock order

Every transaction that touches native-delegation state takes row locks in
this order and only this order:

```text
oauth_consent → tinycloud_native_consent_generation → TinyCloudNativeRequest
  → TinyCloudNativeGrant → oauth_refresh_token / oauth_access_token
```

A transaction may skip a level, but never goes back up to one. Every
transaction starts with `SET LOCAL lock_timeout = '5s'`.

| Operation | Locks |
|---|---|
| Prepare / approve | consent `FOR SHARE` (may be missing) → generation (`INSERT … ON CONFLICT DO NOTHING`, then `FOR SHARE`) → request `FOR UPDATE` |
| Code exchange | consent `FOR SHARE` → generation `FOR SHARE` → request (atomic `UPDATE`) → grant insert. The provider writes the refresh-token row afterwards, outside this transaction, and `generateRefreshToken` links it to the grant. |
| Step-up code exchange | reviewer → user `FOR SHARE` → consent `FOR SHARE` → generation `FOR SHARE` → request (atomic `UPDATE`) → grant `FOR SHARE` → refresh-token row `FOR SHARE` → step-up row. |
| Renew / native revoke | consent `FOR SHARE` → generation `FOR SHARE` → grant `FOR UPDATE` → token rows |
| Withdrawal trigger | consent (held by the `DELETE`/`UPDATE`) → generation `UPDATE` → requests → grants → token rows |

Anything read before taking a lock is checked again after the lock is held.
PostgreSQL SQLSTATE `40P01` (deadlock) and `55P03` (lock timeout) roll the
transaction back and return:

```http
HTTP/1.1 503 Service Unavailable
Retry-After: 2

{"error":"temporarily_unavailable"}
```

For **renew and native revoke**, the transaction has fully rolled back. The
client may retry with the same refresh token and a fresh proof after
`Retry-After`.

**Code exchange is the exception.** better-auth deletes the authorization code
before OpenKey's hook runs, and that deletion is outside the rolled-back
transaction. Retrying with the same code gets the provider's
`invalid_verification`. On a 503 from code exchange, the SDK reports
`TEMPORARILY_UNAVAILABLE` and never resends that code. Calling `signIn` again
starts a new PAR and browser authorization.

## Provider refresh and revoke interception

better-auth's own endpoints would otherwise bypass the native rules. Two
Hono interceptors run before `auth.handler` and share one parser:

- form-urlencoded, plus any JSON media type the provider accepts;
- the client comes from the `Authorization: Basic` header first, then the
  body's `client_id`;
- **duplicate keys are refused**;
- an unparseable media type passes through only if the provider would also
  reject it; otherwise the request is refused;
- the token is **normalized exactly as the provider endpoint behind the
  interceptor would normalize it**, before any lookup (see below);
- a token is looked up in every place it could match, whatever
  `token_type_hint` says: refresh-token rows **including revoked rows**,
  grants' current and previous hashes, and access-token rows.

**Token normalization.** If the lookup normalized differently from the
provider, a token the interceptor cannot find would pass through, and the
provider would then find it. In 1.6.10:

- `/oauth2/revoke` strips a leading `Bearer ` from `token`, then applies
  `decodeRefreshToken` (configured `prefix.refreshToken` removal and
  `formatRefreshToken.decrypt`) for the refresh-token lookup. For the
  access-token lookup it applies `prefix.opaqueAccessToken` removal.
- The `refresh_token` grant applies `decodeRefreshToken` only; it does not
  strip `Bearer `.

The revoke interceptor **refuses** any `token` that starts with `Bearer `,
with 400 `invalid_request` and no side effects; no legitimate RFC 7009 caller
sends one. Both interceptors apply the provider's remaining normalization by
calling the same functions with the same provider options. OpenKey currently
configures no `prefix` or `formatRefreshToken`, but the interceptor follows
the options rather than assuming that. A provider upgrade that changes
normalization must update the interceptor; the regression tests below catch
drift.

**Native credentials are classified by how they were issued, not by the
client's current configuration.** A token is **native** if any of these
holds:

- its refresh-token row (revoked or not) has `tinycloud:delegation` in its
  scopes. Code exchange issues rows with the request's scopes, and renewal
  copies them;
- its hash is a `TinyCloudNativeGrant`'s current or previous refresh-token
  hash, whatever the grant's status;
- it is an access token whose scopes include `tinycloud:delegation`, or
  whose `refreshId` points at a native refresh-token row.

A client is **native-capable** if delegation is currently enabled for it,
**or** at least one `TinyCloudNativeGrant` row exists for it, in any status.
Grant rows are never deleted except by the client or user cascade, so a
client that has ever issued a native grant stays native-capable after
delegation is disabled. Any of the client ids the request names (Basic
header or body) counts.

Disabling delegation on a client, or removing its `tinycloud:delegation`
scope, does **not** reopen the provider's refresh or revoke paths for it.
Its native tokens stay native, and renewal refuses them with
`consent_required` because the client is no longer enabled.

Classifying tokens alone is not enough. The provider's revoked-token branch
deletes every refresh token for the **requesting** client and the token's
user, so even a non-native token can do damage. Say Exo has an ordinary
refresh token issued before delegation was enabled, now revoked. It is owned
by Exo, so it passes the ownership check, and the provider would then delete
every Exo refresh token for that user, native ones included. The provider's
`refresh_token` grant has the same branch, reached once the client matches.
So a native-capable requesting client is refused **outright** on both
provider paths, whatever token it presents. Native refresh tokens are renewed
and revoked only through the tinycloud endpoints. A native-capable client
therefore can never use the provider's refresh grant or refresh-token
revocation. Native clients are native-only; an app that also needs ordinary
refresh registers a separate client.

### `POST /api/auth/oauth2/token`, `grant_type=refresh_token`

The request gets 400 `invalid_grant` with `error_description` "use the renew
endpoint" if **either**:

- the presented token is native; or
- the requesting client is native-capable.

This holds whatever the client's current configuration and whatever `scope`
the request asks for. The provider never rotates or exchanges a native token,
and never reaches its revoked-token branch for a native-capable client.

### `POST /api/auth/oauth2/revoke` (A2)

better-auth 1.6.10 handles a **revoked** refresh token before it checks that
the token belongs to the requesting client. In that branch it deletes every
refresh token for the token's user **and the supplied `client_id`**. Without
interception, anyone holding any revoked refresh token for user U could send
it with Exo's public `client_id` and log out every Exo device of U, with no
proof and no secret.

The interceptor decides before the provider runs:

| Presented token | Requesting client | Result |
|---|---|---|
| `token` starting with `Bearer ` | any | 400 `invalid_request`, no side effects. |
| An access token found in `oauth_access_token`, owned by the requesting client | native-capable | Passed to the provider, which deletes only that access token. |
| Anything else: a refresh token in any state, native or not; an access token owned by another client; a token not found | native-capable | 400 `unsupported_token_type`, no side effects. Use the native revoke endpoint. |
| Native refresh token (any state; classified as above) | any | 400 `unsupported_token_type`, no side effects. Use the native revoke endpoint. |
| Refresh token (any state) owned by client A | client B ≠ A | 400 `invalid_request` ("token was not issued to this client"), no side effects. |
| Non-native refresh token | the client that owns it | Passed to the provider. |
| Access token owned by the requesting client | same | Passed to the provider, which deletes only that access token. |
| Access token owned by another client | — | 400 `invalid_request`, no side effects. |
| Not found | — | Passed to the provider, which returns 200 with no side effects (RFC 7009). |

The first matching row applies. The requesting-client rows protect every
token of a native-capable client against the revoked-token branch, including
tokens that aren't native and tokens the interceptor can't find, which are
refused rather than passed through. Native classification protects native
tokens whatever client is named. The ownership check covers the remaining
ordinary-client cases. Regression cases:

- An ordinary client's revoked refresh token, sent with a native client's
  `client_id`, leaves both of that user's native devices' tokens intact.
- **Same client:** Exo's own ordinary refresh token, issued before
  delegation was enabled and since revoked, sent with Exo's `client_id` to
  `/oauth2/revoke`, gets 400 `unsupported_token_type`. Sent to the provider
  refresh grant, it gets 400 `invalid_grant`. In both cases both native
  devices' tokens stay intact and both devices can still renew.
- The same revoked ordinary-client token, sent as `token=Bearer <token>`
  with Exo's `client_id`, gets 400 and leaves every Exo token intact.
- Device A's rotated (revoked) native token, sent to the provider endpoint,
  gets 400 and changes nothing, and device B can still renew.
- After an admin disables delegation for a client, a native refresh token it
  issued, sent to the provider refresh grant with `scope=openid
  offline_access`, gets 400 `invalid_grant` and no tokens are issued.

## CORS

The WebView origins `capacitor://localhost` (iOS) and `https://localhost`
(Android) call the public endpoints directly. These paths are registered
before the global CORS middleware, and the global middleware skips them:

```text
/.well-known/oauth-authorization-server*
/.well-known/openid-configuration
/api/auth/.well-known/*
/api/auth/oauth2/par
/api/auth/oauth2/token
/api/auth/oauth2/tinycloud/*
/api/auth/providers
```

`GET /api/auth/providers` lists the configured social providers (for example
`{"providers":["google","apple"]}`), so a native app offers a Google or Apple
button only when OpenKey can complete that sign-in. OpenKey's own web app reads
it without credentials too.

Policy: `cors({ origin: '*', credentials: false, allowMethods: ['GET', 'POST',
'OPTIONS'], allowHeaders: ['Content-Type', 'OpenKey-Session-Proof'],
exposeHeaders: ['Retry-After'] })`. Responses carry
`Access-Control-Allow-Origin: *`, `Access-Control-Expose-Headers:
Retry-After`, and **no** `Access-Control-Allow-Credentials`. `Retry-After` is
not a CORS-safelisted response header. Without the expose header, WebView
JavaScript reads `null` for it on the 429 (`renewal_too_soon`) and 503
(`temporarily_unavailable`) responses, so the tests read it through `fetch`
from a `capacitor://localhost` origin for both. These endpoints never read cookies; they
authenticate with PKCE, the session proof and single-use credentials.

Every other route keeps the restricted OpenKey-origin policy with
credentials. That includes the cookie-authenticated
`/api/oauth/tinycloud/requests/*`, `/api/auth/oauth2/consent` and account
routes, and the provider's `/api/auth/oauth2/revoke`.

## Error reference

| Endpoint | HTTP | `error` |
|---|---|---|
| PAR | 400 / 401 | `invalid_request`, `invalid_scope`, `invalid_authorization_details`, `unauthorized_client`, `invalid_client` |
| Authorize | `https://api.openkey.so/api/auth/error` | `invalid_request_uri`, or `invalid_request` for a failed `tinycloud_request` binding (no redirect to the app) |
| Callback | redirect | `access_denied` (with `state`, `iss`) |
| Prepare / approve / deny | 401 / 403 / 404 / 409 | `unauthorized`, `request_user_mismatch`, `request_not_found`, `request_not_pending`, `preparation_superseded`, `preparation_mismatch` |
| Code exchange | 400 / 401 | provider errors, `invalid_session_proof`, `invalid_grant` |
| Renew | 400 | `invalid_grant` (used, expired or reused token; revoked grant). Returned only after a valid proof. |
| Renew | 400 | `consent_required` (consent withdrawn or changed, grant near its end, ceiling shrank, key changed, subset too wide) |
| Renew | 400 | `access_denied` (exclusive key-control mode or app blocked) |
| Renew | 401 | `invalid_session_proof` (bad proof, or unknown token) |
| Renew | 409 | `renewal_conflict` (a previous token within 30 s of rotation) |
| Renew | 429 | `renewal_too_soon` (`Retry-After` in seconds) |
| Native revoke | 401 | `invalid_session_proof` (bad proof, or unknown token) |
| Provider refresh | 400 | `invalid_grant` (native token, or native-capable requesting client) |
| Provider revoke | 400 | `unsupported_token_type` (native token, or a native-capable client presenting anything but its own access token), `invalid_request` (ownership mismatch, or `Bearer `-prefixed token) |
| Any locked operation | 503 | `temporarily_unavailable` (`Retry-After: 2`). For code exchange the code is already spent and cannot be retried. |

### SDK mapping

The SDK (TC-774) error codes are `USER_CANCELLED`, `ACCESS_DENIED`,
`STATE_MISMATCH`, `CONSENT_REQUIRED`, `INVALID_GRANT`, `RENEWAL_CONFLICT`,
`RENEWAL_TOO_SOON` (with `retryAfterSeconds`), `SPACE_UNAVAILABLE`,
`TEMPORARILY_UNAVAILABLE`, `NOT_SIGNED_IN`, `INVALID_REQUEST`, `NETWORK`,
`SERVER` and `UNAVAILABLE`. `INVALID_REQUEST` is also used locally when a
client supplies a malformed or conflicting PAR login hint.

| Server outcome | SDK code | Behavior |
|---|---|---|
| Sheet closed without a callback (including the `invalid_request_uri` error page) | `USER_CANCELLED` | Terminal for this attempt. |
| Callback `error=access_denied` | `ACCESS_DENIED` | Terminal. |
| Callback `state` or `iss` mismatch | `STATE_MISMATCH` | Terminal. |
| `invalid_session_proof` (401) from code exchange, renew or native revoke | `INVALID_GRANT` | **Terminal, no retry.** The code, or the refresh token and its grant, is unusable for this key. |
| `invalid_grant`, or provider code-exchange errors | `INVALID_GRANT` | Terminal, no retry. |
| `consent_required` | `CONSENT_REQUIRED` | Terminal; a new browser sign-in is needed. |
| `access_denied` from renew | `ACCESS_DENIED` | Terminal. |
| `renewal_conflict` (409) | `RENEWAL_CONFLICT` | Reload the stored token; retry once. |
| `renewal_too_soon` (429) | `RENEWAL_TOO_SOON` | Wait `retryAfterSeconds`, then retry with the same token. |
| `temporarily_unavailable` (503) from renew or native revoke | `TEMPORARILY_UNAVAILABLE` | Retry the same token with a fresh proof after `Retry-After`. |
| `temporarily_unavailable` (503) from code exchange | `TEMPORARILY_UNAVAILABLE` | Never resend the code; a new `signIn` starts a fresh authorization. |
| `hosting: "failed"` in a successful response | `SPACE_UNAVAILABLE` | Terminal for this session. |
| Fetch failure | `NETWORK` | Retryable. |
| PAR `invalid_client`, `unauthorized_client`, `invalid_request`, `invalid_scope` or `invalid_authorization_details` | `SERVER` | Terminal, no retry. These are app or client-configuration errors, not user-recoverable states; the SDK includes `error` and `error_description` in the error for diagnostics. |
| Any other non-2xx or malformed response | `SERVER` | Not retried automatically. |
| No stored session | `NOT_SIGNED_IN` | — |
| Platform without the native plugin | `UNAVAILABLE` | — |

The consent-route errors (`unauthorized`, `request_user_mismatch`,
`request_not_found`, `request_not_pending`, `preparation_superseded`,
`preparation_mismatch`) never reach the SDK. They are returned to OpenKey's
own consent page in the browser, which shows them or prepares again. The app
sees only the callback, or a sheet closed without one (`USER_CANCELLED`).

"Terminal" from renew means a local sign-out. From native revoke, it means the
server-side grant is already unusable, so `signOut` still wipes the local key
and tokens and resolves.

### Step-up in the SDK (TC-3569)

`@openkey/core` has `requestStepUp`, `exchangeStepUpCode`, `validateTinyCloudStepUp`
and `revokeStepUp`; `@openkey/sdk-capacitor` wraps them as
`OpenKeyNative.requestStepUp({ appId, capabilities })` and `revokeStepUp(appId)`.
Step-ups are held in `NativeSession.stepUps` (by app id), inside the existing
session record, and merged on each renewal from `tinycloud_stepups`
(`renewed` replaces, `removed` deletes; `dropped`, `failed` and a response that
does not validate stay until their own expiry).

Before storing anything the SDK checks the response against Home's stored grant,
which must hold its grant id, address, chain id and renewable-until (a Home
delegation that lacks one fails with `SERVER` before the user is asked, and in a
renewal puts the step-ups in `rejected`). The signer recovered from the EIP-191
signature is the Home grant's address; the signed SIWE text has exactly one `URI:`
line equal to the session key's did, exactly one `Chain ID:` line equal to Home's,
and one `Expiration Time:` within a second of `expiresAt`; the grant id, owner DID,
session key, node host and spaces are the expected ones; the step-up does not
outlive the Home grant; and the body holds no refresh token and no Home
delegation. The recap in the SIWE is not decoded: the entries are checked as the
response lists them. A mismatch is `SERVER` and leaves the Home session as it was.

| Server outcome | SDK code |
|---|---|
| Discovery lacks `tinycloud_delegation_stepup_endpoint`, or `not_found` (flag off) | `UNAVAILABLE`, nothing opened or stored |
| `invalid_request`, `invalid_authorization_details` | `INVALID_REQUEST` |
| `slow_down` | `TEMPORARILY_UNAVAILABLE` with `retryAfterSeconds` |
| `access_denied` | `ACCESS_DENIED` |
| `consent_required`, `invalid_session_proof` | `CONSENT_REQUIRED` / `INVALID_GRANT`, as for the Home grant |

The step-up redirect defaults to the sign-in `redirectUri` (`stepUpRedirectUri`
overrides it; a different value must be registered on the Home client and
handled by the app; the Android plugin accepts only `/callback`). If the code was
redeemed but the response then fails validation, the verifier or the store, the
SDK makes a best-effort `revokeStepUp(appId)`, keeps no local copy, and returns
the original error; if that revoke is skipped or fails, the app can call
`revokeStepUp`, and the sweeper revokes an approved request that is never redeemed.

The step-up screen on the consent page is chosen from an explicit `kind` (see
[Step-up consent](#step-up-consent-tc-3569)).

#### Parity with TinyCloud One

`scripts/step-up-ceilings/phase1.json` is the reference for the ceilings an admin
applies to the Home client (the API does not read this file). The framed apps' own
table is `frontend/src/apps/native-step-up-ceilings.json` in `tinychat`, in the same shape
(the `stepUps` section, keyed by full app id). `bun scripts/step-up-ceiling-parity.ts`
validates both with the API's own ceiling validation, flattens each to one line per
(app, space, service, path or database, action) and requires the same set both
ways. App ids, paths and database names are compared case-sensitively; a prefix
is a different entry; the order and grouping in the file do not matter. An entry
only One lists is something the app asks for that the server would refuse; one
only OpenKey lists is access no app asked for.

One's file is read at the commit pinned in `scripts/step-up-ceilings/one.pin.json`
(`ref` is a 40-character sha, never a branch). tinychat is a public repository, so
the `api-tests` workflow reads the file from `raw.githubusercontent.com` with no
token, and runs with `--require-pin`: a `null` pin fails it (without the flag the
script prints that it did not run and passes). When One's branch is squash-merged,
re-pin to the sha on its main: a squashed branch commit becomes unreachable. Move
the pin with any change to either side.

What the check does not see: it compares two files in the repositories. The API
enforces the `stepUps` that an admin set on the Home client's ceiling (the
database), which no CI job reads. `scripts/step-up-ceilings/phase1.json` is the
reference an admin applies, not something the API reads. So the flag has one more
step before it: diff the production Home client's `tinycloudNativeDelegation.stepUps`
against `phase1.json` (entry for entry, as above), or have the admin write path
refuse anything else. The full rollout order is the API with `kind` live, then
the web step-up screen, then the refusal-screen follow-up, then that ceiling
diff, then the flag.

## TinyCloud node responsibility

OpenKey validates SQL ceilings under the same application path rules as KV.
SQL databases are isolated by their full application path at the TinyCloud
node; that responsibility is the same for every node.

## Threat model

Assets: the user's canonical key (in the TEE), the ability to make it sign,
and the data in the user's `applications` space. The native app is a public
client, so OpenKey cannot authenticate it.

| Threat | Outcome |
|---|---|
| Refresh token stolen without the session private key | **No effect.** Renew and native revoke require a session proof first. The provider refresh and revoke endpoints refuse delegation tokens without side effects, and the ownership check stops a token from being replayed under another `client_id`. This sender constraint follows the model in [RFC 9449 §5](https://www.rfc-editor.org/rfc/rfc9449.html#section-5); the application-specific session proof is not DPoP. |
| Refresh token and session private key stolen | The attacker can renew within the approved set and TTL until `renewableUntil` (the grant's absolute expiry), withdrawal, block or native revoke. Each rotation issues a fresh 7-day token, so the token expiry is not a bound. No new capabilities, spaces, nodes or signatures. |
| Lost renew response | With a valid session proof, the previous token recovers once after the 30 s conflict window. The server deletes the undelivered token and its access rows; the recovered token becomes the only renewable token. |
| Delegation stolen without the session key | Useless. Every invocation must be signed by the session key. |
| Delegation and session key stolen | Usable until `expiresAt` (at most the approved TTL, 1 h by default). It cannot be recalled before then. |
| Authorization response intercepted | See [Interception versus impersonation](#interception-versus-impersonation-rfc-8252-86). The interceptor lacks the PKCE verifier and the session key. |
| Another app uses Exo's `client_id` | See [Interception versus impersonation](#interception-versus-impersonation-rfc-8252-86). Not prevented; limited. |
| Consent phishing by an arbitrary client | Only admins can enable delegation; dynamic and console clients cannot get the scope; each client is confined to `<appId>/` paths on one allowlisted node. |
| Stale or swapped consent preview | Immutable revisions, the digest, exact byte echo, user binding and a canonical-key recheck under lock. A tab can approve only the bytes it displayed. |
| Old code or grant after consent withdrawal | Generation binding: withdrawal revokes grants and pending requests in the same transaction, and re-consent cannot revive them. |
| Replay | Single-use `request_uri`, single-use code (atomic redemption), renew/revoke proof `jti` committed before operation work and retained beyond its acceptance window, freshness rechecked under the grant lock, proofs bound to one credential and endpoint, current/previous refresh-token recognition, `iss`, `state`, SIWE nonce. |
| Cross-device logout through the provider's revoked-token branch (revoke or refresh grant) | Closed: native tokens are refused, a native-capable requesting client is refused outright on both provider paths, and the A2 ownership check covers ordinary clients. |
| Hosting authority to a hostile node | Host comes only from the admin ceiling and the trusted allowlist; separately disclosed; digest-bound; signed at most once and only if the space is missing. |
| Cross-app SQL access on the node | Closed by the node: every TinyCloud node isolates SQL databases by full path. |

### Stolen refresh tokens

A native refresh token is useless without its session key:

- The renew and native revoke endpoints verify the proof **before** acting on
  the token. Before the proof is verified, the only lookup is a read, so
  failure has no side effects. An unknown token gets the same 401 as a bad
  proof, so the endpoints don't reveal which tokens are live.
- After verification, renew and native revoke commit the hashed `jti` before
  unsealing or starting the endpoint transaction, so failures outside a
  transaction also consume the proof. The endpoint checks `iat` freshness
  again after acquiring the grant lock. JTI rows remain for two proof windows
  after `iat`, then are swept; a captured proof cannot be accepted again after
  its original request or become valid again after cleanup.
- A previous-token retry after 30 s recovers the session only after a valid
  proof with a fresh, unconsumed `jti`. The `jti` is consumed even if unsealing,
  locking, or later policy checks fail. RFC 9449 §5 describes sender-constraining
  refresh tokens to the proof key; the application-specific proof and one-time
  `jti` ensure a captured token and proof alone cannot turn a retry into a
  forced sign-out. This is an application of the sender-constraint model, not
  an RFC requirement to disable rotation.
- The provider's `grant_type=refresh_token` and `/oauth2/revoke` refuse native
  tokens, revoked rows included, even after delegation is disabled for the
  client. Provider 1.6.10's revoked-token branch would otherwise delete every
  refresh token for the user and client. The A2 ownership check also covers a
  revoked token from **another** client sent with the native `client_id`,
  with or without a `Bearer ` prefix.

If the session key is stolen too, the attacker becomes a second holder of the
same grant. Token recognition is **one step deep**: renewal looks up only the
grant's current and previous hashes. So:

- If the attacker rotates once (A→B) and the device then presents A, A is
  the previous token. After 30 s the device recovers: B and its access rows
  are deleted, a fresh token is issued, and A's revoked row is deleted so it
  cannot recover again.
- If the attacker rotates twice or more (A→B→C, for example while the device
  is offline) and the device then presents A, A is neither current nor
  previous. The device gets 401 `invalid_session_proof` and signs out
  locally. **The attacker's grant is not revoked.**
- Each rotation issues a fresh 7-day refresh token, so an attacker who keeps
  renewing is never stopped by token expiry.

The real bounds on a stolen key and token are therefore:

- the grant's `absoluteExpiresAt` (at most `grantLifetimeSeconds`, 30 days by
  default; renewal stops 300 s before it);
- consent withdrawal or deletion;
- "block new signatures";
- native revoke;
- disabling the client.

The attacker never gains more than the device had: the same DID, permissions
and TTL.

Keeping the whole token family to recognize deeper replay is not part of this
version. It would need a per-grant history of every issued token hash, kept
until the grant expires, plus a lookup on every renewal and revoke. Because
the session key must be stolen too, and the grant is bounded and revocable, we
document the limit and rely on absolute grant expiry plus revocation. A user
who signs in again after an unexpected sign-out should revoke the app from the
account page.

### Interception versus impersonation (RFC 8252 §8.6)

Two different attacks use the private-use redirect scheme
(`xyz.tinycloud.exo://`):

- **Interception:** a malicious app registers the same scheme and receives
  the redirect from the user's legitimate sign-in.
  - On iOS, ASWebAuthenticationSession returns the callback only to the app
    that started the session.
  - On Android, more than one app can claim a custom scheme. The interceptor
    gets `code`, `state` and `iss`, but redeeming the code needs the PKCE
    verifier and a proof signed by the session key registered at PAR. Both
    stay inside the legitimate app, so the stolen code cannot be redeemed.
    Any attempt with it spends the code, which costs the user one retry.
- **Impersonation:** a malicious app starts its **own** flow with Exo's
  public `client_id`, its own PKCE pair, its own session key and the shared
  scheme. As RFC 8252 §8.6 notes, nothing in OAuth for public clients
  distinguishes it from the real app. PKCE and the session proof both pass,
  because the attacker created both. If the user approves, the attacker gets
  a delegation within Exo's ceiling. What limits it:
  - consent is always shown (`prompt=consent`), with the label **Unverified
    app**, the return scheme, the node, the exact capabilities and any
    hosting operation;
  - the ceiling: `<appId>/` paths only, on one node, in the `applications`
    space, with no other spaces and no arbitrary signing;
  - a short delegation TTL;
  - withdrawal and blocking from the account page.

  An HTTPS redirect that the operating system verifies for the app closes the
  interception half for the first-party client (see the next section). It
  leaves this impersonation half open: no attestation of who started the PAR
  request exists (TC-4133).

### First-party native client over a verified app link

The first-party native client has two exact pairs of client id and redirect
URI, and the server treats each as the first-party native client (the
`first-party-native-client` provisioning authority):

| Pair | Redirect URI | Status |
| --- | --- | --- |
| private-use scheme | `xyz.tinycloud.exo://openkey/callback` | kept until no installed app build uses it |
| verified app link | `https://tinycloud.one/openkey/callback` | `NATIVE_APP_LINK_CLIENTS` in `services/native-delegation/native-app-link.ts` |

The server does not read or fetch the association files and does not ask the
platform anything. A pair counts when both strings equal the constants, by `===`:
another host, path, scheme, port, query, fragment, letter case or client id
does not count. The redirect URI is checked as an exact string against the
client's registered `redirectUris` at PAR, is rebuilt from the stored request at
authorize, and is bound to the code at the token endpoint, which refuses a
different string.

The operating system hands `https://tinycloud.one/openkey/callback` only to an
app that the domain's files list (`apple-app-site-association` with a
`webcredentials` entry; `assetlinks.json` with the app's package name and signing
certificate SHA-256). The return of the code therefore reaches the genuine app.
It does not show who started the request (TC-4133).

Data an admin sets on client `ok_e1d13d0b220379f37a553aa0391d28a4` (a data
change, not a deploy), through `PATCH /api/admin/oauth/clients/:id` or
`register-oauth-client.yml`:

- `redirectUris`: `["xyz.tinycloud.exo://openkey/callback", "https://tinycloud.one/openkey/callback"]`. The list replaces the stored one, so it names both.
- Every other field, including `type` (`native`), `scopes` and the `tinycloudNativeDelegation` ceiling, is unchanged. The ceiling belongs to the client, not to a redirect URI.

Add the https value only once the Play app signing certificate SHA-256
(`<PLAY_APP_SIGNING_SHA256>`, a placeholder in this document until the value
comes from the Play Console) is in `assetlinks.json` and the iOS association
file lists the app with `webcredentials`. Before then the https redirect is
registered but no Android build can receive it, so the Android release waits on
that value. When the private-use scheme is retired, remove it from
`redirectUris`; the constant for it in `provision-authority.ts` goes in a later
change.

### Why PKCE alone is not enough

PKCE binds code redemption to whoever started the authorization request.
That is all it does. It does not:

- identify or authenticate a public native app (it doesn't help against
  impersonation);
- bind the issued refresh token to a device key (a stolen token would work
  anywhere);
- protect anything after the code is redeemed (renew, revoke, reuse
  detection);
- limit what OpenKey signs (that is the ceiling and the consent preview);
- prevent an old approval from outliving the consent it was given under
  (that is the generation).

The session proof adds device-key binding to the code, renewal and
revocation. The ceiling, consent display and generation binding cover the
rest.

### Remaining limits

- **Device or JavaScript compromise.** In v1 the session private JWK and the
  refresh token are both handled in WebView JavaScript. They are stored in the
  Keychain (`AfterFirstUnlockThisDeviceOnly`) or behind an Android Keystore
  wrapping key, but held in memory while in use. Code running in the WebView
  can take both.
- **Signed delegations cannot be recalled before they expire.** Withdrawal,
  block and sign-out stop renewal, but a delegation already issued stays
  valid at the node until `expiresAt` (at most the approved TTL, 1 h by
  default).
- **Private-scheme impersonation** remains possible. Consent and the ceiling
  limit it; they do not prevent it.
- **Lost renewal response.** The previous token can recover one time after
  the 30 s conflict window, provided the device can produce its session-key
  proof with a fresh `jti`. Captured proofs are single-use, including proofs
  used on conflict or policy-error responses. A second lost response requires
  the newly issued token; the older token has been consumed.
- **One-step token recognition.** An attacker holding the session key who has
  rotated two or more times is not detected when the device presents an older
  token. The bound is the grant's absolute expiry plus explicit revocation
  ([Stolen refresh tokens](#stolen-refresh-tokens)).
- **Lost code exchange.** A 503 or network failure during code exchange
  spends the code, and the user goes through the browser again.
- **KV `list`** on a node without TC-731 can reveal sibling key names outside
  the granted prefix. Production nodes must run a release that includes
  TC-731.
- SQL delegates to the TinyCloud node exactly like KV; the node isolates
  databases by full application path.
- **Pinned provider internals.** The interceptors and hooks depend on
  better-auth 1.6.10's request parsing, revocation branch, token row format
  and hook order. `@better-auth/oauth-provider` is pinned exactly, and the
  interceptor tests act as tripwires on upgrade.
