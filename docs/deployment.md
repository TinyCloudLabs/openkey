# Deployment Guide

OpenKey is deployed as two services:
- **API**: Runs on Phala dstack (TEE-secured compute)
- **Web**: Runs on Cloudflare Pages

## API Deployment (Phala dstack)

The API must run inside a TEE to secure private keys. Phala dstack provides AMD SEV-SNP enclaves with the `@phala/dstack-sdk`.

### CI/CD (Recommended)

The release coordinator starts the API deployment manually from `main` using
`gh workflow run deploy-api.yml --ref main`; merging does not start this workflow.

#### Required GitHub Secrets

Set these in your repo's **Settings > Secrets and variables > Actions**:

| Secret | Description |
|--------|-------------|
| `DOCKER_REGISTRY_USERNAME` | Docker Hub username (e.g., `skgbafa`) |
| `DOCKER_REGISTRY_PASSWORD` | Docker Hub [access token](https://docs.docker.com/docker-hub/access-tokens/) |
| `PHALA_CLOUD_API_KEY` | From [Phala Cloud Dashboard](https://cloud.phala.network/dashboard) > Avatar > API Tokens |
| `DATABASE_URL` | Production PostgreSQL connection string used by the migration job |

Only a manual dispatch from `main` starts the serialized production API workflow;
there is no path filter that can skip a migration or runtime contract change.
The deploy fails closed when `DATABASE_URL` is absent or a migration or
security-guard verification fails. The database is migrated before the Phala
CVM is updated. Production deploys must not use `prisma db push`: schema push
does not execute tracked cutover migrations. The production deploy and one-time
baseline workflows refuse non-`main` refs and use the protected `production` environment.
Normal production deploys require the reviewed
`20260714_origin_main_schema_catchup` marker and no unresolved failed migration
rows before Prisma may apply anything.

The API container's `/health` endpoint is also its Docker health check. The
probe uses the container's `API_PORT` (default `3001`), so it checks the
actual configured listener rather than a hard-coded alternate port. Before
returning HTTP 200 it independently verifies every checksum-pinned committed
migration from the reviewed `20260714_origin_main_schema_catchup` baseline
through the candidate Prisma client, excluding only the explicitly parked
destructive TC-488 migration. A missing, unfinished, rolled-back, or
checksum-mismatched required record returns HTTP 503 with only
`{ "status": "not_ready" }`; it never exposes migration names, checksums,
database URLs, or error details. The destructive
`20260806_0002_remove_organization_key_custody` TC-488 migration is
deliberately not part of this runtime prerequisite and remains governed by its
existing explicit operator gate.

A ready response is `{ "status": "ok", "tee_mode": "production", "os_image": "unknown" }`
(or `"tee_mode": "development"` for the explicitly configured local mock).
`tee_mode` describes the configured client path: `production` selects dstack;
it does **not** establish the guest OS image, production hardening, verified
attestation, or dstack reachability. The API currently has no independently
trusted OS-image identity, so `os_image` remains `unknown` in both modes.
A known image requires trusted guest metadata and a reviewed identity mapping,
not `TEE_MODE`, the SDK version, a past CVM observation, or HTTP query/header
values. The legacy `tee` response field is removed; JSON-body consumers must
migrate to `tee_mode` with these configuration-only semantics. HTTP-status
health probes and the not-ready response are unchanged.

A ready `/health` response also reports `version` (the `@openkey/api` package version) and `commit` (the `GIT_SHA` build argument, `unknown` when unset).

While the separately authorized TC-488 destructive custody cutover remains
pending, production deploy permits these reviewed additive migrations:
`20260814_0001_share_device_authorization`,
`20261005_0001_delegation_code_broker`,
`20261007_0001_tinycloud_native_foundation`, and
`20261007_0002_native_preparation_host`,
`20261007_0003_tinycloud_native_token_guard`,
`20261012_0001_signin_polish_hints_branding`,
`20261012_0002_native_session_proof_jti`,
`20261015_0001_google_link_step_up`, and
`20261016_0001_prepared_siwe_handoff`. The last migration only adds a table,
indexes, and a foreign key; it does not alter existing tables. The deploy verifies their frozen
SQL checksums, the exact pending set, the baseline marker, and the physical
pre-cutover custody table before temporarily excluding only the destructive
TC-488 migration from a normal `prisma migrate deploy`. It then verifies
the recorded checksums and physical schema, including the native preparation
host column, sign-in hint and branding columns, and consent-withdrawal
triggers. Any other pending migration fails closed. Once TC-488 is applied,
deployments return to the full migration and schema-drift verification path.

The `20261015_0001_google_link_step_up` migration runs as one transaction. It
adds `session.lastEmailOtpAt` and the unique index
`account_providerId_accountId_key` on `account("providerId", "accountId")`.
Before `prisma migrate deploy`, the deploy script counts duplicate
`("providerId", "accountId")` groups in `account` and stops when the count is
above zero; the message carries only the count. Before the deploy window, run
the same count against production:

```sql
SELECT count(*) FROM (
  SELECT 1 FROM "account" GROUP BY "providerId", "accountId" HAVING count(*) > 1
) AS duplicate_groups;
```

If the migration fails with `P3018`, nothing was applied: count the duplicate
groups with the query above, resolve them, run
`prisma migrate resolve --rolled-back 20261015_0001_google_link_step_up`, and
redeploy. Never use `--applied`. The history then holds two rows for this
migration (the rolled-back attempt and the finished one); the post-deploy check
uses the finished row.

A failed history row can still occur when `prisma migrate deploy` is run by
hand without the count, or when a duplicate is inserted between the count and
the index build. The previous image keeps serving and the schema is unchanged,
and `P3009` stops every later deploy until that row is resolved as above.

Rollback is an image-only redeploy: the previous image does not read the added
column and ignores it. Redeploying an older commit stops at the migration step
with "Production contains migration history absent from this checkout",
because `_prisma_migrations` already records this migration. To revert the
schema, together with a code revert that removes the migration directory:

```sql
BEGIN;
DROP INDEX IF EXISTS "account_providerId_accountId_key";
ALTER TABLE "session" DROP COLUMN IF EXISTS "lastEmailOtpAt";
UPDATE "_prisma_migrations" SET rolled_back_at = now()
  WHERE migration_name = '20261015_0001_google_link_step_up' AND rolled_back_at IS NULL;
COMMIT;
```

**Better Auth 1.7 OAuth indexes (`20261221_0001_oauth_access_token_authorization_code_index`
and `20261221_0002_oauth_refresh_token_authorization_code_index`).** Each migration
holds one `CREATE INDEX CONCURRENTLY IF NOT EXISTS` for `"authorizationCodeId"`, the
column the provider uses to delete the tokens of a replayed authorization code. They
do not block writes, and the image's readiness check requires both like any other
migration. If one is interrupted, Postgres leaves an `INVALID` index of that name and
`IF NOT EXISTS` would skip it on the retry. Drop it
(`DROP INDEX CONCURRENTLY IF EXISTS "oauth_access_token_authorizationCodeId_idx"` or
`"oauth_refresh_token_authorizationCodeId_idx"`), delete the failed attempt's row with
`DELETE FROM "_prisma_migrations" WHERE migration_name = '<name>' AND finished_at IS NULL;`
and redeploy.

**Rolling an API image back past `20261206_0001_better_auth_1_7_oauth_schema`.** An
older image's readiness check ignores migrations it does not list, so it serves against
the migrated schema. The deploy workflow of an older checkout does not: its migration
step stops with `Production contains migration history absent from this checkout`.

The public native PAR endpoint validates the full request before allocating a
row. An alert records when valid PAR volume reaches 10,000 requests per minute
per API process; it never rejects a PAR request. There is no per-client rate limit:
`client_id` is public and could let an anonymous caller deny sign-in to that
client. Unresolved PAR rows are deleted shortly after their 90-second
`request_uri` window closes. Anonymous resolved rows are deleted after their
10-minute request expiry; user-bound rows remain available for consent and
audit. Authorize re-entry and consent prepare, approve,
and deny instead have separate per-process budgets keyed by the verified OpenKey
session's user ID. The Phala gateway and ingress path has no authenticated HTTP client-IP
header in this deployment; `CF-Connecting-IP` and `X-Forwarded-For` can be
supplied by a caller, so PAR does not use either for rate limiting. Per-source
fairness requires an authenticated network source at the ingress boundary.

The token-protected `/api/internal/metrics` response includes `originRefusals`, a process-local count by route template and refusal reason. Counts reset when the API process restarts and contain no Origin values.

Organization OAuth applications are owned by the organization, not their
creator. Organization administrators manage them through the tenant console,
including confidential-client secret rotation; personal OAuth clients remain
manageable by their creating user.

The canonical-key/organization-custody cutover is governed by the
[TC-492 release runbook](./tc-492-canonical-key-cutover.md). It requires a
read-only deterministic pre/post report and separate deployment authority; it
must not be inferred from approval or merge of the implementation PR.

#### One-time migration baseline for the legacy production database

Use this procedure only for the existing production database that was created
with `prisma db push` and therefore has no Prisma migration history. Do not run
it for a new database or one that already records the tracked migrations.

1. Take and verify a production database backup.
2. Confirm that no API deployment or schema change is running.
3. In GitHub Actions, run **Baseline Production Migrations** against the
   protected `production` environment from the `main` branch. The workflow
   refuses every other source ref.
4. Enter `baseline-origin-main-44305b4` exactly when prompted.
5. Wait for schema comparison, baseline recording, migration deployment, and
   raw SQL guard verification to finish.
6. Rerun **Deploy API to Phala Cloud** if the merge-triggered deploy previously
   stopped because the database was not baselined.

The baseline job compares production with a checksummed snapshot of the exact
Prisma schema that origin/main commit `44305b4` deployed using `db push`. A
checksummed inventory marks only migrations whose complete effects are already
present. In particular, the absent `user_encryption_key` migration remains
pending and is applied normally by `prisma migrate deploy`. An idempotent
reconciliation migration aligns the one physical index name that differs
between the historical SQL and db-push schemas.

The inventory recognizes both reviewed `0_init` record checksums committed by
OpenKey: the current migration checksum and the earlier checksum from commit
`9c9ce4f`. This exception applies only to the stored `0_init` history row; the
current on-disk migration must still match its current checksum. No arbitrary or
additional historical checksums are accepted.

The recovery path also accepts exactly one reviewed interrupted state: a
successful `0_init`, a successful `20260303_add_user_encryption_key`, and an
unresolved `20260628_add_auto_sign_enabled` failure with zero applied steps.
Before changing migration history it verifies a separate checksummed physical
schema snapshot containing the newly created encryption-key table and the
already-existing auto-sign column. It then resolves only that failed migration
as applied, records the remaining db-push-equivalent migrations, and writes the
catchup completion marker. Any other history or physical schema is rejected.

Schema drift, a changed snapshot or inventoried migration, an unexpected or
incomplete migration record, or a mismatched confirmation stops the job. The
baseline itself does not modify application tables; after it is recorded,
`prisma migrate deploy` applies every pending migration and a final schema diff
plus raw SQL guard verification must pass.

Both production workflows generate the Prisma client before running database
inspection scripts. `bun install` alone does not generate the gitignored client.

#### Required Phala Environment Variables

Set these in the Phala Cloud Dashboard under your CVM's **Encrypted Env**. Saving replaces the whole encrypted env, so every save must include every variable the CVM uses, not only the ones being changed; a variable left out is dropped. A deploy that sends only the compose file (`deploy-api.yml`) keeps the stored values. Settings hardcoded in `docker-compose.prod.yml` (such as the renewal lease settings below) are not part of the encrypted env:

The release owner sets `SCOREBOARD_EXCLUSIONS` in the sealed API environment through the
existing complete-env procedure. `deploy-api.yml` is unchanged. Keep the legacy exclusion
env alongside it for rollback. Details: TC-1480

| Variable | Description |
|----------|-------------|
| `DATABASE_URL` | PostgreSQL connection string |
| `BETTER_AUTH_SECRET` | 32+ character random secret for session encryption |
| `BETTER_AUTH_URL` | `https://api.openkey.so` |
| `APPROVAL_RESULT_RETENTION_SECONDS` | `600` (10 min, Sam 2026-10-29), fixed in production compose for collecting approved CLI results. The result deadline is capped by the signed grant expiry. |
| `OAUTH_DYNAMIC_CLIENT_REGISTRATION` | Keep `true` for MCP clients that register automatically; set `false` only as an emergency disable |
| `OAUTH_VALID_AUDIENCES` | Comma-separated additional OAuth resource URLs; code includes the exact broad `https://mcp.tinycloud.xyz/mcp`, the public `https://mcp.tinycloud.xyz/chatgpt/mcp`, and the directory `https://mcp.tinycloud.xyz/claude/mcp`, `/grok/mcp` and `/muse/mcp` audiences. Preserve any additional configured resources. |
| `WEBAUTHN_RP_ID` | `openkey.so` |
| `WEBAUTHN_ORIGIN` | `https://openkey.so` |
| `CONSOLE_ORIGIN` | `https://console.openkey.so` |
| `GOOGLE_CLIENT_ID` | Google OAuth client ID |
| `GOOGLE_CLIENT_SECRET` | Google OAuth client secret |
| `APPLE_SIGN_IN_ENABLED` | Hardcoded `true` in production Compose; Apple is offered only when `APPLE_PRIVATE_KEY` is set in the encrypted env (TC-1188) |
| `APPLE_NATIVE_SIGN_IN_ENABLED` | Hardcoded `true` in `docker-compose.prod.yml`, matching the live CVM; the API does not read it |
| `APPLE_CLIENT_ID` | Apple web Services ID (not a bundle identifier); fixed in production Compose, not set in the encrypted env |
| `APPLE_TEAM_ID` | Apple Developer Team ID; fixed in production Compose, not set in the encrypted env |
| `APPLE_KEY_ID` | Sign in with Apple private-key ID; fixed in production Compose, not set in the encrypted env |
| `APPLE_PRIVATE_KEY` | Apple `.p8` ES256 private key (literal or escaped newlines), set in the encrypted env |
| `APPLE_APP_BUNDLE_IDENTIFIERS` | Reserved comma-separated audiences for a future PAR-bound native flow; not active |
| `APPLE_WEBHOOK_AUDIENCE` | Primary App ID (`so.openkey`) that Apple addresses server-to-server notifications to; fixed in production Compose, not set in the encrypted env. The webhook is not found while Apple sign-in is disabled |
| `TEE_MODE` | Not read from the env: `docker-compose.prod.yml` hardcodes `production`, and the API refuses to start otherwise (TC-966) |
| `RESEND_API_KEY` | Resend API key for emails |
| `API_PORT` | `3001` |
| `CORS_ORIGIN` | `https://openkey.so,https://console.openkey.so` |
| `ADMIN_API_KEY` | Bearer token for organization plan fixtures and app registration |
| `INTERNAL_METRICS_TOKEN` | Bearer token for `/api/internal/metrics`, including counts-only `/native-renewals` by public OAuth client ID; unset = 503, missing/wrong bearer = 401. `GET /api/internal/metrics` also returns a counts-only `users` block (TC-2356): total accounts, one count per exclusive bucket in precedence order (`team_by_wallet`, `qa_prefix` (local part starts with `tcqa-`, `tcqa+` or the older `qa-`), `internal_team_domain`, `disposable_mail_domain`, `internal_agent_or_qa`, `test_or_throwaway_domain`, `plus_addressed`, `test_like_name`, `never_completed_signup`, `explicit_exclusions`, `bot_like`), `real` (what is left), `realActive` (`d1`/`d7`/`d30`, by last session update), `realNew7d`, and `apps` (`{name, real7d, real30d}`: distinct real accounts with an OAuth access token in the window, by client display name; names are cleaned and cut to 60 characters, only apps with at least 5 real users in 30 days are listed by name, at most 50, and every other app is summed as distinct users into one `other apps` row); `unclassifiedDomains` (`{domain, accounts}`: email domains with at least 5 accounts that no list covers and that are not major webmail, biggest first, max 200, so new disposable domains surface); `users` is `null` if that query fails. The same path also accepts a token-gated `POST` with an optional JSON body `{"disposableDomains": [...]}` (at most 5,000 lowercase hostnames, body at most 1 MB; anything else is 400 `Invalid disposableDomains`): the maintained list the internal Worker keeps, merged with the built-in and env lists for that request only (not stored, not echoed), so OpenKey makes no outbound calls for it. |
| `OPENKEY_METRICS_READ_TOKEN` | Separate bearer for `/api/internal/scoreboard/*`. Grants **aggregate counts only** (`GET /protocol-users` -> `{count}`, `GET /app-users` -> `{total, active7d}`); neither endpoint takes input, so the token cannot be used to look up addresses or accounts. `/protocol-users` is capped at 30 calls/min per process (429) and audit-logged (status and count only). Unset = 503 |
| `NODE_STATS_URL` / `NODE_STATS_READ_TOKEN` | Full URL of the node's read-only `GET /admin/stats` (TC-1482) and its read-only bearer. OpenKey fetches the owner addresses from it for `/protocol-users` (owners with data beyond the automatic `account` space; account-only owners are excluded). The URL must be `https:`; the response is capped at 16 MiB and concurrent calls share one node request; unset or failing node = 503, never a partial count. Expected response: `200 {"owners": ["0x<40 hex>", ...]}` |
| `SCOREBOARD_EXCLUSIONS` | JSON identities derived from the shared `list.csv` by `python3 scripts/scoreboard-exclusions.py /var/tmp/test-identities/list.csv`. Capture stdout privately, never in deploy logs. CSV columns must be exactly `kind,value,evidence`. Kinds: `address`, `did_pkh`, `email`, `did_key`, `email_domain`. Every list row applies; evidence is not a filter. Details: TC-1480 |
| `SCOREBOARD_EXCLUDE_USER_IDS` | Retain the existing value alongside `SCOREBOARD_EXCLUSIONS` for rollback to an older release. The scoreboard counts and `accounts.*` do not read it or fall back to it; the `explicit_exclusions` bucket of `/api/internal/metrics` `users` still reads it, in addition to `SCOREBOARD_EXCLUSIONS` (accounts matched by the shared list land in that bucket too). Both are passed through Compose; rolling back code requires no env change. Details: TC-1480 |
| `SCOREBOARD_EXCLUDE_CLIENT_IDS` | Comma-separated OAuth client ids omitted from app-user counts. Details: TC-1480 |
| `SCOREBOARD_EXCLUDE_EMAIL_PREFIXES` | Comma-separated email prefixes matched case-insensitively by `/api/internal/scoreboard/app-users` and `/api/internal/scoreboard/protocol-users`. Both endpoints always exclude the built-in `qa-sm-smoke-` prefix. |
| `SCOREBOARD_EXCLUDE_ADDRESSES` | Comma-separated EVM wallet addresses of team members (compared lowercase; invalid entries are ignored). Each is mapped through `ethereum_keys.address` to its account, so every key of that person is excluded: the `team_by_wallet` bucket of `/api/internal/metrics` `users`, checked first. Addresses are never returned or logged. |
| `SCOREBOARD_DISPOSABLE_DOMAINS` | Comma-separated extra disposable-mail domains (a leading `@` or `*.` is accepted; subdomains match; entries that are not domains, major webmail domains, our own team domains and country suffixes such as `co.uk` are ignored, so a bad list can never mark them disposable). An entry from this variable or from the Worker's POST list only takes effect once it matches at least 5 accounts (the built-in list has no such floor), so a token holder cannot probe how many accounts sit at a domain, added to the built-in list (mailinator, guerrillamail family, sharklasers, mail.tm/mail.gw and our mail.tm domains fldubai.com and maxxspace.com, maildrop, 10minutemail, yopmail, temp-mail/tempmail, trashmail, getnada, Mailpit/MailHog/MailCatcher). Feeds the `disposable_mail_domain` bucket, together with the built-in list and the `disposableDomains` the internal Worker sends in a `POST` to `/api/internal/metrics`. Mail.tm rotates domains: add the new one here, no code deploy needed; applies after the API container is recreated with the new environment. |
| `OPENKEY_NATIVE_RENEW_DISABLED` | `true` or `1` refuses native delegation renewals with HTTP 400 `consent_required`; unset, empty, or any other value leaves renewals enabled. Changes apply after the API container is recreated with the new environment. |
| `OPENKEY_NETWORK_DECRYPT_CAP` | Off unless exactly `enabled`. When on, a whole network's `decrypt` outside a signed approval request (`/a/`) lasts 7 days at most, like a grant on secret keys: `/prepare`, the managed `POST /api/delegate` and `/authorize-sign-preview` bring a longer expiry back to 7 days, and signed bytes that ask for more (`/complete`, `/authorize-sign`, raw `/api/keys/:id/sign`, `/api/delegate/sign`) are refused with 400 `secret_lifetime_exceeded`. Passed through `docker-compose.prod.yml`. Set the web's `VITE_OPENKEY_NETWORK_DECRYPT_CAP` the same. |
| `OPENKEY_RENEWAL_LEASES` | Hardcoded `enabled` in `docker-compose.prod.yml`, not sealed, so turning leases on or off never touches the sealed environment. To turn them off, a one-line PR sets `OPENKEY_RENEWAL_LEASES=` (empty) and `deploy-api.yml` redeploys the compose (no env file); to turn them on again, the same with `enabled`. Leases are off unless this is exactly `enabled`. While off, a request that asked for renewal is approved finite and a leased choice is refused with 400 `renewal_disabled`; leases already granted keep renewing on the node and can still be stopped in Settings. Setting it to `stop` also revokes the live leases OpenKey signed. The API checks about 30 seconds after boot and every five minutes thereafter. Each pass logs how many live leases require an external wallet's signature. Enable only after the web that shows the renewal choice is live. |
| `OPENKEY_RENEWAL_NODE_DID` / `OPENKEY_RENEWAL_RENEWER_DID` | Hardcoded in `docker-compose.prod.yml` (public values, not sealed): the production TinyCloud node's DID and its renewer DID, exactly as the node advertises them at `https://node.tinycloud.xyz/.well-known/tinycloud/node-keys` (`nodeDid`, `renewerDid`). Re-read them after a node upgrade; if the node's values change, update the compose before the next API deploy. Without both, or if they don't match the node, no production lease is made. |
| `TINYCLOUD_BOOTSTRAP_HOST` | Trusted TinyCloud node used for canonical user-key bootstrap |
| `CLOUDFLARE_API_TOKEN` | For SSL certificate management |
| `DSTACK_GATEWAY_DOMAIN` | Phala gateway base domain (e.g. `dstack-pha-prod5.phala.network`); the ingress CNAMEs `api.openkey.so` to `gateway.<base>` (never `_.<base>`, which Android cannot resolve) |
| `CERTBOT_EMAIL` | Email for Let's Encrypt |
| `OPENKEY_LOGSHIP_PROFILE` | Operational telemetry profile for the `vector` log shipper (`errors_slow` default: warnings, errors, status `>= 400` or slow `> 1000 ms` requests, and approval-passkey events; or `all_requests`). Fails closed (`exit 78`) on any other value. |
| `BETTERSTACK_SOURCE_TOKEN` | Sealed Better Stack HTTP source bearer token for the `vector` sidecar (`encrypted_env` / `allowed_envs`). Fails closed (`exit 78`) when missing, empty, or whitespace-only; written only to tmpfs (`/var/lib/vector/secrets/bs_token`, `0700`/`0600`) before scrubbing environment variables. |

### Operational Log Shipper (`vector` Sidecar)

Production API logs flow from `api` (`tc.logship: openkey-api`) over loopback GELF UDP (`127.0.0.1:12201`, non-blocking `4m` buffer) into a hardened `vector` sidecar (`read_only: true`, non-root `10001:10001`, `cap_drop: [ALL]`, `no-new-privileges:true`, `64m` memory cap, isolated `logship` bridge network). `dstack-ingress` stays excluded.

**Ingress access records.** `dstack-ingress` writes one JSON line per request to its container log, a local file capped at 3 × 10 MB: time, method, first path segment, protocol, status, bytes and timings. Method, path segment and protocol come from closed lists (`<other>` for the rest), so no record holds an address, ID or token from a request. nginx's error lines about requests are dropped, because each one names the client and the request line; its notices about itself stay. The wrapper in `docker-compose.prod.yml` sets this up before either start path and refuses to start nginx if the image's `nginx.conf` or entrypoint has other log settings than expected, or if `conf.d` has any other `.conf` file besides the generated server and access log configs. **A refusal takes `api.openkey.so` down on that CVM**, so before changing the ingress digest run `scripts/test-ingress-access-log.sh` against the new image (`.github/workflows/ingress-access-log.yml` does the same on a pull request).

- **Closed-set allowlist:** Vector builds each output record from schema constants and closed enums defined in `log-shipper/fields.json` (`log-shipper/sanitize.vrl`, compiled by `scripts/tc3701-logship.mjs`). No account hashes, DIDs, user IDs, `row_id`, `approval_request_id`, `lease_cid`, `space_id`, or free-form strings leave the CVM; non-conforming fields drop to counted gate summaries (`logship_gate_summary_total`).
- **60-second rate caps (`<= 20 MB/day`):** Per-class, per-route/event, diagnostic (`openkey_warning` / `openkey_error`), and global (`40` events/min) Lua v2 window caps bound worst-case egress to `<= 20 MB/day` (`<= 600 MB` per 30 days) with `errors_dropped` accounting. Lua rate-limit windows reset when the `vector` container restarts; confirm post-ingest Better Stack metering against day-1 production usage.
- **Request correlation:** `openkey-api` forwards validated lowercase RFC 9562 `X-Request-Id` headers only to trusted first-party TinyCloud node origins (`apps/api/src/log.ts`), allowing operators to join `openkey_request.request_id` with node request telemetry across services.
- **Pre-merge and pre-deploy order (required before un-drafting or merging, never after):**
  1. Create the Better Stack `openkey-api` HTTP source (`errors_slow`).
  2. Seal `BETTERSTACK_SOURCE_TOKEN` into every target CVM's `encrypted_env` and `allowed_envs` via the complete-env save procedure (`.github/workflows/deploy-api.yml` runs `phala deploy --compose docker-compose.prod.yml` without `-e`).
  3. Pin the allocated `https://s<SOURCE_ID>.<region>.betterstackdata.com/` literal in `scripts/tc3701-logship.mjs` and `docker-compose.prod.yml`, and verify `node scripts/tc3701-logship.mjs check --require-pinned` passes. `.github/workflows/deploy-api.yml` enforces both the pinned-URI check and CVM `allowed_envs` presence for `BETTERSTACK_SOURCE_TOKEN` before image push, migrations, or deploy.
- **Follow-up ops alignment (`TinyCloudLabs/tinycloud-dev-sam`):** Sync `openkey-api` into `ops/logging/fields.json`, `ops/betterstack/sources.json`, and `ops/logging/vendors.json` (`pending` -> `active`), and unpark `roci-logs` (`tools/roci-logs/config.json` and `skills/roci-logs/SKILL.md`).
- **Post-deploy verification & rollback:**
  - **Verify:** Confirm the `vector` container is running cleanly on each serving CVM, verify initial `openkey_api` rows appear via `roci-logs`, and confirm post-ingest Better Stack metering against day-1 usage.
  - **Rollback:** For immediate emergency rollback of a live deploy, rerun the last known-good deploy workflow (`gh run rerun <last good run>`, per `.github/workflows/deploy-api.yml`). For a source rollback on `main`, revert the full log-shipper PR merge commit (`docker-compose.prod.yml`, `scripts/tc3701-logship.mjs`, the `.github/workflows/deploy-api.yml` pre-flight step, and the `Log shipper boundary` entry in `.github/required-checks.json` together, since reverting `docker-compose.prod.yml` alone fails both `check --require-pinned` and the required `Log shipper boundary` check) and redeploy via `.github/workflows/deploy-api.yml` to restore standard Docker logging on `api`.

The exporter normalizes `did_pkh` rows to their lowercase EVM address, merges them with
`address` rows, and emits each normalized identity once as compact JSON with only `kind`
and `value`. Evidence is never exported. Details: TC-1480

Scoreboard exclusions are evaluated inside OpenKey for account, protocol and app-user counts.
Exact emails, EVM addresses and listed email domains match case-insensitively. Domain
matching uses the whole domain after `@`, with no subdomain or wildcard matching.
EVM addresses and `did:pkh:eip155` DIDs
match all account keys, including archived keys. `did:key` values use existing device approvals,
approval requests and native request/grant records to identify associated accounts; keys with no
account mapping do not affect the count. Multiple matches exclude one account once. An empty
list excludes nobody; invalid rules fail the metrics request rather than returning a partial count.
The exporter reads only the specified list file. `unsure.csv` is never read or applied.
`patterns.csv` is advisory and is not exported, applied or counted. Domain rules apply
only when an `email_domain` row is in the authoritative list; there are no default domains.
Both prior CSV schemas are rejected. The exporter refuses auxiliary filenames before opening.
`/api/internal/metrics` keeps `accounts.total` and adds `accounts.real`, `accounts.excluded`,
`accounts.excludedDomainOnly` and `accounts.exclusionCriteria`. The domain-only count includes
accounts matched by a listed domain and by no exact email, key or other identity rule; it stays
in this response only, not Worker/D1/UI. Only aggregates and this criteria text leave OpenKey:
`Excludes team, QA, agent/service and throwaway-mailbox accounts on the shared test-identity list (v1). Entries marked unsure are kept.`
The CSV is authoritative; do not maintain a separate identity or domain list. Existing account
joins already omit node identities without OpenKey accounts. No database migration is needed.
Details: TC-1480

**Turning renewal off, and stopping every lease (TC-3088).** Setting `OPENKEY_RENEWAL_LEASES` to an empty value only stops new leases; the node keeps renewing the ones it holds. To stop them all:

1. Count first (read-only, counts only, safe to run any time): `DATABASE_URL=<read-only url> bun run scripts/renewal-leases-report.ts`. It prints `live`, `openkeySigned`, `walletSigned`, `unconfirmed`, `accounts` and the earliest and latest lease end.
2. Set `OPENKEY_RENEWAL_LEASES=stop` in `docker-compose.prod.yml` and redeploy the API. Within about 30 seconds of boot, and then every 5 minutes, the API revokes each live lease an OpenKey-held key signed, through the same revocation that Settings "Stop renewal", sign-out and account deletion use (revoking needs OpenKey's sealed keys, so nothing outside the API can do it).
3. Run the count again: `openkeySigned` and `unconfirmed` fall to 0. `walletSigned` stays until each owner's wallet revokes it (owners can also still stop any lease in Settings). The log lines `renewal_lease_sweep_stopped`, `renewal_lease_sweep_wallet_required` and `renewal_lease_sweep_not_stopped` carry the counts per pass.
4. To end the sweep, set the compose value to `enabled` to offer new leases or leave it empty to keep new leases off, then redeploy.

`WEBAUTHN_ORIGIN` is the account browser origin and is required in production.
Browser requests to sensitive account routes require an `Origin` matching that
account origin, whether authenticated by cookie or bearer. Bearers without an
`Origin` remain refused; cookie requests without an `Origin` retain their
existing behavior. Sensitive authentication routes require an account origin.
Native delegation preparation, approval, denial, and delegation-code creation
also require the account origin. Organization and tenant-console routes continue
to accept the configured console origin.
If `CONSOLE_ORIGIN` is unset in production, it defaults to
`https://console.openkey.so`; that console origin remains accepted only on
console-facing organization routes, unless it is also `WEBAUTHN_ORIGIN`.

TC-2212 request IDs, sealed-body digests and request deadlines are bound by
OpenKey's server-side consent context. The owner's signature covers the canonical
delegation's target, permissions and grant expiry, not the server-authored result
wrapper. The approval-request content key goes to OpenKey's own API to verify the
sealed request; it is not forwarded to the links store.

Google and Apple must be configured with these exact production return URLs:

- `https://api.openkey.so/api/auth/callback/google`
- `https://api.openkey.so/api/auth/callback/apple`

Google's explicit account-linking and new-account confirmation change the API
and web together. Deploy both in one window after the reviewed migration is
ready; the migration adds the session email-code timestamp and a unique
provider/account identity index. This change does not enable Apple sign-in.

Apple web sign-in is enabled in production (TC-1188). The production Compose
file pins `APPLE_SIGN_IN_ENABLED=true` and the Apple identifiers; the provider
is offered only when `APPLE_PRIVATE_KEY` is set in the encrypted env. To turn
Apple off, set the Compose value back to `false` and redeploy, or remove
`APPLE_PRIVATE_KEY` from the encrypted env.
The API mints an ES256 client-secret JWT for each Apple token exchange or
revocation, valid for at most five minutes. The `.p8` key remains API-only and
must never be set as a `VITE_` variable. The web callback trusts only the
exchanged ID token's verified email, issuer, audience and lifetime; Apple's
unsigned `user.email` is ignored. Returning identities use `(apple, sub)`,
including callbacks without an email claim. New accounts need the existing
cookie-bound social confirmation; linking and unlinking need current-session
email OTP step-up. Apple refresh tokens are encrypted with their issuing
Services ID. A confirmed Apple account sends a mailbox notice; its first
email-OTP sign-in requires a separate linked-provider review before a session.
Google accounts retain the existing email-OTP behavior while Apple is off.
Refusing Apple review locks the account. A locked account's existing sessions
(cookie and bearer), OAuth refresh and access tokens, native grant renewals
and signing routes are refused (TC-1231).

Account deletion needs a fresh step-up: a verification by a passkey that counts
for step-up when the user has one, otherwise a deletion-purpose email code
(`POST /api/account/step-up/email-otp/{send,verify}` with
`purpose: "delete_account"`). After the deletion commits, each stored Apple
refresh token is revoked with its issuing client ID, retried three times; a
revoke that still fails logs `auth_apple_revoke_failed` and never restores the
account.

Apple server-to-server notifications arrive at
`POST https://api.openkey.so/api/webhooks/apple` (register it on the primary App
ID `so.openkey`). The endpoint is not found unless Apple sign-in is enabled and
`APPLE_WEBHOOK_AUDIENCE` is set to the primary App ID. Notifications are
verified against Apple's cached JWKS (RS256, issuer, audience, `iat` within 24
hours) and applied once per `jti`, recorded in `apple_notification`. Only an
invalid notification is answered 400; an unavailable Apple key set or a
processing failure is answered 503 with nothing recorded, so Apple's retry is
applied. `consent-revoked` and `account-deleted` end the user's sessions,
native grants and OAuth tokens and wipe the stored Apple tokens, but keep the
OpenKey account, keys and Apple link. A non-MCP JWT access token already issued
has no stored row and stays valid until its own expiry (at most five minutes);
MCP tokens end with their session. `email-disabled` and `email-enabled` only
flag a relay address as undeliverable.

Pending Apple confirmations and failed revocations use the OpenKey-owned
`apple_social_continuation` table, not Better Auth's OTP verification table.
The expiry/revocation worker starts even when Apple sign-in is disabled. If
disabling Apple after use, retain the issuing Services ID, Team ID, key ID,
private key, and Better Auth decryption secrets until pending grants are
revoked or safely linked; removing them leaves encrypted retry rows uncleared.

Apple rejects localhost, non-HTTPS domains and invalid TLS, so live provider
testing requires a registered HTTPS hostname. Before production, register
the outbound sender and envelope-sender domains used by Resend in Apple's
private email relay settings, with matching SPF and DKIM.

#### Passkey enrolment and removal (TC-1198)

A session alone can't add or remove a passkey. Better Auth's
`/api/auth/passkey/generate-register-options`, `verify-registration` and
`delete-passkey` (and the embed proxy under `/api/passkey/*`) answer 403
`PASSKEY_STEP_UP_REQUIRED`, with the accepted `methods`, unless the current
session has one of these:

- a fresh (five-minute) assertion by one of the user's passkeys that counts for
  step-up, through `POST /api/account/step-up/passkey/{options,verify}`;
- for enrolment, a single-use email proof: a `passkey_register` code on the
  email step-up endpoints, or the session's own creation by a verified email
  code (email sign-in, email sign-up, the Apple mailbox review) or by a
  confirmed social sign-up, within five minutes;
- for removing a passkey that doesn't count, a single-use `passkey_remove` code.

Each passkey records `enrolledVia` (`legacy`, `account_creation`,
`email_sign_in`, `email_step_up`, `passkey_step_up`), `enrolledStepUpAt` and
`countsForStepUp`. A passkey enrolled under a passkey assertion counts. One
enrolled under an email proof counts only when the user has no passkey that
counts yet, so an email inbox alone never adds step-up authority to a passkey
user. Removing a passkey that counts needs a passkey assertion. Passkey
freshness (deletion, and any future link or unlink step-up) is accepted only
from a passkey that counts. Migration
`20261110_0002_passkey_enrolment_provenance` marks every existing passkey
`legacy` with `countsForStepUp = true`.

**Support path: a user who lost every passkey that counts.** They can still
sign in with an email code and enrol new passkeys, but those don't count, so
they can't delete the account or remove the old passkeys themselves. Support
verifies the owner out of band first. Then, in one transaction, support deletes
the lost passkey rows (`DELETE FROM "passkey" WHERE "userId" = $1 AND id = ANY($2)`).
With no passkey that counts, the user can delete with an email code, and the
next passkey they enrol under an email proof counts again. Apart from the
post-deploy step below, never set `countsForStepUp` by hand.

A user whose Apple relay address Apple reports undeliverable is offered no
email method; until they turn forwarding back on, only a passkey that counts
can authorize a passkey change.

**Deploy window.** `deploy-api.yml` applies migrations before the new image is
live, so passkeys the old image enrols in between get `enrolledVia = NULL` and
don't count. That fails closed. To give them the same treatment as the
backfill, run this once the new image serves traffic, with the time it went live:
`UPDATE "passkey" SET "countsForStepUp" = true, "enrolledVia" = 'legacy' WHERE "enrolledVia" IS NULL AND "createdAt" < $1`.

#### Hosted app-review accounts (TC-2775)

Store reviewers (OpenAI's plugin review, Google) sign in with a fixed review
code instead of an emailed one. Each store has one synthetic account on a
reserved address (`openai-review@tinycloud.xyz`, `google-review@tinycloud.xyz`;
`appreview@tinycloud.xyz` is reserved for Apple and stays disabled). The account
owns no real data: its key is generated at provisioning and it can approve
access only inside its own TinyCloud spaces.

**Migration.** `20261111_0001_reviewer_accounts` is additive and may run while
TC-488 stays parked. It reserves the three addresses and raises when a user
already holds one. The deploy script counts such users before any migration is
attempted and stops when the count is above zero; the message carries only the
count. Before the deploy window, run the same read-only count against
production and resolve any hit first:

```sql
SELECT count(*) FROM "user"
WHERE lower(email) IN ('openai-review@tinycloud.xyz', 'google-review@tinycloud.xyz', 'appreview@tinycloud.xyz');
```

Deploy this migration in a quiet window. It runs as one transaction that takes
exclusive locks on `user`, `session`, `oauth_consent` and
`tinycloud_native_grant`. Unblocked it finishes in well under a second. Behind
a long-running transaction that has touched one of those tables it waits while
already holding the lock on `user`, and sign-ins wait with it; a transaction
that reads `session` and then `user` can deadlock with it, in which case the
migration is the one that fails. Close manual `psql` sessions first.

If the migration fails part-way (a reserved address registered between the
count and the migration, a deadlock, a hand-run `prisma migrate deploy` without
the count), nothing was applied: `to_regclass('public.reviewer_account')` is
still null and the previous image keeps serving. Prisma prints only
`current transaction is aborted, commands ignored until end of transaction block`
and leaves a history row with no `finished_at` and empty logs. Every later
deploy then stops with
`Production has unresolved failed migrations: 20261111_0001_reviewer_accounts`.
To recover, resolve the cause, remove the failed attempt's row and redeploy:

```sql
DELETE FROM "_prisma_migrations"
  WHERE migration_name = '20261111_0001_reviewer_accounts' AND finished_at IS NULL;
```

`prisma migrate resolve --rolled-back 20261111_0001_reviewer_accounts` also
lets the deploy script continue, and the retry then succeeds, but it is not
enough on its own: the rolled-back row still has no `finished_at`, and the new
image's readiness check refuses any unfinished row of a migration it requires
(`packages/db/src/schema-contract.ts` answers `migration-unfinished`, so
`/health` stays 503) until that row is deleted with the statement above. Never
use `--applied`.

Rollback after this migration is the previous image, redeployed by hand; it
does not read the added columns or the new table, and the new triggers do
nothing for ordinary users. `gh run rerun <last good run>`, which the header of
`deploy-api.yml` names, does not work here: an older checkout stops at the
migration step with "Production contains migration history absent from this
checkout", because `_prisma_migrations` already records this migration.

The schema can be reverted as well, together with a code revert that removes
the migration directory, its two checksum pins and the 25-column expectation in
`scripts/native-delegation-schema-guards.ts`. Run the SQL below only after the
previous image is the one serving: an image built from this change reads
`user."reviewerHoldAt"` and `session."reviewerEpoch"`, so while it serves, every
`user` and `session` read fails with `P2022` once those columns are dropped.

```sql
BEGIN;
DELETE FROM ethereum_keys WHERE "userId" IN (SELECT "userId" FROM reviewer_account WHERE "userId" IS NOT NULL);
DELETE FROM "user" WHERE id IN (SELECT "userId" FROM reviewer_account WHERE "userId" IS NOT NULL);
DROP TRIGGER IF EXISTS session_reviewer_epoch ON session;
DROP TRIGGER IF EXISTS consent_reviewer_epoch ON oauth_consent;
DROP TRIGGER IF EXISTS native_grant_reviewer_epoch ON tinycloud_native_grant;
DROP TRIGGER IF EXISTS access_token_reviewer_epoch ON oauth_access_token;
DROP TRIGGER IF EXISTS refresh_token_reviewer_epoch ON oauth_refresh_token;
DROP FUNCTION IF EXISTS check_reviewer_epoch();
DROP FUNCTION IF EXISTS check_reviewer_token();
DROP TABLE IF EXISTS reviewer_account;
ALTER TABLE tinycloud_native_grant DROP COLUMN IF EXISTS "reviewerEpoch";
ALTER TABLE oauth_consent DROP COLUMN IF EXISTS "reviewerEpoch";
ALTER TABLE session DROP COLUMN IF EXISTS "reviewerEpoch";
ALTER TABLE "user" DROP COLUMN IF EXISTS "reviewerHoldAt";
DELETE FROM "_prisma_migrations" WHERE migration_name = '20261111_0001_reviewer_accounts';
COMMIT;
```

**The migration file is frozen once deployed.** The column
`reviewer_account."codeDigest"` (restart survival, below) is part of
`20261111_0001_reviewer_accounts` itself, not a later migration. After the
first production deploy, the migration file and its checksum in both
registries (`scripts/deploy-production-migrations.ts` and
`packages/db/src/schema-contract.ts`) must never be reverted or edited. A tree
with another checksum stops every API deploy with
`Stored migration checksum differs from the reviewed 20261111_0001_reviewer_accounts`,
and its image reports `migration-checksum-mismatch`. In particular, do not
`git revert` the commit that added the column.

**Order of operations.** Every admin call below is
`https://api.openkey.so/api/admin/review-accounts/...` with
`Authorization: Bearer $ADMIN_API_KEY` and a JSON body. `<store>` is `openai`
or `google`.

1. Deploy the API and publish the web. Merging to `main` doesn't publish the
   web. Cloudflare Pages production deployments are turned off, and the
   release coordinator publishes the web by retrying the skipped production
   deployment in Cloudflare Pages.
   The API is deployed with `deploy-api.yml`. The review-code step cannot work
   until both are live: the old web caps the code box at six characters, and
   the old API refuses the sign-in.
2. Provision: `POST /<store>/provision` with
   `{"clientId": "<client id>", "nodeHost": "https://tee.node.tinycloud.xyz"}`.
   `clientId` is the OAuth client id of the **published plugin's connection**:
   the client ChatGPT registered when the published connector was connected,
   which reviewers reuse. It must be enabled, hold `tinycloud:mcp` and have
   exactly one redirect URI. `nodeHost` must be, character for character, the
   node address the hosted MCP puts in its approval links (its `TC_HOST`,
   `https://tee.node.tinycloud.xyz` in the production MCP deployment).
   `https://node.tinycloud.xyz` is the same node, but an approval that names
   a different address than the one provisioned is refused. Provisioning
   creates the held account and its sealed key, hosts its `applications` and
   `account` spaces on the node and writes the fixtures (apps `todos` and
   `workouts`). Add `"reset": true` to replace an existing account; that
   deletes the old synthetic user, and the new one needs steps 3 to 6 again.
   Every failure answers `400 Reviewer provisioning did not complete`. A
   provision that fails after its database step, for example because the node
   could not be reached, leaves an account that is bound but not seeded; the
   retry then needs `"reset": true`, and without it fails with the same 400.
3. Learn the MCP session DID. The hosted MCP keeps one session key per signed-in
   account, and it exists only after that account first reaches the MCP. Install
   a temporary code (step 5), connect the connector as the review account and
   ask it to connect to TinyCloud. Open the approval link it returns: it lands
   on `openkey.so/delegate?did=…&host=…`. Copy the `did` value
   (`did:key:z…`) and check that `host` equals the provisioned `nodeHost`. The
   page itself shows an error at this point, because approvals are refused
   until the audience is pinned.
4. Pin the audience: `PUT /<store>/audience` with `{"sessionDid": "did:key:z…"}`.
   This ends every session of the account and removes the installed code.
5. Install the code: `PUT /<store>/code` with `{"code": "<review code>"}`. The
   code is exactly 43 base64url characters encoding 32 random bytes. Generate
   it randomly, exactly like this: `openssl rand -base64 32 | tr '+/' '-_' | tr -d '='`.
   The server checks only the format, so the code is as strong as the way it
   was generated. Only its SHA-256 digest is kept. The code has no expiry: it
   stays valid, across API restarts too, until it is revoked or replaced.
   OpenAI asks that the test account stay available for later reviews, so
   leave it installed, and revoke it when the listing is withdrawn or the code
   may have leaked.
6. Verify as a reviewer would: connect from the store's client, sign in with
   the review account, approve the connection and one app, and read a seeded
   record. Then mark it ready: `PUT /<store>/ready` with
   `{"seededReadVerified": true}`. `GET /` lists each account's `set`, `ready`
   and `held` state.

**Revoking and replacing the code.** `DELETE /<store>/code` revokes it;
`PUT /<store>/code` with a new code replaces it (rotation). Either one ends
every session, consent and refresh token of the account at once and makes
OpenKey's token check, which the hosted MCP uses, report its access tokens
inactive, so the connector stops working for the account. Neither recalls an
approval that was already signed: the node honours each one until it expires,
at most one hour after it was signed. Both also clear `ready`, so after a
rotation repeat step 6 with the new code before handing it to the store; the
pinned audience stays. Only a `200` from `DELETE /<store>/code` or
`PUT /<store>/code` means the change took effect. Treat any other answer as not
done and repeat the request until it returns `200`; until then the previous
code, if there was one, still works. `GET /` shows the current state.

**What a reviewer types.** In the sign-in window the connector opens, choose
"Use a review code" (or type the review account into the email field), then
enter the review account, for example `openai-review@tinycloud.xyz`, and the
43-character review code. No email, SMS or second factor is involved.

**Limits to put in the review notes.**

- Sign-in works only from the connector's own OAuth window (the one the
  store's client opens on Connect). The plain OpenKey sign-in page shows no
  review-code option and refuses the review account, and an approval link opened
  in a browser that is not signed in cannot sign in either. Open approval links
  in the browser that completed the connector sign-in.
- The sign-in session and its tokens end one hour after sign-in. After that the
  reviewer connects again from the store's client and signs in again.
- Each approval lasts one hour from the moment it is approved, not from
  sign-in. An approval given late in a session therefore stays valid on the
  node until up to about two hours after sign-in, although the connector can
  use it only while it holds a live token.
- Review cases use the apps `todos` and `workouts`, which are seeded. `workouts`
  holds two records, 20 and 30 minutes at 09:00 Europe/London on 2026-10-18 and
  2026-10-19, so "total my workout minutes for October 18–19, 2026" is 50. The
  account may also create any other personal app in its own space; the catalog
  apps `healthlog` and `recipes` and every other space stay refused.

**Restarts.** The SHA-256 digest of the installed code is stored with the
account (`reviewer_account.codeDigest`), never the code. On every API start
(deploy, restart, crash) an account that has a digest and is neither held nor
locked gets its code back: the reviewer's code keeps working and a live
session continues until its own one-hour limit. Revoking the code, pinning a
new audience, resetting the account and any hold clear the digest, so none of
those is undone by a restart; an account without a digest is held on start as
before. If the start-up step itself fails, the API still starts and logs
`reviewer_boot_failed`; review accounts are refused until the next successful
start or until the code is installed again. Start-up waits at most about two
seconds for a lock on a review-account row (an open `psql` transaction, another
process in the middle of an admin call) before it fails this way. Alert on
`reviewer_boot_failed`: nothing else signals that review accounts are refused
after a start.

Turning restart survival off later is a code-only change: make
`initializeReviewers` hold every account on start again, as it does today for
an account without a digest. The `codeDigest` column stays in place, unused;
see "The migration file is frozen once deployed" above.

Logs: `reviewer_admin` (`installed`, `unset`, `boot_restored`, `boot_hold`,
`reset`, `audience_pinned`, `ready`) and `reviewer_sign_in` (`success`,
`failed`) carry the store name only.

#### Trigger Conditions

The release coordinator manually dispatches **Actions > Deploy API to Phala Cloud >
Run workflow** from `main` (`gh workflow run deploy-api.yml --ref main`).
The `production-api` concurrency group serializes runs; non-`main` refs are refused.
Run `gh workflow run deploy-api.yml --ref main -f preflight_only=true` first.
This uses the same production environment and concurrency guard but performs
only provider reads and a read-only database transaction. Its output records
the complete app CVM inventory (`vm_uuid`, `instance_id`, OS state, pre-launch
script version/sha256 match), immutable rollback image(s), changed environment
key names, public audience expressions, and reviewed pending migrations. No
encrypted environment values or user records are printed. All active CVMs under
the pinned `PHALA_APP_ID` must be running and stable before inspection or
deployment proceeds.
Resolve unexpected live configuration differences before the deploy; do not
overwrite operator changes. Re-run this inspection after rollout to confirm
the image and migration state and check `unclassified_passkeys`. A zero count
means the passkey deploy-window backfill above is unnecessary.

For a combined web/API prepared-handoff release, merging to `main` can publish
the Pages `/delegate` page before the manual API deployment. The v2 page first
checks the authenticated, non-cached `/api/delegate/handoffs/available` route;
against an older API, it displays "not available yet" without submitting a
claim or using v1 signing. The existing v1 flow is unaffected. Immediately
dispatch `deploy-api.yml` after the merge: its migration step runs
`bun run db:migrate:deploy:production` before deploying the Phala CVM. Confirm
`/health` is ready and verify the v2 claim flow before relying on v2 sign-in.
To require API-before-web with this main-only workflow, split the API/database
and web changes into separate merges.

#### Image digest, provenance and the published compose (TC-3837)

The deploy writes the API image into `docker-compose.prod.yml` by the digest
the push returned (`skgbafa/openkey-api@sha256:…`), never by tag, and
`scripts/compose-image-digests.ts` stops the deploy, before migrations, if any
service image is a tag or a variable. The measured `compose_hash` therefore
names the exact image that was scanned. The push carries a GitHub build
provenance attestation:

```bash
gh attestation verify oci://docker.io/skgbafa/openkey-api@sha256:<digest> --repo TinyCloudLabs/openkey
```

When a deploy run that reached the CVM completes, its own workflow,
`publish-api-compose.yml`, takes the image from the run's `api-deploy-record`
artifact and reads the CVM's attestation from Phala. It requires that the
`compose-hash` event, Phala's `compose_hash` and sha256 of the measured
app-compose agree and that the api service runs that image, then uploads that
app-compose as `app-compose.<compose_hash>.json` to the release
`openkey-api-<commit>`. `sha256sum` of the asset equals the `compose_hash` in
the attestation. A failure fails the publish run, not the deploy run, so the
Share sender smoke and the next deploy's smoke gate are unaffected.

#### OS image and pre-launch script (TC-962)

The workflow uses `phala@1.3.1`, pins `PHALA_APP_ID` (`b7d6e87778f73904a8f5fd26e4d0f1d1310234be`),
discovers every active CVM via `/apps/${PHALA_APP_ID}/cvms`, and targets each CVM
sequentially by its `vm_uuid`. It pins the dstack OS in `PHALA_OS_IMAGE` /
`PHALA_OS_IMAGE_HASH` (`dstack-0.6.6`) and stops before any change unless every
active CVM runs it. Phala moves a CVM forward only: once on 0.6.x it can't
return to 0.5.x.

While `PHALA_OS_SWITCH_FROM` is set, a CVM on exactly that image (`dstack-0.5.15`)
is accepted too. In the rolling deploy loop, `phala deploy --cvm-id <vm_uuid>`
updates that CVM first with `--image` omitted (so `phala@1.3.1` applies the new
compose and 0.6-safe pre-launch script on 0.5.15 without starting an OS swap
before the script lands), and then `PATCH /cvms/<vm_uuid>/os-image` moves that
CVM to `dstack-0.6.6` and waits up to 20 minutes until it is running on the
pinned OS. On steady-state CVMs already running `PHALA_OS_IMAGE`, a bounded
post-deploy retry loop on `phala cvms get` confirms the CVM is running with
`in_progress == false` and valid gateway/instance metadata. After each CVM
updates, `scripts/probe-cvm-health.ts` verifies that specific CVM directly over
TLS passthrough (`https://<instance_id>-443s.<gateway_domain>/health`, validating
the `api.openkey.so` certificate and requiring HTTP `200`, `status: "ok"`,
`tee_mode: "production"`, and `commit == $GITHUB_SHA`), and shared
`https://api.openkey.so/health` is checked before advancing to the next CVM, so
an unhealthy updated CVM stops the rollout even when peer CVMs keep answering on
shared ingress. The post-deploy OS check, ingress health check, and TC-1012
gateway port probes verify every active CVM and gateway on the new OS. Remove
`PHALA_OS_SWITCH_FROM` once every CVM runs the pin.

Every deploy sends `ops/phala-prelaunch/prelaunch.sh`, Phala's official
pre-launch script, with `--pre-launch-script`. dstack 0.6 runs it under
`set -euo pipefail` with a read-only root filesystem, which older copies of the
script fail on. The deploy checks its sha256 against
`ops/phala-prelaunch/prelaunch.sh.sha256` first (see
`ops/phala-prelaunch/README.md`). The script is part of the measured
app-compose, so the first deploy with it changes the `compose_hash`.

The app id, the v0 `GetKey` keys that seal every wallet and Nostr key, and the
data disk carry over to 0.6 unchanged; `@phala/dstack-sdk` stays at `0.5.7`
(see `docs/tee-overview.md`). After the move, rolling back the API image means
re-running a deploy from this change onward: older runs pin 0.5.15 and stop at
the OS check.

#### Release order when web and API ship together

When one release changes both the web and the API, release them as a pair, in
this order: the web first, then the API. The web is built ahead from the exact
commit, and the rollback is recorded before anything changes. Each step below
has a check, and each check has a stop point.

Record first, before anything changes:

- The `main` commit SHA being released.
- The web now serving production: the Pages deployment, and the
  `_app/version.json` value and entry file name that `https://openkey.so`
  serves.
- The API image now serving production, by digest: the `rollback_image` in the
  output of `gh workflow run deploy-api.yml --ref main -f preflight_only=true`.

Order:

1. Prebuild the web from that exact commit. Record its Pages deployment and
   the `_app/version.json` value its preview serves. Stop if it wasn't built
   from the recorded commit.
2. Run the preflight and read it. Stop and resolve any unexpected difference
   in the live configuration, the environment key names or the pending
   migrations first. Record the pending migrations from the preflight. Then
   record whether the recorded API image can be a rollback target. Additive
   migrations aren't enough on their own: a new trigger that fires for every
   row or a stricter schema guard can stop the old image, and an image that
   checks the schema shape at startup fails that check once the migrations
   have run. Image rollback is allowed only with proof that the old API image
   starts and passes its startup guards on the post-migration schema;
   otherwise fix forward. Write the answer in the record before deploying
   anything.
3. Have the rollback ready: the recorded Pages deployment and the recorded API
   image digest, with the commands to use them.
4. Promote the prebuilt web to production.
5. Check the new web with the previous API still serving: `_app/version.json`
   and the entry file name served by `https://openkey.so` match the prebuilt
   deployment, `/delegate` loads, and a sign-in through the encryption
   network completes. If a check fails, promote the recorded Pages deployment
   back. The API hasn't changed, so nothing else changes.
6. Deploy the API: `gh workflow run deploy-api.yml --ref main`.
7. Check again with both new: `/health` reports the released commit and is
   ready, the preflight shows the new image and migration state, `/delegate`
   loads, and a sign-in through the encryption network completes. If a check
   fails, run the rollback below.

Step 5 checks the new web with the previous API, and an API rollback returns
to that pairing. The new API with the previous web isn't a checked pairing,
because the new API needs what the new web sends. That's why the web goes
first.

Don't relax a refusal the API makes, or skip a check, to shorten the time
between steps, in the deploy or in the rollback.

Rollback after the API deploy: the API first, then the web if needed. If step
2 recorded that image rollback is allowed, redeploy the recorded API image and
confirm `/health`. Then, if the previous web is wanted, promote the recorded
Pages deployment and check `_app/version.json`. If image rollback isn't
allowed, fix forward. Don't roll the web back alone while the new API is
serving.

### Manual Deploy

1. Build the Docker image:
   ```bash
   docker build -t skgbafa/openkey-api:v1.0.x .
   docker push skgbafa/openkey-api:v1.0.x
   ```
   The API image includes the built `@openkey/capability-review` workspace
   package in its runtime stage. Details: TC-2005

2. Deploy and verify pending migrations from a trusted operator machine:
   ```bash
   bun run db:migrate:prod
   ```

3. Update `docker-compose.prod.yml` with the image digest the push printed
   (`skgbafa/openkey-api@sha256:…`), not the tag, and check it with
   `bun scripts/compose-image-digests.ts docker-compose.prod.yml`

4. Deploy via Phala CLI:
   ```bash
   phala deploy -c docker-compose.prod.yml -n openkey-api --pre-launch-script ops/phala-prelaunch/prelaunch.sh --no-public-logs --no-public-sysinfo
   ```

5. Verify TEE attestation is working, with a signed-in session for a managed key you own:
   ```bash
   curl -H "Cookie: $OPENKEY_SESSION_COOKIE" \
     https://api.openkey.so/api/keys/YOUR_KEY_ID/quote
   # Should return 200 with "quote", "eventLog", "binding", "bindingSha256" and "inTee": true.
   # 503 {"error":"quote_unavailable"} means the TEE could not produce a quote.
   ```

6. Verify internal metrics are available to trusted callers:
   ```bash
   curl -H "Authorization: Bearer $INTERNAL_METRICS_TOKEN" \
     https://api.openkey.so/api/internal/metrics
   # Should return account and key totals plus 24h deltas.
   ```

## Web Deployment (Cloudflare Pages)

The SvelteKit frontend deploys to Cloudflare Pages using the `@sveltejs/adapter-cloudflare` adapter.

### Prerequisites

- Cloudflare account
- Wrangler CLI or Cloudflare dashboard access

### Deploy

1. Connect your repository to Cloudflare Pages

2. Configure build settings:
   - Build command: `bun run build --filter @openkey/web` (ends with `bun run audit:web`, the
     artifact audit; a finding fails the build. See `docs/security/required-checks.md`.)
   - Build output: `apps/web/.svelte-kit/cloudflare`
   - Root directory: `/`

3. Set environment variables:
   - `VITE_API_URL`: URL of your deployed API (e.g., `https://api.openkey.so`)
   - For a production upload, build with `VITE_API_URL=https://api.openkey.so` and run `bun run audit:web:prod` before uploading.
   - `VITE_CONSOLE_ORIGIN=https://console.openkey.so`
   - Optional, for deployments outside production (staging MCP, extra
     TinyCloud nodes): `VITE_DELEGATE_CALLBACK_URLS` (comma-separated app
     callback endpoints such as `https://mcp.staging.example/connect/callback`)
     and `VITE_DELEGATE_NODE_ORIGINS` (comma-separated HTTPS node origins).
     Production needs neither for the first-party MCP services: the exact
     `/connect/callback`, `/chatgpt/connect/callback`, `/claude/connect/callback`,
     `/grok/connect/callback` and `/muse/connect/callback` endpoints on
     `https://mcp.tinycloud.xyz` and the `node`/`tee.node.tinycloud.xyz` nodes
     are built in. Each restricted address needs both this web registration
     and the API audience update deployed, and the connector's token-status
     client registered for it (`docs/resource-server-token-status.md`); none of
     these establishes an assistant's acceptance. See
     `docs/share-device-authorization.md` ("Ordinary `/delegate` links").
   - Optional: `VITE_OPENKEY_NETWORK_DECRYPT_CAP=enabled`, set together with
     the API's `OPENKEY_NETWORK_DECRYPT_CAP`. The popup, frame and command-line
     approval screens then stop a whole network's decrypt at 7 days, as the API
     does. The API's flag is the one that holds the grant.

4. Production Git auto-deploys are disabled for the `openkey` Pages project.
   From a clean checkout at the release commit, set `CLOUDFLARE_API_TOKEN`
   and `CLOUDFLARE_ACCOUNT_ID`, then use the direct-upload script:

   ```bash
   scripts/release/openkey-web-direct-upload.sh <commit-sha> preview
   # QA-probe the preview deployment, then record its Cloudflare deployment ID.
   scripts/release/openkey-web-direct-upload.sh <commit-sha> production --preview-verified <preview-deployment-id>
   ```

   The script requires the project's expected build command, passes only its
   readable `VITE_*` variables into a clean build environment, runs
   `bun install --frozen-lockfile` and the fixed web build, checks the API host
   in the artifact, runs `bun run audit:web:prod`, and only then uploads.
   Install, build and audit use a temporary home removed on exit; API requests
   send the Cloudflare token through curl's stdin header rather than argv.
   Preview checks `/auth/register` and `/auth/login` for HTTP 200. Production prints the
   previous canonical deployment ID before upload; roll back with
   `POST /accounts/<account-id>/pages/projects/openkey/deployments/<id>/rollback`.
   If Pages Git builds are re-enabled, append `&& bun run audit:web:prod`
   to the project's build command too.

Attach both `openkey.so` and `console.openkey.so` custom domains to this Pages
deployment. The console hostname only serves the `/console` route tree, while
account-host console URLs redirect permanently to the console hostname.

## DNS Configuration

| Domain | Points To |
|--------|-----------|
| `openkey.so` | Cloudflare Pages (account web) |
| `console.openkey.so` | Cloudflare Pages (same web deployment; `/console` routes only) |
| `api.openkey.so` | Phala dstack (API) |
| `auth.openkey.so` | CNAME to `openkey.so` (for WebAuthn RP ID) |

## Verifying TEE Security

After deployment, verify the API is running in a real TEE. The quote route
needs a signed-in session for a managed key you own; send a fresh nonce:

```bash
curl -H "Cookie: $OPENKEY_SESSION_COOKIE" \
  "https://api.openkey.so/api/keys/YOUR_KEY_ID/quote?nonce=$(openssl rand -hex 32)"
```

A 200 response has `quote` (hex TDX quote), `eventLog`, `binding`,
`bindingSha256`, `address` and `"inTee": true`. The API only checks that the
binding is present in the quote; you must verify the quote. Follow all eight
steps in `docs/tee-overview.md` ("Attestation Endpoint"): quote signature and
TCB status, TDATTRIBUTES with the debug bit clear, OS image measurements,
RTMR3 replay (hash of the full app-compose manifest, app id, key provider),
REPORTDATA read from the verified quote, and the binding's type, version,
nonce and address.
