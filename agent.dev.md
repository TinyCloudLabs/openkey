# Agent Development Notes

This document gives coding agents enough local context to work in OpenKey without guessing about
repo boundaries, test expectations, deployment assumptions, or cross-repo integration impact.

## Project Context

`TinyCloudLabs/openkey` is an OAuth-compatible identity provider for Ethereum keys secured by TEE.
Users authenticate with passkeys or social/email flows, and OpenKey signs messages with keys that
are generated and sealed inside the TEE path.

Important areas:

- `apps/api`: Hono API server.
- `apps/web`: SvelteKit web app.
- `packages/db`: Prisma schema and database client.
- `packages/sdk`: `@openkey/sdk` for app developers.
- `packages/tee`: TEE abstraction and dstack integration.
- `packages/types`: shared TypeScript types.
- `docs`: deployment, OAuth, and TEE documentation.

Auth, key custody, OAuth, WebAuthn, and TEE behavior are security-sensitive. Treat these as
production protocol concerns, not demo flows.

## Related Repositories

- `TinyCloudLabs/tinycloud-node`
  - Local path in the tinycloud-dev workspace: `repositories/tinycloud-node`.
  - Related through TinyCloud identity, DID, signing, and protocol integration behavior.
  - Check TinyCloud Node when OpenKey changes affect TinyCloud auth, SIWE, passkeys, sessions, or
    client-facing identity behavior.
- `TinyCloudLabs/js-sdk`
  - Local path in the tinycloud-dev workspace: `repositories/js-sdk`.
  - Contains TinyCloud SDK packages and OpenKey example apps.
  - Check the SDK when OpenKey changes affect app integration, OAuth client behavior, or examples.

## Build And Testing

Install dependencies with Bun from the repo root:

```bash
bun install
```

Common checks:

```bash
bun run build
bun run lint
bun run typecheck
```

Local development:

```bash
bun db:push
bun dev
```

Local development uses PGlite by default. Use Postgres only when production-parity database behavior
matters:

```bash
bun docker:up
DATABASE_URL=postgresql://openkey:openkey@localhost:5432/openkey bun db:push
```

For WebAuthn flows from non-localhost origins, use the portless setup documented in `README.md`:

```bash
bun dev:portless
```

## Debugging

- Check `.env.example` and `.env.portless.example` before inventing new env names.
- Keep PGlite, Postgres, API, web, and browser logs separate so failures can be tied to one layer.
- Confirm `TEE_MODE` before debugging signing or sealing behavior.
- For production-like TEE work, verify the Phala/dstack path instead of relying only on development
  mocks.
- For OAuth bugs, capture the authorize, token, userinfo, and revoke paths independently.
- For WebAuthn bugs, verify the origin, RP ID, HTTPS/localhost requirements, and passkey state.
- Never print or commit production secrets, OAuth credentials, private keys, deploy keys, or
  `.env.prod` values.

## Additional Context

- Keep changes narrow and security-focused.
- Public auth or SDK behavior needs compatibility thinking: docs, SDK examples, OAuth clients, and
  TinyCloud integration should move together.
- Database schema changes should include Prisma migration or push guidance and production impact.
- Deployment changes should explicitly call out whether they affect Phala API deployment,
  Cloudflare Pages web deployment, or local-only development.
- Classify stable API changes accurately: `major` for incompatible behavior with migration notes, `minor` for compatible features, and `patch` for fixes. A major changeset can be prepared before release approval. Actual major version bumps and publishing still require maintainer sign-off; agents never manufacture approval markers. The PR guard uses `prepare-pr`; release checks stay enforced.
- When agent-facing context changes, update this document's additional notes and append a concise
  entry to `agent.changelog.md` so future agents can see what changed and why.
- PR descriptions should list security implications, env changes, deployment impact, tests run, and
  cross-repo dependencies.
- MCP registrations that omit `scope` must allow `tinycloud:mcp` at authorization time.
  Keep explicit narrower allowlists and all privileged signing/delegation restrictions intact.
  Existing clients are not broadened automatically; affected connectors must re-register.
  The API suite exercises registration, consent, PKCE exchange and refresh in an isolated
  real-provider subprocess (`oauth-mcp-registration.test.ts`).
- The public ChatGPT candidate uses the distinct OAuth resource
  `https://mcp.tinycloud.xyz/chatgpt/mcp` and exact web delegation callback
  `https://mcp.tinycloud.xyz/chatgpt/connect/callback`. Preserve the broad
  `/mcp` resource and `/connect/callback`; register no origin-wide wildcard.
  API and web deployment are both needed. This does not change sign-in methods
  or remove consent. Default-branch merges and deployment require explicit
  owner approval; no auto-merge or deployment bypass.
- The Claude, Grok and Muse directory listings each use their own restricted
  resource, `https://mcp.tinycloud.xyz/{claude,grok,muse}/mcp`, with the exact
  callback `https://mcp.tinycloud.xyz/{claude,grok,muse}/connect/callback`. They
  follow the ChatGPT rules above: exact entries only, API and web deployment both
  needed. The connector's token-status client must also be registered for the
  new resources (`docs/resource-server-token-status.md`).
- Never bump `@phala/dstack-sdk` or change `createProductionClient` in `packages/tee` without
  reading `docs/tee-overview.md` "Frozen key derivation". The SDK is pinned exactly; in SDK 0.6
  `DstackClient` derives different keys, which would make every sealed key unrecoverable. The
  known-answer test `packages/tee/tests/dstack-key-derivation.kat.test.ts` must pass unchanged
  (TC-964).
- Hosted app-review accounts use administrator-managed bindings and the normal OAuth consent
  flow (TC-2775). Review operations include explicit provisioning, credential installation,
  audience pinning and status. Apple integration is tracked separately under TC-2780.
  Operator steps are in `docs/deployment.md` under "Hosted app-review accounts".
- A migration's SHA-256 is pinned in two registries that must agree with the file:
  `scripts/deploy-production-migrations.ts` and `packages/db/src/schema-contract.ts`. A migration
  that adds a column to a table counted by `scripts/native-delegation-schema-guards.ts` must
  update that count too, or the production deploy fails after applying it. A migration that can
  raise on existing data gets a count-only preflight in the deploy script (TC-2775).
- Once a migration has been applied to production, its file and both checksum pins are
  frozen: never edit or revert them, even when reverting the feature that added a column
  to it. Back a feature out in code and leave the column unused. `codeDigest` in
  `20261111_0001_reviewer_accounts` is such a column (TC-2775).
- Share sender smoke follows the completed production Pages check, not a merge.
  Its publication gate uses the newest completed non-cancelled attempt for the
  exact SHA; unpublished web skips smoke, real deployment/smoke failures stay red.
  The successful API-deploy and manual smoke paths remain available (TC-3683).
- The API reaches an owner-typed node (account setup on the owner's own node, TC-4436) only
  through `apps/api/src/services/own-node-egress.ts`: `https://` DNS names on port 443, one
  pinned public address per lookup, no redirects, capped bodies and timeouts, and a per-user
  attempt limit. Never `fetch` a user-supplied URL directly. Every refusal to the owner reads
  the same (`OWN_NODE_REFUSAL`, at least one second); keep the reason out of the answer.
- A voiceprint is sealed under its own named key (`biometrics-voiceprint-key.ts`, TC-4655) at `BIOMETRICS_VOICEPRINT_TEMPLATE_PATH`;
  `template_stored` rows then carry `storageOutcome: 'own_key'`. `BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH` holds earlier ones:
  never read, only deleted. Use `hasUsableTemplate` to decide what can be matched, `hasStoredTemplate` for what must be deleted. A
  delete destroys the key first and is recorded only once the node confirms key and entry. A recording appends `template_stored`
  twice: `write_started` before the node is written to, `own_key` once that write is confirmed. While one is running
  (`templateWriteRunning`) no purge is recorded and no other recording starts. An API build from before this knows only the former
  path and not the new key: do not go back to one once a voiceprint has been recorded, whatever `BIOMETRICS_ENABLED` says. Go back to
  a build that has this, with the flag off. On a real node:
  `OPENKEY_TEST_TINYCLOUD_NODE_BINARY=… bun test apps/api/src/__tests__/biometrics-voiceprint-key.real-node.test.ts`.
