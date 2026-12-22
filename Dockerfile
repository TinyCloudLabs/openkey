# OpenKey API Dockerfile
FROM oven/bun:1.3.14-alpine@sha256:5acc90a93e91ff07bf72aa90a7c9f0fa189765aec90b47bdbf2152d2196383c0 AS base
WORKDIR /app
# Take the latest Alpine patch releases of these base packages without shifting the others.
RUN apk upgrade --no-cache libcrypto3 libssl3 busybox busybox-binsh ssl_client musl musl-utils zlib

# Install dependencies
FROM base AS deps
# Install build tools for native modules (better-sqlite3)
RUN apk add --no-cache python3 make g++
COPY package.json bun.lock ./
COPY apps/api/package.json ./apps/api/
COPY packages/tee/package.json ./packages/tee/
COPY packages/db/package.json ./packages/db/
COPY packages/capability-review/package.json ./packages/capability-review/
COPY packages/delegation-code-fields/package.json ./packages/delegation-code-fields/
COPY packages/db/prisma ./packages/db/prisma
COPY scripts/generate-prisma.ts ./scripts/generate-prisma.ts
COPY packages/types/package.json ./packages/types/
# prisma.config.ts (root + packages/db) supplies datasource.url from
# DATABASE_URL for `prisma migrate deploy` — omitting them makes the
# `deps` target unusable for `bun run db:migrate:apply` (openkey-migrate
# in docker-compose.openkey.yml), which needs only this stage.
COPY prisma.config.ts ./
COPY packages/db/prisma.config.ts ./packages/db/
# A frozen install checks bun.lock against every workspace manifest, so the other workspaces'
# package.json files come along too; the filter installs only the root and the API's packages.
COPY apps/web/package.json ./apps/web/
COPY packages/cli/package.json ./packages/cli/
COPY packages/core/package.json ./packages/core/
COPY packages/sdk/package.json ./packages/sdk/
COPY packages/sdk-capacitor/package.json ./packages/sdk-capacitor/
COPY packages/sdk-react-native/package.json ./packages/sdk-react-native/
RUN bun install --frozen-lockfile --ignore-scripts --filter ./ --filter @openkey/api
# Generate Prisma client (skipped by --ignore-scripts)
RUN bun run scripts/generate-prisma.ts

# Build packages
FROM deps AS builder
COPY . .
# Keep the runtime fingerprint synchronized with committed migration files.
RUN bun test packages/db/src/schema-contract.test.ts
# Prisma's schema engine occasionally panics on a schema it has just parsed
# ("panicked at psl/parser-database/..."). Retry that panic only, up to 3
# attempts; any other failure, including a real schema error, fails at once.
RUN attempt=1; \
    while :; do \
      if bun run build --filter @openkey/db >/tmp/db-build.log 2>&1; then cat /tmp/db-build.log; break; fi; \
      echo "db build attempt $attempt of 3 failed:"; cat /tmp/db-build.log; \
      if ! grep -q -E 'psl/parser-database|panicked at' /tmp/db-build.log; then echo "not the prisma panic; not retrying"; exit 1; fi; \
      if [ "$attempt" -ge 3 ]; then echo "prisma panic on all 3 attempts"; exit 1; fi; \
      attempt=$((attempt + 1)); \
    done; \
    rm -f /tmp/db-build.log
RUN bun run build --filter @openkey/tee
RUN bun run build --filter @openkey/capability-review
RUN bun run build --filter @openkey/api
# Keep only the packages the API can load: build tools, the Prisma CLI and the web framework stay out of
# the runtime image. Nothing after this line in this stage can build.
RUN bun scripts/prune-runtime-modules.ts
# The runtime image ships this stage's node_modules and packages/tee/dist.
# Refuse to build it if sealed-key derivation would change (TC-964).
RUN OPENKEY_KAT_REQUIRE_DIST=1 bun test packages/tee/tests/dstack-key-derivation.kat.test.ts
# The install can place a workspace's own copy of a package in that workspace's node_modules (it does for
# packages/tee). Make sure each shipped workspace has the directory so the runner can always copy it.
RUN mkdir -p apps/api/node_modules packages/tee/node_modules packages/db/node_modules \
    packages/capability-review/node_modules packages/delegation-code-fields/node_modules

# Production image
FROM base AS runner
ENV NODE_ENV=production
ENV TEE_MODE=production

# Copy source files - no bundling to preserve AsyncLocalStorage
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/apps/api/src ./apps/api/src
COPY --from=builder /app/apps/api/package.json ./apps/api/
COPY --from=builder /app/packages/tee/dist ./packages/tee/dist
COPY --from=builder /app/packages/tee/package.json ./packages/tee/
COPY --from=builder /app/packages/db/dist ./packages/db/dist
COPY --from=builder /app/packages/db/src/generated ./packages/db/src/generated
COPY --from=builder /app/packages/db/prisma ./packages/db/prisma
COPY --from=builder /app/packages/db/package.json ./packages/db/
COPY --from=builder /app/packages/capability-review/dist ./packages/capability-review/dist
COPY --from=builder /app/packages/capability-review/package.json ./packages/capability-review/
COPY --from=builder /app/packages/delegation-code-fields/src ./packages/delegation-code-fields/src
COPY --from=builder /app/packages/delegation-code-fields/package.json ./packages/delegation-code-fields/
COPY --from=builder /app/package.json ./
COPY --from=builder /app/apps/api/node_modules ./apps/api/node_modules
COPY --from=builder /app/packages/tee/node_modules ./packages/tee/node_modules
COPY --from=builder /app/packages/db/node_modules ./packages/db/node_modules
COPY --from=builder /app/packages/capability-review/node_modules ./packages/capability-review/node_modules
COPY --from=builder /app/packages/delegation-code-fields/node_modules ./packages/delegation-code-fields/node_modules
# Refuse to build an image that can't load: resolve the API's whole import graph and load the TEE
# package from this stage's own files.
RUN bun build apps/api/src/index.ts --target bun --outfile /tmp/api-resolve.js >/dev/null \
    && rm -f /tmp/api-resolve.js \
    && bun -e "await import('@openkey/tee'); await import('@openkey/db'); await import('@openkey/capability-review'); await import('@openkey/delegation-code-fields')"

# Commit the image was built from; reported by GET /health as `commit`.
ARG GIT_SHA=
ENV GIT_SHA=${GIT_SHA}

EXPOSE 3001

CMD ["bun", "run", "apps/api/src/index.ts"]
