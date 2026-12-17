import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import { defineConfig, type Plugin } from 'vite';

// Whether the API's terms-release.json in this tree has a release (src/lib/terms-release.ts). Read here and defined as
// a constant, so the app never loads a module from the API's folder (a path the browser specs route as API calls).
const termsRelease = JSON.parse(readFileSync(new URL('../api/src/terms-release.json', import.meta.url), 'utf8')) as { version: string | null };

// Chunking (perf round 5): the default split left /widget/connect with ~30 small chunks, one per sharing pattern.
// Two groups cut that count for a few KB: the Svelte and SvelteKit runtime in one chunk (every route loads it all),
// and small shared app modules that import nothing but each other and the runtime in one more. A module that runs
// code on load is left out, so the shared chunk never does anything on a route that does not import that module.
const RUNTIME_MODULE = /node_modules[\\/](svelte|esm-env|clsx|@sveltejs)[\\/]/;
const APP_MODULE = /[\\/]src[\\/]lib[\\/][^\\/]+\.ts$/;
const SMALL_MODULE_BYTES = 4096;
// A top-level line that is not a declaration, an import or export, a comment or a closing bracket.
const RUNS_ON_LOAD = /^(?!(?:import|export|const|let|var|function|async function|class|type|interface)\b|\/\/|\/\*|\*|[)}\]]|$)\S|^(?:export )?(?:const|let|var) [\w$]+ = [\w$.]+\(/m;
type ChunkModuleInfo = { code: string | null; importedIds: string[] } | null;
// SvelteKit marks its server build in a config hook, so this runs after it: the browser build only.
const browserChunkGroups: Plugin = {
  name: 'openkey:browser-chunk-groups',
  enforce: 'post',
  apply: 'build',
  config: (config) => (config.build?.ssr ? undefined : {
    build: {
      rolldownOptions: {
        output: {
          codeSplitting: {
            groups: [
              { name: 'runtime', priority: 2, test: RUNTIME_MODULE },
              {
                name: (id, ctx) => (isSmallLeaf(id, (moduleId) => ctx.getModuleInfo(moduleId)) ? 'shared' : null),
                priority: 1,
                minShareCount: 2,
              },
            ],
          },
        },
      },
    },
  }),
};

function isSmallLeaf(id: string, info: (id: string) => ChunkModuleInfo, visiting = new Set<string>()): boolean {
  if (visiting.has(id)) return true;
  visiting.add(id);
  const module = APP_MODULE.test(id) ? info(id) : null;
  return !!module?.code && module.code.length <= SMALL_MODULE_BYTES && !RUNS_ON_LOAD.test(module.code)
    && module.importedIds.every((dep) => RUNTIME_MODULE.test(dep) || isSmallLeaf(dep, info, visiting));
}

export default defineConfig({
  define: { __OPENKEY_TERMS_RELEASE__: JSON.stringify(termsRelease.version !== null) },
  plugins: [tailwindcss(), sveltekit(), browserChunkGroups],
  resolve: {
    alias: {
      '@openkey/capability-review': fileURLToPath(
        new URL('../../packages/capability-review/src/index.ts', import.meta.url),
      ),
      '@openkey/delegation-code-fields': fileURLToPath(
        new URL('../../packages/delegation-code-fields/src/index.ts', import.meta.url),
      ),
    },
  },
  server: {
    port: parseInt(process.env.WEB_PORT || '5173'),
    // `.localhost` enables portless (e.g. https://openkey.localhost) — see README.
    allowedHosts: ['openkey-web.ngrok.app', '.localhost'],
    proxy: {
      '/api': {
        target: process.env.API_URL || `http://localhost:${process.env.API_PORT || '3001'}`,
        changeOrigin: true,
      },
    },
  },
  optimizeDeps: {
    include: ['@better-auth/oauth-provider', '@better-auth/passkey', 'better-auth'],
  },
  ssr: {
    // Don't externalize better-auth packages in SSR - let Vite handle resolution
    noExternal: ['@better-auth/oauth-provider', '@better-auth/passkey', '@better-auth/core', 'better-auth'],
  },
});
