<script lang="ts">
  // Dev-only harness for the biometric screens (TC-4607). Guarded by `dev` like `/__parity_harness`, so it is
  // inert in production builds. Playwright seeds `window.__openkeyBiometricsHarness` before navigation (or uses
  // `?mode=` and `?scenario=`); Allow and Deny are recorded into that same object's `calls` array.
  import { onMount } from 'svelte';
  import { page } from '$app/stores';
  import { dev } from '$app/environment';
  import BiometricReleaseScreen from '$lib/components/biometrics/BiometricReleaseScreen.svelte';
  import BiometricPermissionView from '$lib/components/biometrics/BiometricPermissionView.svelte';
  import type { BiometricConsentCopy } from '$lib/biometrics-consent';
  import { biometricReviewFixture, type BiometricFixtureScenario } from './fixture';

  interface HarnessGlobals {
    mode?: 'release' | 'permission';
    scenario?: BiometricFixtureScenario;
    copy?: BiometricConsentCopy | null;
    signedIn?: boolean;
    requestedDurationMs?: number | null;
    maxDurationMs?: number | null;
    verified?: boolean;
    legalName?: string | null;
    calls: Array<{ name: string; args?: unknown }>;
  }

  let globals = $state<HarnessGlobals | null>(null);
  let raw: HarnessGlobals | null = null;

  onMount(() => {
    if (!dev) return;
    const params = $page.url.searchParams;
    const seeded = (window as unknown as { __openkeyBiometricsHarness?: HarnessGlobals }).__openkeyBiometricsHarness;
    raw = seeded ?? { calls: [] };
    if (!seeded) (window as unknown as { __openkeyBiometricsHarness: HarnessGlobals }).__openkeyBiometricsHarness = raw;
    globals = {
      ...raw,
      mode: raw.mode ?? (params.get('mode') === 'permission' ? 'permission' : 'release'),
      scenario: raw.scenario ?? ((params.get('scenario') as BiometricFixtureScenario | null) ?? 'match'),
      signedIn: raw.signedIn ?? params.get('signedIn') !== '0',
    };
  });

  function record(name: string, args?: unknown) {
    raw?.calls.push({ name, args });
  }
</script>

{#if !dev}
  <p>Biometrics harness is dev-only.</p>
{:else if !globals}
  <p>Waiting for harness globals...</p>
{:else if globals.mode === 'permission'}
  <div class="p-3" data-biometrics-harness="permission">
    <BiometricPermissionView
      reviewModel={biometricReviewFixture(globals.scenario ?? 'match')}
      requester={{ displayName: 'Listen', legalName: globals.legalName ?? null }}
      verifiedRequester={globals.verified ?? false}
      requestedDurationMs={globals.requestedDurationMs ?? null}
      maxDurationMs={globals.maxDurationMs ?? null}
      onallow={(choice) => record('allow', choice)}
      ondeny={() => record('deny')}
    />
  </div>
{:else}
  <div data-biometrics-harness="release">
    <BiometricReleaseScreen
      copy={globals.copy ?? null}
      signedIn={globals.signedIn ?? true}
      onaccepted={(result) => record('accepted', { id: result.record.id })}
      onskip={() => record('skip')}
    />
  </div>
{/if}
