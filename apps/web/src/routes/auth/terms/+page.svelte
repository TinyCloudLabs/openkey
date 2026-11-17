<script lang="ts">
  import { goto } from '$app/navigation';
  import { page } from '$app/stores';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import TermsAccept from '$lib/components/auth/terms-accept.svelte';
  import { MOCK_TERMS } from '$lib/terms';

  // MOCKUP ONLY. Static states driven by the query string:
  //   state   = first | updated | accepted | signedout
  //   from    = app name when the user was on the way to an app's consent link
  //   surface = web (light card) | native (dark system-sheet shell)
  //   bar     = 0 hides the mockup control strip
  const params = $derived($page.url.searchParams);
  const state = $derived((params.get('state') ?? 'first') as 'first' | 'updated' | 'accepted' | 'signedout');
  const surface = $derived(params.get('surface') === 'native' ? 'native' : 'web');
  const from = $derived(params.get('from'));
  const showBar = $derived(params.get('bar') !== '0');
  const email = 'ada@example.com';

  function href(next: Record<string, string | null>) {
    const merged = new URLSearchParams(params);
    for (const [key, value] of Object.entries(next)) {
      if (value === null) merged.delete(key);
      else merged.set(key, value);
    }
    return `/auth/terms?${merged}`;
  }

  const states: Array<[string, Record<string, string | null>]> = [
    ['First time', { state: 'first', from: null }],
    ['From an app link', { state: 'first', from: 'Exo' }],
    ['Updated terms', { state: 'updated', from: null }],
    ['Updated, from app', { state: 'updated', from: 'Exo' }],
  ];
</script>

<svelte:head>
  <title>Accept the Terms and Privacy Policy · OpenKey</title>
  <meta name="robots" content="noindex" />
</svelte:head>

{#if showBar}
  <div class="border-b border-surface-200 bg-amber-50 px-4 py-2 text-xs text-amber-900" data-testid="mockup-bar">
    <span class="font-semibold">MOCKUP</span> · static, nothing is saved ·
    {#each states as [label, change]}
      <a class="mr-2 underline" href={href(change)}>{label}</a>
    {/each}
    · <a class="underline" href={href({ surface: 'web' })}>Light</a>
    <a class="underline" href={href({ surface: 'native' })}>Dark (native sheet)</a>
  </div>
{/if}

{#if state === 'accepted' || state === 'signedout'}
  <div class="flex min-h-screen items-center justify-center bg-surface-50 px-4 py-12">
    <Card class="w-full max-w-md p-8 text-center sm:p-10" data-testid="terms-result">
      {#if state === 'accepted'}
        <h1 class="mb-2 text-2xl font-bold text-surface-900">Thanks, you’re set</h1>
        <p class="mb-7 text-sm text-surface-500">
          {from ? `Taking you to ${from}…` : 'Taking you to your dashboard…'}
        </p>
      {:else}
        <h1 class="mb-2 text-2xl font-bold text-surface-900">You’re signed out</h1>
        <p class="mb-7 text-sm text-surface-500">You can’t use OpenKey until you agree to the Terms of Service. Sign in again whenever you’re ready.</p>
        <Button href={href({ state: 'first' })} class="w-full">Sign in again</Button>
      {/if}
    </Card>
  </div>
{:else}
  <TermsAccept
    kind={state === 'updated' ? 'updated' : 'first'}
    {surface}
    release={MOCK_TERMS}
    {email}
    appName={from}
    onaccept={() => goto(href({ state: 'accepted' }))}
    ondecline={() => goto(href({ state: 'signedout' }))}
  />
{/if}
