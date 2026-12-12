<script lang="ts">
  import '../app.css';
  import { browser } from '$app/environment';
  import { page } from '$app/stores';
  import AdminConsoleLink from '$lib/components/admin-console-link.svelte';
  import TermsGate from '$lib/components/auth/terms-gate.svelte';
  import PendingExportBanner from '$lib/components/export/PendingExportBanner.svelte';
  import { authClient } from '$lib/auth-client';
  import { isEmbedContext } from '$lib/embed-passkey';
  import { nativeSignIn } from '$lib/native-mode';
  import { hasApprovalPreload, peekApprovalPreload } from '$lib/approval-preload';
  import { isPreTermsPage, type TermsStatus } from '$lib/terms';
  import { termsGate } from '$lib/terms-gate';
  import type { Snippet } from 'svelte';

  let { children }: { children: Snippet } = $props();

  // The Terms step for a window or pop-up (cookie session): once someone is signed in, the account's status is read
  // before the page is shown (the gate holds it while the session and the status are read), and the Terms take the
  // page's place while they are owed. The embedded frame runs its own (its session token, in its card). Sign-in, the
  // Terms and their ways out, and the sign-out pages work before an account agrees.
  const framed = browser && isEmbedContext();
  const session = authClient.useSession();
  const gated = $derived(
    browser && !framed &&
    $page.url.pathname !== '/' &&
    !isPreTermsPage($page.url.pathname) &&
    !$page.url.pathname.endsWith('/sign-out') &&
    !$page.url.pathname.startsWith('/__parity_harness')
  );
  const native = $derived(nativeSignIn($page.url.searchParams));
  let preloadSession = $state<{ user: { id: string; email: string; name?: string }; session: { id: string; userId: string; expiresAt: string } } | null>(null);
  let preloadSessionKnown = $state(false);
  $effect(() => {
    preloadSession = null;
    preloadSessionKnown = false;
    const id = $page.route.id === '/a/[id]' ? ($page.params.id ?? null) : null;
    if (!gated || !id || !hasApprovalPreload(id)) return;
    let cancelled = false;
    void peekApprovalPreload(id).then((res) => {
      if (cancelled || !res?.ok || !res.data?.bootstrap || typeof res.data.bootstrap !== 'object') return;
      const boot = res.data.bootstrap;
      if (boot.session === null) {
        preloadSession = null;
        preloadSessionKnown = true;
        termsGate.follow(null);
      } else if (boot.session && typeof boot.session === 'object' && boot.session.user?.id) {
        preloadSession = boot.session;
        preloadSessionKnown = true;
        if (boot.terms && typeof boot.terms === 'object') {
          termsGate.seed(boot.session.user.id, boot.terms as TermsStatus);
        }
      }
    });
    return () => {
      cancelled = true;
    };
  });
  const effectiveSessionData = $derived(!$session.isPending ? $session.data : preloadSession);
  const effectiveSessionPending = $derived(!preloadSessionKnown && $session.isPending);
  $effect(() => {
    if (!gated || $session.isPending) return;
    termsGate.follow($session.data?.user?.id ?? null);
  });

  let isWidget = $derived($page.url.pathname === '/widget' || $page.url.pathname.startsWith('/widget/'));
  // TC-1441: a pending key export is shown on every OpenKey page of a signed-in tab, above the Terms gate, so it can
  // always be cancelled (or the account frozen). Not in an embedded frame or an app's widget, nor on the email cancel
  // link's own page.
  const exportBannerUserId = $derived(
    browser && !framed && !isWidget && $page.url.pathname !== '/export/cancel'
      ? (effectiveSessionData?.user?.id ?? null)
      : null
  );
  // Its first read waits for the Terms read on a gated page (no account call goes out before that resolves).
  const exportBannerReady = $derived(!gated || $termsGate.phase === 'open' || $termsGate.phase === 'required' || $termsGate.phase === 'failed');
  function exportFrozen() {
    // Every session of the account has ended: read the (now absent) session again.
    void $session.refetch();
  }
  let isFullScreen = $derived(
    $page.url.pathname === '/' ||
    $page.url.pathname.startsWith('/auth/') ||
    // OAuth flow pages (e.g. /oauth/consent) are often embedded in native
    // auth sheets; the account chrome must not wrap them.
    $page.url.pathname.startsWith('/oauth/') ||
    $page.url.pathname.startsWith('/delegate') ||
    $page.url.pathname.startsWith('/biometrics/') ||
    $page.route.id === '/a/[id]' ||
    // The device page draws its own frame, like the other approval pages.
    $page.url.pathname === '/device' ||
    $page.url.pathname.startsWith('/console') ||
    // TC-1441: the key export cancel link draws its own page, signed in or not.
    $page.url.pathname === '/export/cancel' ||
    // The dev-only parity harness route hosts a bare adapter mount so
    // Playwright tests can drive it without surrounding chrome
    // interfering with focus order.
    $page.url.pathname.startsWith('/__parity_harness') ||
    isWidget
  );
</script>

<svelte:head>
  <title>OpenKey</title>
  <meta name="description" content="Passkey-first authentication for Ethereum keys" />
</svelte:head>

{#snippet shell()}
  {#if isFullScreen}
    {@render children()}
  {:else}
    <div class="min-h-screen flex flex-col">
      <header class="border-b border-surface-200/80 bg-surface-50/90 backdrop-blur px-5 py-4">
        <nav class="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-x-4 gap-y-3">
          <a href="/" class="flex items-center gap-3 text-[15px] font-semibold tracking-[-0.03em] text-surface-900 no-underline">
            <span class="inline-grid h-8 w-8 place-items-center rounded-full bg-primary-600 font-mono text-[12px] text-white">OK</span>
            OpenKey Account
          </a>
          <div class="flex flex-wrap items-center gap-2">
            <a href="/dashboard" class="rounded-full px-3 py-1.5 text-sm text-surface-500 no-underline transition-colors hover:bg-surface-100 hover:text-surface-900">
              Dashboard
            </a>
            <a href="/dashboard/api-keys" class="rounded-full px-3 py-1.5 text-sm text-surface-500 no-underline transition-colors hover:bg-surface-100 hover:text-surface-900">
              API keys
            </a>
            <AdminConsoleLink />
          </div>
        </nav>
      </header>

      <main class="flex-1 max-w-6xl mx-auto w-full px-6 py-8">
        {@render children()}
      </main>

      <footer class="border-t border-surface-200/80 px-6 py-6 text-center text-sm text-surface-500">
        <p>OpenKey Account</p>
      </footer>
    </div>
  {/if}
{/snippet}

<PendingExportBanner userId={exportBannerUserId} pathname={$page.url.pathname} ready={exportBannerReady} onfrozen={exportFrozen} />

{#if gated}
  <TermsGate
    surface={native ? 'native' : 'web'}
    email={effectiveSessionData?.user?.email ?? null}
    clientId={native?.clientId ?? null}
    returnTo={$page.url.pathname + $page.url.search}
    sessionPending={effectiveSessionPending}
    signedIn={!!effectiveSessionData?.user}
    onretrysession={() => void $session.refetch()}
  >
    {@render shell()}
  </TermsGate>
{:else}
  {@render shell()}
{/if}
