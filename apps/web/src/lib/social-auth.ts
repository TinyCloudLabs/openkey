import { SIGN_IN, fill } from '@openkey/sdk/approval-copy';
import { API_BASE, authClient, socialRedirectClient } from './auth-client';
import { isEmbedContext, setSessionToken } from './embed-passkey';
import { socialProviderName, type SocialPopupAction } from './social-continuation';

export type SocialProviderId = 'google' | 'apple';

type PopupLike = {
  closed: boolean;
  close(): void;
  focus?(): void;
};

/** What a page can do with the sign-in window while it waits. */
export type SocialPopupHandle = {
  focus(): void;
  close(): void;
};

/** The sign-in window was closed before it finished. */
export class SocialPopupClosedError extends Error {}

type PopupEvent = {
  origin: string;
  source: unknown;
  data?: {
    type?: string;
    sessionToken?: string;
    message?: string;
  };
};

export type SocialPopupDependencies = {
  origin: string;
  open: (url: string) => PopupLike | null;
  addMessageListener: (listener: (event: PopupEvent) => void) => void;
  removeMessageListener: (listener: (event: PopupEvent) => void) => void;
  setPoll: (listener: () => void) => number;
  clearPoll: (id: number) => void;
  persistToken: (token: string) => void;
  /** Tells this tab's session store that a sign-in just happened in another window. */
  refreshSession: () => void;
};

function browserPopupDependencies(): SocialPopupDependencies {
  return {
    origin: window.location.origin,
    open: (url) => window.open(url, 'openkey-social-sign-in', 'popup=true,width=520,height=720') as PopupLike | null,
    addMessageListener: (listener) => window.addEventListener('message', listener as unknown as EventListener),
    removeMessageListener: (listener) => window.removeEventListener('message', listener as unknown as EventListener),
    setPoll: (listener) => window.setInterval(listener, 500),
    clearPoll: (id) => window.clearInterval(id),
    persistToken: (token) => { if (isEmbedContext()) setSessionToken(token); },
    // The popup signs in inside its own window, so this tab's Better Auth session store still holds the
    // signed-out answer it read before; the email-code path signals it the same way (auth-client.ts).
    refreshSession: () => authClient.$store.notify('$sessionSignal'),
  };
}

/** `link` adds the provider to the signed-in account (Settings); `signup` comes from /auth/register. */
export function socialPopupStartUrl(provider: SocialProviderId, origin: string, action?: SocialPopupAction): string {
  const url = new URL('/auth/social/callback', origin);
  url.searchParams.set('provider', provider);
  if (action) url.searchParams.set('action', action);
  return url.href;
}

export function safeSocialAuthorizationUrl(
  value: unknown,
  provider: SocialProviderId,
): string | null {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    const expectedOrigin = provider === 'google'
      ? 'https://accounts.google.com'
      : 'https://appleid.apple.com';
    if (url.origin === expectedOrigin) return url.href;
  } catch {
    // Invalid provider response.
  }
  return null;
}

export async function signInWithSocialPopup(
  provider: SocialProviderId,
  dependencies?: SocialPopupDependencies,
  action?: SocialPopupAction,
  onPopupOpen?: (popup: SocialPopupHandle) => void,
): Promise<string> {
  const deps = dependencies ?? browserPopupDependencies();

  // Open the same-origin starter page directly from the click. It initiates
  // Better Auth from the top-level popup so OAuth state cookies do not depend
  // on third-party cookie access from the embedding iframe.
  const popup = deps.open(socialPopupStartUrl(provider, deps.origin, action));
  if (!popup) {
    throw new Error(fill(SIGN_IN.popupBlocked, { provider: socialProviderName(provider) }));
  }
  onPopupOpen?.({ focus: () => popup.focus?.(), close: () => popup.close() });

  return new Promise<string>((resolve, reject) => {
    let settled = false;
    let poll = 0;
    const finish = (callback: () => void) => {
      if (settled) return;
      settled = true;
      deps.removeMessageListener(onMessage);
      deps.clearPoll(poll);
      callback();
    };
    const onMessage = (event: PopupEvent) => {
      if (event.origin !== deps.origin || event.source !== popup) return;
      if (event.data?.type === 'openkey:social:error') {
        finish(() => {
          popup.close();
          reject(new Error(event.data?.message || 'Social sign-in failed.'));
        });
        return;
      }
      if (event.data?.type !== 'openkey:social:complete' || !event.data.sessionToken) return;
      finish(() => {
        popup.close();
        deps.persistToken(event.data!.sessionToken!);
        // Best effort: the token is saved, and a throwing store subscriber must not leave the sign-in pending.
        try { deps.refreshSession(); } catch { /* the session re-reads on its own at the next load */ }
        resolve(event.data!.sessionToken!);
      });
    };
    deps.addMessageListener(onMessage);
    poll = deps.setPoll(() => {
      if (popup.closed) {
        finish(() => reject(new SocialPopupClosedError(`${socialProviderName(provider)} sign-in was cancelled.`)));
      }
    });
  });
}

export type SocialRedirectDependencies = {
  signInSocial: (input: {
    provider: SocialProviderId;
    callbackURL: string;
    errorCallbackURL: string;
    disableRedirect: true;
  }) => Promise<{ data?: { url?: unknown } | null; error?: { message?: string } | null }>;
  navigate: (url: string) => void;
};

/**
 * Top-level Google/Apple sign-in for native mode. There is no popup in an
 * authentication sheet, so this navigates the whole window to the provider.
 * Better Auth returns to `callbackURL`, or `errorCallbackURL` on failure.
 */
export async function signInWithSocialRedirect(
  provider: SocialProviderId,
  returnUrls: { callbackURL: string; errorCallbackURL: string },
  dependencies: SocialRedirectDependencies = {
    signInSocial: (input) => socialRedirectClient.signIn.social(input),
    navigate: (url) => window.location.assign(url),
  },
): Promise<void> {
  const providerName = socialProviderName(provider);
  const result = await dependencies.signInSocial({ provider, ...returnUrls, disableRedirect: true });
  if (result.error) throw new Error(result.error.message || `${providerName} sign-in failed.`);
  const authorizationURL = safeSocialAuthorizationUrl(result.data?.url, provider);
  if (!authorizationURL) throw new Error(`${providerName} returned an invalid authorization URL.`);
  dependencies.navigate(authorizationURL);
}

export async function loadConfiguredSocialProviders(
  fetchImpl: typeof fetch = fetch,
  onAppReviewEnabled?: (enabled: boolean) => void,
): Promise<SocialProviderId[]> {
  // Public and cookie-free; the API answers it with `*` CORS so native apps can read it too.
  const response = await fetchImpl(`${API_BASE}/api/auth/providers`, {
    headers: { Accept: 'application/json' },
    credentials: 'omit',
  });
  if (!response.ok) return [];
  const body = await response.json().catch(() => null);
  onAppReviewEnabled?.(body?.appleReviewEnabled === true);
  if (!Array.isArray(body?.providers)) return [];
  return body.providers.filter(
    (provider: unknown): provider is SocialProviderId =>
      provider === 'google' || provider === 'apple',
  );
}
