// API client for key management
import { getSessionToken, isEmbedContext } from './embed-passkey';
import { webSignFlowHeaders } from './web-sign-flow';
import { isDefiniteRefusal, ServerRefusalError } from './server-reply';
import { isTermsRequired } from './terms';
import { termsRefused } from './terms-gate';
import { dropSetupBearer, heldSetupBearer } from './setup-bearer';
import type { RenewalLease } from './renewal-leases';
import type {
  ApprovalPasskeyAssertion, ApprovalPasskeyNeed, ApprovalPasskeyOffer, PasskeyApprovalMode, PasskeyApprovalSetting,
} from './approval-passkey';
import type {
  ApprovalSessionTrustEntry, ApprovalStepUpMethod, ApprovalStepUpOpened, ApprovalStepUpStarted, ApprovalStepUpStatus,
} from './approval-step-up';
import type { AccountSetupApprovalProof, AccountSetupPrepared, AccountSetupState, AccountSetupStepUp } from './account-setup';
import type {
  SpaceRegistrationApprovalProof,
  SpaceRegistrationPrepared,
  SpaceRegistrationState,
  SpaceRegistrationStepUp,
} from './space-registration';
import type {
  OrgInviteAcceptResponse,
  OrgInviteChallengeResponse,
  OrgKeyGrantItem,
  OrgKeyPickerItem,
  OrgSignChallengeResponse,
  OrgSignResponse,
} from './org-keys';

const API_URL = import.meta.env.VITE_API_URL || '';

/**
 * The stored session token is for an embedded frame, where third-party cookies are blocked. A top-level tab has the
 * cookie session, and a leftover widget token there can belong to a different account than the cookie: using it
 * would show one account's data and write to another. So outside an embedded frame every call uses the cookie.
 *
 * `cookieOnly`: never send the stored token, even in an embedded frame. The API refuses any request carrying an
 * Authorization header when it changes a TinyCloud signing control (they are cookie-session only).
 *
 * `bearer`: the setup window's held token (`setup-bearer.ts`), sent in place of the cookie to the setup routes and the
 * key list. A 401 means the token is rejected: it is dropped so the page asks for a sign-in.
 */
async function fetchAPI<T>(path: string, options: RequestInit = {}, cookieOnly = false, bearer: string | null = null): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };

  // In embed context, use bearer token instead of cookies
  const sessionToken = bearer ?? (cookieOnly || !isEmbedContext() ? null : getSessionToken());
  if (sessionToken) {
    headers['Authorization'] = `Bearer ${sessionToken}`;
  }

  const res = await fetch(`${API_URL}${path}`, {
    ...options,
    credentials: sessionToken ? 'omit' : 'include',
    headers,
  });

  if (!res.ok) {
    if (bearer && res.status === 401) dropSetupBearer();
    const error = await res.json().catch(() => ({ error: 'Unknown error' }));
    const detail = error?.error;
    // TC-3232: the account owes the current Terms (a release went live while the page was open): the page's
    // Terms gate checks again and shows the Terms in place.
    if (isTermsRequired(res.status, error)) termsRefused();
    const message = typeof detail === 'string' ? detail : detail?.message;
    // A definite refusal of a sign-in keeps its code so the widget can tell the app (TC-2291).
    if (isDefiniteRefusal(res.status, error?.code)) throw new ServerRefusalError(message || `HTTP ${res.status}`, res.status, error.code);
    const failure = new Error(message || `HTTP ${res.status}`);
    Object.assign(failure, {
      code: detail?.code ?? (typeof error?.code === 'string' ? error.code : undefined),
      status: res.status,
      policyEpoch: typeof error?.policyEpoch === 'number' ? error.policyEpoch : undefined,
      reason: typeof error?.reason === 'string' ? error.reason : undefined,
      ...(typeof error?.maskedEmail === 'string' ? { maskedEmail: error.maskedEmail } : {}),
      ...(error?.accountSetup === 'required' ? { accountSetup: 'required' as const } : {}),
    });
    throw failure;
  }

  return res.json();
}

// Nostr identity + signing types (secp256k1 Schnorr / BIP-340) - structurally
// separate from EthereumKey above; see apps/api/src/routes/nostr-keys.ts.
export interface NostrKey {
  id: string;
  pubkeyHex: string;
  npub: string;
  label: string | null;
  createdAt: string;
}

export interface NostrGrant {
  id: string;
  clientOrigin: string;
  allowedKinds: number[];
  relayUrl: string | null;
  expiresAt: string;
}

export interface UnsignedNostrEvent {
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
}

export interface SignedNostrEvent extends UnsignedNostrEvent {
  id: string;
  sig: string;
}

export interface EthereumKey {
  id: string;
  address: string;
  publicKey: string;
  keyIndex: number;
  label: string | null;
  keyType: 'MANAGED' | 'EXTERNAL';
  archivedAt?: string | null;
  createdAt: string;
  /**
   * The user's primary key: their canonical TinyCloud key, the account owner
   * TinyCloud uses by default. Included by key list, detail, and primary endpoints.
   */
  isPrimary?: boolean;
}

export interface AutoSignPreference {
  autoSignEnabled: boolean;
}

export interface TinyCloudManageKeyPreference {
  tinyCloudManageKeyEnabled: boolean;
  mode: 'APP_MANAGED' | 'USER_CONTROLLED_SHARED' | 'USER_CONTROLLED_EXCLUSIVE';
  policyEpoch: number;
}

export interface TinyCloudManageKeyApp {
  kind?: 'tinycloud';
  clientId: string;
  name: string;
  uri: string | null;
  icon: string | null;
  disabled: boolean;
  enabled: boolean;
  nativeDelegation: boolean;
  activeNativeGrants: number;
  status?: 'ENABLED' | 'DISABLED' | 'PENDING_USER_APPROVAL' | 'CONSENT_WITHDRAWN';
}

/** An MCP app the account has connected; `consentId` addresses its Disconnect call. */
export interface ConnectedMcpApp {
  kind: 'mcp';
  consentId: string;
  clientId: string;
  name: string;
  uri: string | null;
  host: string | null;
  icon: string | null;
  connectedAt: string;
  scopes: string[];
}

/** An app that can read the owner's canonical wallet address. */
export interface ConnectedIdentityApp {
  kind: 'identity';
  consentId: string;
  clientId: string;
  name: string;
  uri: string | null;
  host: string | null;
  icon: string | null;
  connectedAt: string;
  scopes: string[];
}

export interface TinyCloudManageKeyActivity {
  clientId: string;
  clientName: string;
  allowed: boolean;
  reason: string;
  policyEpoch: number;
  createdAt: string;
}

export interface TinyCloudManageKeyAppsResponse {
  apps: TinyCloudManageKeyApp[];
  mcpApps: ConnectedMcpApp[];
  identityApps: ConnectedIdentityApp[];
  activity: TinyCloudManageKeyActivity[];
  mode: TinyCloudManageKeyPreference['mode'];
  policyEpoch: number;
}

export interface OrganizationSummary {
  id: string; name: string; role: "ADMIN" | "MEMBER"; plan: "FREE" | "PRO" | "ENTERPRISE"; billingState: string;
  entitlements: null | { version: number; maxApps: number; maxOrganizationMembers: number; requestsPerMinute: number; auditRetentionDays: number };
  usage: { apps: number; members: number };
}
export interface ConsoleOverview {
  organization: OrganizationSummary & { createdAt: string; updatedAt: string };
  entitlements: OrganizationSummary["entitlements"]; usage: { apps: number; members: number };
}
export interface ConsoleApp { id: string; clientId: string; name: string; uri: string | null; icon: string | null; redirectUris: string[]; scopes: string[]; type: "web" | "spa" | "native"; public: boolean; tokenEndpointAuthMethod: string | null; grantTypes: string[]; responseTypes: string[]; tinycloudSessionPolicy: string | null; tinycloudSessionOrigin: string | null; disabled: boolean; createdAt: string; updatedAt: string; }
export interface ConsoleMember { id: string; userId: string; email: string; name: string | null; role: "ADMIN" | "MEMBER"; validFrom: string; createdAt: string; }

export const api = {
  // Nostr identity + signing (secp256k1 Schnorr / BIP-340) - structurally
  // separate from the Ethereum key methods below; see
  // apps/api/src/routes/nostr-keys.ts. Consumed only from the OpenKey-origin
  // widget page (apps/web/src/routes/widget/embed/nostr/approve); never
  // returns or accepts secret key material.
  nostr: {
    async getOrCreateKey(label?: string): Promise<{ key: NostrKey }> {
      return fetchAPI('/api/keys/nostr', {
        method: 'POST',
        body: JSON.stringify(label ? { label } : {}),
      });
    },

    async listKeys(): Promise<{ keys: NostrKey[] }> {
      return fetchAPI('/api/keys/nostr');
    },

    async createGrant(
      keyId: string,
      input: { clientOrigin: string; kinds: number[]; relayUrl?: string; ttlSeconds?: number },
      passkeyAssertion?: ApprovalPasskeyAssertion,
    ): Promise<{ grant: NostrGrant }> {
      return fetchAPI(`/api/keys/nostr/${encodeURIComponent(keyId)}/grants`, {
        method: 'POST',
        body: JSON.stringify({ ...input, passkeyAssertion }),
      });
    },

    /** TC-3442: whether approving this grant needs the passkey, with the challenge for exactly this grant. */
    async createGrantPasskey(
      keyId: string,
      input: { clientOrigin: string; kinds: number[]; relayUrl?: string; ttlSeconds?: number },
    ): Promise<ApprovalPasskeyNeed> {
      return fetchAPI(`/api/keys/nostr/${encodeURIComponent(keyId)}/grants/passkey`, {
        method: 'POST',
        body: JSON.stringify(input),
      });
    },

    async revokeGrant(grantId: string): Promise<{ success: boolean }> {
      return fetchAPI(`/api/keys/nostr/grants/${encodeURIComponent(grantId)}`, {
        method: 'DELETE',
      });
    },

    async signEvent(
      keyId: string,
      event: UnsignedNostrEvent,
      clientOrigin: string,
    ): Promise<{ event: SignedNostrEvent }> {
      return fetchAPI(`/api/keys/nostr/${encodeURIComponent(keyId)}/sign-event`, {
        method: 'POST',
        body: JSON.stringify({ event, clientOrigin }),
      });
    },
  },

  // Confirming an approval with an email code or a phone when this window can't show a passkey prompt, and the
  // session's "don't ask again" choices.
  approvalStepUp: {
    async start(challengeToken: string, method: ApprovalStepUpMethod, trustRequested: boolean): Promise<ApprovalStepUpStarted> {
      return fetchAPI('/api/approval-step-up', {
        method: 'POST',
        body: JSON.stringify({ challengeToken, method, trustRequested }),
      });
    },

    async status(id: string): Promise<{ status: ApprovalStepUpStatus; expiresAt: string }> {
      return fetchAPI(`/api/approval-step-up/${encodeURIComponent(id)}`);
    },

    async verifyCode(id: string, code: string): Promise<{ status: 'verified' }> {
      return fetchAPI(`/api/approval-step-up/${encodeURIComponent(id)}/email-code`, {
        method: 'POST',
        body: JSON.stringify({ code }),
      });
    },

    async open(id: string, secret: string): Promise<ApprovalStepUpOpened> {
      return fetchAPI(`/api/approval-step-up/${encodeURIComponent(id)}/open`, {
        method: 'POST',
        body: JSON.stringify({ secret }),
      });
    },

    async confirm(id: string, secret: string, response: unknown): Promise<{ status: 'verified' }> {
      return fetchAPI(`/api/approval-step-up/${encodeURIComponent(id)}/confirm`, {
        method: 'POST',
        body: JSON.stringify({ secret, response }),
      });
    },

    async decline(id: string, secret: string): Promise<{ status: 'declined' }> {
      return fetchAPI(`/api/approval-step-up/${encodeURIComponent(id)}/decline`, {
        method: 'POST',
        body: JSON.stringify({ secret }),
      });
    },

    async listTrusts(): Promise<{ trusts: ApprovalSessionTrustEntry[] }> {
      return fetchAPI('/api/approval-step-up/trust');
    },

    async stopTrust(id: string): Promise<{ ok: true }> {
      return fetchAPI(`/api/approval-step-up/trust/${encodeURIComponent(id)}`, { method: 'DELETE' });
    },
  },

  // OpenKey's account setup routes (/widget/account-setup and inline setup inside sign widgets).
  // Uses the held setup bearer when opened via hand-off, the embedded session token when running inside an
  // embedded widget frame, or the cookie session in a top-level window.
  accountSetup: {
    /** The accounts' keys the page picks from, by the same session as the setup calls. */
    async keys(): Promise<{ keys: EthereumKey[] }> {
      return fetchAPI('/api/keys', {}, false, heldSetupBearer());
    },

    /** `nodeUrl`: a node the owner typed in the page's own field, never one an app sent. Absent: TinyCloud hosting. */
    async prepare(keyId: string, requestOrigin: string | null, nodeUrl: string | null = null): Promise<AccountSetupPrepared> {
      const placement = nodeUrl === null ? { placement: 'tinycloud' } : { placement: 'custom', nodeUrl };
      return fetchAPI('/api/account-setup/prepare', {
        method: 'POST',
        body: JSON.stringify({ keyId, ...placement, ...(requestOrigin ? { requestOrigin } : {}) }),
      }, false, heldSetupBearer());
    },

    async stepUp(id: string): Promise<AccountSetupStepUp> {
      return fetchAPI(`/api/account-setup/${encodeURIComponent(id)}/passkey`, { method: 'POST', body: '{}' }, false, heldSetupBearer());
    },

    async sendEmailCode(id: string): Promise<{ sent: boolean; email: string }> {
      return fetchAPI(`/api/account-setup/${encodeURIComponent(id)}/email-code`, { method: 'POST', body: '{}' }, false, heldSetupBearer());
    },

    async approve(
      id: string, proof: AccountSetupApprovalProof,
    ): Promise<AccountSetupState> {
      return fetchAPI(`/api/account-setup/${encodeURIComponent(id)}/approve`, { method: 'POST', body: JSON.stringify(proof) }, false, heldSetupBearer());
    },

    async finish(id: string): Promise<AccountSetupState> {
      return fetchAPI(`/api/account-setup/${encodeURIComponent(id)}/finish`, { method: 'POST', body: '{}' }, false, heldSetupBearer());
    },
  },

  spaceRegistration: {
    async keys(): Promise<{ keys: EthereumKey[] }> {
      return fetchAPI('/api/keys', {}, false, heldSetupBearer());
    },

    async prepare(
      keyId: string,
      spaceName: string,
      requestOrigin: string | null,
      nodeDid: string | null = null,
    ): Promise<SpaceRegistrationPrepared> {
      return fetchAPI('/api/space-registration/prepare', {
        method: 'POST',
        body: JSON.stringify({
          keyId,
          spaceName,
          ...(requestOrigin ? { requestOrigin } : {}),
          ...(nodeDid ? { nodeDid } : {}),
        }),
      }, false, heldSetupBearer());
    },

    async stepUp(id: string): Promise<SpaceRegistrationStepUp> {
      return fetchAPI(`/api/space-registration/${encodeURIComponent(id)}/passkey`, { method: 'POST', body: '{}' }, false, heldSetupBearer());
    },

    async sendEmailCode(id: string): Promise<{ sent: boolean; email: string }> {
      return fetchAPI(`/api/space-registration/${encodeURIComponent(id)}/email-code`, { method: 'POST', body: '{}' }, false, heldSetupBearer());
    },

    async approve(id: string, proof: SpaceRegistrationApprovalProof): Promise<SpaceRegistrationState> {
      return fetchAPI(`/api/space-registration/${encodeURIComponent(id)}/approve`, {
        method: 'POST',
        body: JSON.stringify(proof),
      }, false, heldSetupBearer());
    },

    async finish(id: string): Promise<SpaceRegistrationState> {
      return fetchAPI(`/api/space-registration/${encodeURIComponent(id)}/finish`, { method: 'POST', body: '{}' }, false, heldSetupBearer());
    },
  },

  // Key management
  async listKeys(options?: { includeArchived?: boolean }): Promise<{ keys: EthereumKey[] }> {
    const query = options?.includeArchived ? '?archived=true' : '';
    return fetchAPI(`/api/keys${query}`);
  },

  async generateKey(label?: string): Promise<{ key: EthereumKey }> {
    return fetchAPI('/api/keys/generate', {
      method: 'POST',
      body: JSON.stringify({ label }),
    });
  },

  async getKey(keyId: string): Promise<{ key: EthereumKey }> {
    return fetchAPI(`/api/keys/${keyId}`);
  },

  async setPrimaryKey(keyId: string): Promise<{ changed: boolean; key: EthereumKey }> {
    return fetchAPI(`/api/keys/${encodeURIComponent(keyId)}/primary`, {
      method: 'POST',
    }, true);
  },

  async updateKey(keyId: string, label: string): Promise<{ success: boolean }> {
    return fetchAPI(`/api/keys/${keyId}`, {
      method: 'PATCH',
      body: JSON.stringify({ label }),
    });
  },

  async archiveKey(keyId: string): Promise<{ success: boolean; archivedAt: string }> {
    return fetchAPI(`/api/keys/${keyId}/archive`, {
      method: 'POST',
    });
  },

  async unarchiveKey(keyId: string): Promise<{ success: boolean }> {
    return fetchAPI(`/api/keys/${keyId}/unarchive`, {
      method: 'POST',
    });
  },

  async signMessage(
    keyId: string,
    message: string,
    requestOrigin?: string,
    /** TC-2927: the owner allowed the extra permissions this exact message carries, on the warning screen. */
    elevatedAcknowledged?: boolean,
    passkeyAssertion?: ApprovalPasskeyAssertion,
    /** The sign page's own flow id; see `signMessagePasskey`. */
    webFlowId?: string,
    /** The step-up this request was confirmed with, by email code or on a phone. */
    approvalStepUpId?: string,
  ): Promise<{ signature: string; address: string }> {
    return fetchAPI(`/api/keys/${keyId}/sign`, {
      method: 'POST',
      headers: webFlowId ? webSignFlowHeaders(webFlowId) : undefined,
      body: JSON.stringify({
        message, requestOrigin, ...(elevatedAcknowledged ? { elevatedAcknowledged: true } : {}), passkeyAssertion,
        ...(approvalStepUpId ? { approvalStepUpId } : {}),
      }),
    });
  },

  /**
   * TC-3442: whether approving this signature needs the passkey, with the challenge for exactly this message.
   * `webFlowId` is the sign page's own flow id: a passkey sign-in made for that flow covers the approval.
   */
  async signMessagePasskey(keyId: string, message: string, requestOrigin?: string, webFlowId?: string): Promise<ApprovalPasskeyNeed> {
    return fetchAPI(`/api/keys/${keyId}/sign/passkey`, {
      method: 'POST',
      headers: webFlowId ? webSignFlowHeaders(webFlowId) : undefined,
      body: JSON.stringify({ message, requestOrigin }),
    });
  },

  async signTypedData(
    keyId: string,
    data: { domain: any; types: any; primaryType: string; message: any },
    passkeyAssertion?: ApprovalPasskeyAssertion,
    requestOrigin?: string,
    /** The step-up this request was confirmed with, by email code or on a phone. */
    approvalStepUpId?: string,
  ): Promise<{ signature: string; address: string }> {
    return fetchAPI(`/api/keys/${keyId}/sign-typed-data`, {
      method: 'POST',
      body: JSON.stringify({ ...data, passkeyAssertion, requestOrigin, ...(approvalStepUpId ? { approvalStepUpId } : {}) }),
    });
  },

  /** TC-3442: whether approving this typed data needs the passkey, with the challenge for exactly this data. */
  async signTypedDataPasskey(
    keyId: string,
    data: { domain: any; types: any; primaryType: string; message: any },
    requestOrigin?: string,
  ): Promise<ApprovalPasskeyNeed> {
    return fetchAPI(`/api/keys/${keyId}/sign-typed-data/passkey`, {
      method: 'POST',
      body: JSON.stringify({ ...data, requestOrigin }),
    });
  },

  async getQuote(keyId: string): Promise<{
    quote: string;
    eventLog: string;
    binding: string;
    bindingSha256: string;
    address: string;
    inTee: boolean;
  }> {
    return fetchAPI(`/api/keys/${keyId}/quote`);
  },

  async getAutoSignPreference(): Promise<AutoSignPreference> {
    return fetchAPI('/api/account/auto-sign');
  },

  async updateAutoSignPreference(autoSignEnabled: boolean): Promise<AutoSignPreference> {
    return fetchAPI('/api/account/auto-sign', {
      method: 'PATCH',
      body: JSON.stringify({ autoSignEnabled }),
    }, true);
  },

  async getPasskeyApprovalSetting(): Promise<PasskeyApprovalSetting> {
    return fetchAPI('/api/account/passkey-approval', {}, true);
  },

  /** A challenge bound to `mode`, for lowering the setting to it. */
  async passkeyApprovalSettingOffer(mode: PasskeyApprovalMode): Promise<ApprovalPasskeyOffer> {
    return fetchAPI('/api/account/passkey-approval/options', { method: 'POST', body: JSON.stringify({ mode }) }, true);
  },

  async updatePasskeyApprovalSetting(mode: PasskeyApprovalMode, passkeyAssertion?: ApprovalPasskeyAssertion): Promise<PasskeyApprovalSetting> {
    return fetchAPI('/api/account/passkey-approval', {
      method: 'PATCH',
      body: JSON.stringify({ mode, passkeyAssertion }),
    }, true);
  },

  async getTinyCloudManageKeyPreference(): Promise<TinyCloudManageKeyPreference> {
    return fetchAPI('/api/account/tinycloud-manage-key');
  },

  async updateTinyCloudManageKeyPreference(
    mode: TinyCloudManageKeyPreference['mode'], policyEpoch: number, confirmation: string,
    passkeyAssertion?: ApprovalPasskeyAssertion,
  ): Promise<TinyCloudManageKeyPreference> {
    return fetchAPI('/api/account/tinycloud-manage-key', {
      method: 'PATCH',
      body: JSON.stringify({ mode, expectedEpoch: policyEpoch, confirmation, passkeyAssertion }),
    }, true);
  },

  /** TC-3442: whether this TinyCloud key management change needs the passkey, with its challenge. */
  async tinyCloudManageKeyPasskey(mode: TinyCloudManageKeyPreference['mode'], policyEpoch: number): Promise<ApprovalPasskeyNeed> {
    return fetchAPI('/api/account/tinycloud-manage-key/passkey', {
      method: 'POST',
      body: JSON.stringify({ mode, expectedEpoch: policyEpoch }),
    }, true);
  },

  async listTinyCloudManageKeyApps(): Promise<TinyCloudManageKeyAppsResponse> {
    return fetchAPI('/api/account/tinycloud-apps');
  },

  async updateTinyCloudManageKeyApp(
    clientId: string, enabled: boolean, policyEpoch: number,
    passkeyAssertion?: ApprovalPasskeyAssertion,
  ): Promise<{
    clientId: string; enabled: boolean; status: string; policyEpoch: number;
  }> {
    return fetchAPI(`/api/account/tinycloud-apps/${encodeURIComponent(clientId)}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled, expectedEpoch: policyEpoch, passkeyAssertion }),
    }, true);
  },

  /** TC-3442: whether turning this app's signing on needs the passkey, with its challenge. */
  async tinyCloudManageKeyAppPasskey(clientId: string, enabled: boolean, policyEpoch: number): Promise<ApprovalPasskeyNeed> {
    return fetchAPI(`/api/account/tinycloud-apps/${encodeURIComponent(clientId)}/passkey`, {
      method: 'POST',
      body: JSON.stringify({ enabled, expectedEpoch: policyEpoch }),
    }, true);
  },

  async disconnectTinyCloudApp(clientId: string): Promise<{ clientId: string; disconnected: boolean }> {
    return fetchAPI(`/api/account/tinycloud-apps/${encodeURIComponent(clientId)}`, {
      method: 'DELETE',
    }, true);
  },

  async disconnectMcpApp(consentId: string): Promise<{ consentId: string; disconnected: boolean }> {
    return fetchAPI(`/api/account/tinycloud-apps/mcp/${encodeURIComponent(consentId)}`, {
      method: 'DELETE',
    }, true);
  },
  async disconnectIdentityApp(consentId: string): Promise<{ consentId: string; disconnected: boolean }> {
    return fetchAPI(`/api/account/tinycloud-apps/identity/${encodeURIComponent(consentId)}`, {
      method: 'DELETE',
    }, true);
  },

  async listRenewalLeases(): Promise<{ leases: RenewalLease[] }> {
    // A read, so an embedded frame (the in-app sign-out confirm) may send its token.
    return fetchAPI('/api/account/renewal-leases');
  },
  /**
   * Stop one lease. `{ walletMessage }` when an external wallet must sign the stop: call again with
   * `{ siwe: walletMessage, signature }`.
   */
  async stopRenewalLease(leaseCid: string, signed?: { siwe: string; signature: string }): Promise<{ stopped: true } | { walletMessage: string }> {
    const res = await fetch(`${API_URL}/api/account/renewal-leases/${encodeURIComponent(leaseCid)}/stop`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(signed ?? {}),
    });
    const body = await res.json().catch(() => null) as { stopped?: boolean; code?: string; siwe?: string; error?: string } | null;
    if (res.ok && body?.stopped === true) return { stopped: true };
    if (res.status === 409 && body?.code === 'wallet_required' && typeof body.siwe === 'string') return { walletMessage: body.siwe };
    throw Object.assign(new Error(typeof body?.error === 'string' ? body.error : `HTTP ${res.status}`), { code: body?.code, status: res.status });
  },
  /**
   * Stop every named lease that OpenKey's key signed, in one call. Wallet-signed ones come back `wallet_required`:
   * stop each with `stopRenewalLease` and its wallet's signature. A lease no longer renewing is in neither list.
   */
  async stopRenewalLeases(leaseCids: string[]): Promise<{ stopped: string[]; notStopped: Array<{ leaseCid: string; reason: 'wallet_required' | 'node_unavailable' }> }> {
    const res = await fetch(`${API_URL}/api/account/renewal-leases/stop`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ leaseCids }),
    });
    const body = await res.json().catch(() => null) as { stopped?: string[]; notStopped?: Array<{ leaseCid: string; reason: 'wallet_required' | 'node_unavailable' }>; error?: string; code?: string } | null;
    if (res.ok && Array.isArray(body?.stopped) && Array.isArray(body?.notStopped)) return { stopped: body.stopped, notStopped: body.notStopped };
    throw Object.assign(new Error(typeof body?.error === 'string' ? body.error : `HTTP ${res.status}`), { code: body?.code, status: res.status });
  },

  async getLinkChallenge(): Promise<{ message: string; nonce: string }> {
    return fetchAPI('/api/keys/link/challenge', {
      method: 'POST',
    });
  },

  async linkWallet(data: { address: string; signature: string; message: string; label?: string }): Promise<{ key: EthereumKey }> {
    return fetchAPI('/api/keys/link', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async listOrganizations(): Promise<{ organizations: OrganizationSummary[] }> {
    return fetchAPI('/api/organizations');
  },

  async createOrganization(name: string) {
    return fetchAPI<{ organization: { id: string; name: string; plan: 'FREE' } }>('/api/organizations', {
      method: 'POST', body: JSON.stringify({ name }),
    });
  },

  async listConsoleOrganizations(): Promise<{ organizations: OrganizationSummary[] }> {
    return fetchAPI('/api/organizations');
  },

  async getConsoleOverview(organizationId: string): Promise<ConsoleOverview> {
    return fetchAPI(`/api/console/organizations/${encodeURIComponent(organizationId)}/overview`);
  },

  async listConsoleMembers(organizationId: string): Promise<{ members: ConsoleMember[] }> {
    return fetchAPI(`/api/console/organizations/${encodeURIComponent(organizationId)}/members`);
  },

  async addConsoleAdmin(organizationId: string, address: string): Promise<{ member: ConsoleMember }> {
    return fetchAPI(`/api/console/organizations/${encodeURIComponent(organizationId)}/members`, {
      method: 'POST',
      body: JSON.stringify({ address }),
    });
  },

  async listConsoleApps(organizationId: string): Promise<{ apps: ConsoleApp[] }> {
    return fetchAPI(`/api/console/organizations/${encodeURIComponent(organizationId)}/apps`);
  },

  async createConsoleApp(
    organizationId: string,
    input: {
      name: string;
      redirectUris: string[];
      type?: 'spa' | 'native';
      uri?: string | null;
      icon?: string | null;
    },
  ): Promise<{ client: ConsoleApp }> {
    return fetchAPI(`/api/console/organizations/${encodeURIComponent(organizationId)}/apps`, {
      method: 'POST',
      body: JSON.stringify(input),
    });
  },

  async updateConsoleApp(
    organizationId: string,
    appId: string,
    input: {
      name?: string;
      redirectUris?: string[];
      type?: 'spa' | 'native';
      uri?: string | null;
      icon?: string | null;
      disabled?: boolean;
      tinycloudSessionOrigin?: string | null;
    },
  ): Promise<{ client: ConsoleApp }> {
    return fetchAPI(`/api/console/organizations/${encodeURIComponent(organizationId)}/apps/${encodeURIComponent(appId)}`, {
      method: 'PATCH',
      body: JSON.stringify(input),
    });
  },

  orgKeys: {
    async list(): Promise<{ keys: OrgKeyPickerItem[] }> {
      return fetchAPI('/api/org-keys', {}, true);
    },

    async get(keyId: string): Promise<{ key: OrgKeyPickerItem }> {
      return fetchAPI(`/api/org-keys/${encodeURIComponent(keyId)}`, {}, true);
    },

    async listGrants(keyId: string): Promise<{ grants: OrgKeyGrantItem[] }> {
      return fetchAPI(`/api/org-keys/${encodeURIComponent(keyId)}/grants`, {}, true);
    },

    async inviteAdmin(keyId: string, email: string): Promise<{
      grant: { id: string; keyId: string; role: 'ADMIN'; invitedEmail: string; invitedAt: string; acceptedAt: null };
      invite: { id: string; grantId: string; expiresAt: string };
    }> {
      return fetchAPI(`/api/org-keys/${encodeURIComponent(keyId)}/invites`, {
        method: 'POST',
        body: JSON.stringify({ email }),
      }, true);
    },

    async revokeGrant(keyId: string, grantId: string): Promise<{
      grant: { id: string; keyId: string; role: 'ADMIN'; revokedAt: string };
    }> {
      return fetchAPI(`/api/org-keys/${encodeURIComponent(keyId)}/grants/${encodeURIComponent(grantId)}/revoke`, {
        method: 'POST',
        body: JSON.stringify({}),
      }, true);
    },

    async inviteAcceptChallenge(token: string): Promise<OrgInviteChallengeResponse> {
      return fetchAPI('/api/org-keys/invites/accept-challenge', {
        method: 'POST',
        body: JSON.stringify({ token }),
      }, true);
    },

    async acceptInvite(input: { token: string; challengeNonce: string; assertion: unknown; acceptedTermsVersion?: string }): Promise<OrgInviteAcceptResponse> {
      return fetchAPI('/api/org-keys/invites/accept', {
        method: 'POST',
        body: JSON.stringify(input),
      }, true);
    },

    async signChallenge(keyId: string, input: { message: string; requestOrigin: string }): Promise<OrgSignChallengeResponse> {
      return fetchAPI(`/api/org-keys/${encodeURIComponent(keyId)}/sign-challenge`, {
        method: 'POST',
        body: JSON.stringify(input),
      }, true);
    },

    async sign(keyId: string, input: {
      nonce: string;
      message: string;
      assertion: unknown;
      requestOrigin: string;
      approvedConsentDigest: string;
    }): Promise<OrgSignResponse> {
      return fetchAPI(`/api/org-keys/${encodeURIComponent(keyId)}/sign`, {
        method: 'POST',
        body: JSON.stringify(input),
      }, true);
    },
  },

};
