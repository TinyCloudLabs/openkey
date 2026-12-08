import type { TermsStatus } from './terms';

export interface ApprovalBootstrapSession {
  session: {
    id: string;
    userId: string;
    expiresAt: string;
  };
  user: {
    id: string;
    email: string;
    name?: string;
  };
}

export interface ApprovalBootstrapRenewal {
  choice: 'finite' | 'leased';
  leaseLifetimeSeconds?: number;
}

export interface ApprovalBootstrapState {
  session: ApprovalBootstrapSession | null;
  terms: TermsStatus | null;
  keys?: Array<{
    id: string;
    address: string;
    publicKey: string;
    keyType: string;
    keyIndex: number;
    label: string | null;
    archivedAt?: string | null;
    createdAt: string;
    isPrimary: boolean;
  }>;
  prepared?: Record<string, unknown> | null;
  preparedKeyId?: string | null;
  preparedRenewal?: ApprovalBootstrapRenewal | null;
}

export interface ApprovalPreloadEntry {
  id: string;
  reference: string;
  response: Promise<Response>;
}

export interface ApprovalPreloadResult {
  ok: boolean;
  status: number;
  data: any;
}

declare global {
  interface Window {
    __openkeyApprovalPreload?: ApprovalPreloadEntry | null;
  }
}

const parsedPromises = new WeakMap<ApprovalPreloadEntry, Promise<ApprovalPreloadResult>>();

function readPreloadResult(entry: ApprovalPreloadEntry): Promise<ApprovalPreloadResult> {
  const existing = parsedPromises.get(entry);
  if (existing) return existing;
  const promise = entry.response.then(async (response) => ({
    ok: response.ok,
    status: response.status,
    data: await response.json().catch(() => null),
  }));
  // Share one parsed body promise across layout and delegate route without muting failures for direct callers.
  promise.catch(() => undefined);
  parsedPromises.set(entry, promise);
  return promise;
}

export function hasApprovalPreload(id?: string): boolean {
  if (typeof window === 'undefined') return false;
  const entry = window.__openkeyApprovalPreload;
  if (!entry) return false;
  return id === undefined || entry.id === id;
}

export function peekApprovalPreload(id?: string): Promise<ApprovalPreloadResult | null> {
  if (typeof window === 'undefined') return Promise.resolve(null);
  const entry = window.__openkeyApprovalPreload;
  if (!entry || (id !== undefined && entry.id !== id)) return Promise.resolve(null);
  return readPreloadResult(entry).catch(() => null);
}

export function consumeApprovalPreload(id: string, reference: string): Promise<ApprovalPreloadResult> | null {
  if (typeof window === 'undefined') return null;
  const entry = window.__openkeyApprovalPreload;
  if (!entry || entry.id !== id || entry.reference !== reference) return null;
  window.__openkeyApprovalPreload = null;
  return readPreloadResult(entry);
}

export function clearApprovalPreload(): void {
  if (typeof window === 'undefined') return;
  window.__openkeyApprovalPreload = null;
}
