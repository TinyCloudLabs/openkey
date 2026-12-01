import type { ConnectedIdentityApp, ConnectedMcpApp, TinyCloudManageKeyApp } from './api';
import { safeMcpIcon } from './connected-mcp-apps';
import { nodeHost, type RenewalLease } from './renewal-leases';

export interface RenewalLeaseBucket {
  /** Stable key for `(nodeOrigin, reason/app)`. */
  key: string;
  /** Newest active lease in this bucket, shown by default. */
  latest: RenewalLease;
  /** Older / superseded leases in the same bucket, collapsed behind "Show older". */
  older: RenewalLease[];
}

export interface AppAccessGroup {
  /** Stable group key derived from normalized origin host or clientId. */
  id: string;
  name: string;
  uri: string | null;
  host: string | null;
  icon: string | null;
  clientIds: string[];
  tinyCloudApps: TinyCloudManageKeyApp[];
  mcpApps: ConnectedMcpApp[];
  identityApps: ConnectedIdentityApp[];
  leaseBuckets: RenewalLeaseBucket[];
}

export interface AppsAndAccessView {
  groups: AppAccessGroup[];
  otherLeaseBuckets: RenewalLeaseBucket[];
}

export const appsAndAccessCopy = {
  title: 'Apps & Access',
  intro: 'Manage connected apps, signing access, and renewing permissions in one place.',
  loading: 'Loading apps and access...',
  empty: 'No connected apps or renewing permissions.',
  renewingHeading: 'Renewing permissions',
  otherRenewingHeading: 'Other renewing permissions',
  otherRenewingIntro: 'Standalone CLI or device permissions that renew automatically.',
  mcpBadge: 'MCP access',
  identitySummary: "Can see your OpenKey wallet address. Can't sign anything or use your TinyCloud data.",
  showOlder: (count: number) => `Show older (${count})`,
  hideOlder: 'Hide older',
} as const;

export function normalizeAppHost(uri: string | null | undefined, host?: string | null): string | null {
  if (uri) {
    try {
      const parsed = new URL(uri);
      if (parsed.host) return parsed.host.toLowerCase();
    } catch {
      // Fall through to host fallback.
    }
  }
  if (host) {
    const trimmed = host.trim().toLowerCase();
    if (trimmed) return trimmed;
  }
  return null;
}

function normalizeNodeOrigin(origin: string): string {
  try {
    return new URL(origin).origin.toLowerCase();
  } catch {
    return nodeHost(origin).trim().toLowerCase();
  }
}

export function leaseCandidateHosts(lease: RenewalLease): string[] {
  const hosts = new Set<string>();
  const domainMatch = /^([^\s/]+)\s+wants you to sign in with your Ethereum account:/m.exec(lease.grantSiwe);
  if (domainMatch?.[1]) hosts.add(domainMatch[1].toLowerCase());
  const uriMatch = /^URI:\s*(\S+)/m.exec(lease.grantSiwe);
  if (uriMatch?.[1]) {
    try {
      const parsed = new URL(uriMatch[1]);
      if ((parsed.protocol === 'https:' || parsed.protocol === 'http:') && parsed.host) {
        hosts.add(parsed.host.toLowerCase());
      }
    } catch {
      // Non-HTTP URI (for example ucan:...) carries no web origin.
    }
  }
  return [...hosts];
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function containsWholePhrase(haystack: string, needle: string): boolean {
  const trimmed = needle.trim();
  if (trimmed.length < 2) return false;
  const pattern = new RegExp(`(?<![a-z0-9])${escapeRegExp(trimmed)}(?![a-z0-9])`, 'i');
  return pattern.test(haystack);
}

function matchLeaseToGroup(lease: RenewalLease, groups: readonly AppAccessGroup[]): AppAccessGroup | null {
  if (groups.length === 0) return null;

  // 1. Exact origin/host match from the signed SIWE domain or HTTP(S) URI.
  const candidates = leaseCandidateHosts(lease);
  if (candidates.length > 0) {
    const byHost = groups.find((group) => group.host !== null && candidates.includes(group.host));
    if (byHost) return byHost;
  }

  // 2. Match against reason text by host or whole app name (preferring the longest name match).
  const reason = lease.reason?.trim();
  if (reason) {
    const lowerReason = reason.toLowerCase();
    const byReasonHost = groups.find((group) => group.host !== null && lowerReason.includes(group.host));
    if (byReasonHost) return byReasonHost;

    let bestMatch: AppAccessGroup | null = null;
    for (const group of groups) {
      if (containsWholePhrase(reason, group.name)) {
        if (!bestMatch || group.name.length > bestMatch.name.length) bestMatch = group;
      }
    }
    if (bestMatch) return bestMatch;
  }

  return null;
}

export function collapseRenewalLeases(leases: readonly RenewalLease[] | null | undefined, appKey?: string): RenewalLeaseBucket[] {
  const list = Array.isArray(leases) ? leases : [];
  const sorted = [...list].sort((a, b) => {
    const approvedDiff = Date.parse(b.approvedAt) - Date.parse(a.approvedAt);
    if (!Number.isNaN(approvedDiff) && approvedDiff !== 0) return approvedDiff;
    const expiresDiff = Date.parse(b.leaseExpiresAt) - Date.parse(a.leaseExpiresAt);
    if (!Number.isNaN(expiresDiff) && expiresDiff !== 0) return expiresDiff;
    return a.leaseCid.localeCompare(b.leaseCid);
  });

  const buckets = new Map<string, RenewalLeaseBucket>();
  for (const lease of sorted) {
    const originKey = normalizeNodeOrigin(lease.nodeOrigin);
    const reasonKey = lease.reason?.trim().toLowerCase() || (appKey ? `app:${appKey}` : '');
    const key = `${originKey}::${reasonKey}`;
    const existing = buckets.get(key);
    if (existing) {
      existing.older.push(lease);
    } else {
      buckets.set(key, { key, latest: lease, older: [] });
    }
  }
  return [...buckets.values()];
}

export function buildAppsAndAccessView(input: {
  tinyCloudApps?: readonly TinyCloudManageKeyApp[] | null;
  mcpApps?: readonly ConnectedMcpApp[] | null;
  identityApps?: readonly ConnectedIdentityApp[] | null;
  renewalLeases?: readonly RenewalLease[] | null;
}): AppsAndAccessView {
  const tinyCloudApps = Array.isArray(input.tinyCloudApps) ? input.tinyCloudApps : [];
  const mcpApps = Array.isArray(input.mcpApps) ? input.mcpApps : [];
  const identityApps = Array.isArray(input.identityApps) ? input.identityApps : [];
  const renewalLeases = Array.isArray(input.renewalLeases) ? input.renewalLeases : [];
  const groups: AppAccessGroup[] = [];

  function findOrCreateGroup(entry: {
    clientId: string;
    name: string;
    uri: string | null;
    host?: string | null;
    icon: string | null;
  }): AppAccessGroup {
    const normalizedHost = normalizeAppHost(entry.uri, entry.host);
    const safeIcon = safeMcpIcon(entry.icon);
    let group = groups.find((candidate) => candidate.clientIds.includes(entry.clientId));
    if (!group && normalizedHost) {
      group = groups.find((candidate) => candidate.host === normalizedHost);
    }
    if (group) {
      if (!group.clientIds.includes(entry.clientId)) group.clientIds.push(entry.clientId);
      if (!group.uri && entry.uri) group.uri = entry.uri;
      if (!group.host && normalizedHost) group.host = normalizedHost;
      if (!group.icon && safeIcon) group.icon = safeIcon;
      return group;
    }
    const created: AppAccessGroup = {
      id: normalizedHost ? `origin:${normalizedHost}` : `client:${entry.clientId}`,
      name: entry.name || entry.clientId,
      uri: entry.uri,
      host: normalizedHost,
      icon: safeIcon,
      clientIds: [entry.clientId],
      tinyCloudApps: [],
      mcpApps: [],
      identityApps: [],
      leaseBuckets: [],
    };
    groups.push(created);
    return created;
  }

  for (const app of tinyCloudApps) {
    findOrCreateGroup({ clientId: app.clientId, name: app.name, uri: app.uri, icon: app.icon }).tinyCloudApps.push(app);
  }
  for (const app of mcpApps) {
    findOrCreateGroup({ clientId: app.clientId, name: app.name, uri: app.uri, host: app.host, icon: app.icon }).mcpApps.push(app);
  }
  for (const app of identityApps) {
    findOrCreateGroup({ clientId: app.clientId, name: app.name, uri: app.uri, host: app.host, icon: app.icon }).identityApps.push(app);
  }

  const matchedLeases = new Map<string, RenewalLease[]>();
  const unmatchedLeases: RenewalLease[] = [];

  for (const lease of renewalLeases) {
    const matched = matchLeaseToGroup(lease, groups);
    if (matched) {
      const bucket = matchedLeases.get(matched.id) ?? [];
      bucket.push(lease);
      matchedLeases.set(matched.id, bucket);
    } else {
      unmatchedLeases.push(lease);
    }
  }

  for (const group of groups) {
    const leases = matchedLeases.get(group.id);
    if (leases && leases.length > 0) {
      group.leaseBuckets = collapseRenewalLeases(leases, group.id);
    }
  }

  return {
    groups,
    otherLeaseBuckets: collapseRenewalLeases(unmatchedLeases),
  };
}
