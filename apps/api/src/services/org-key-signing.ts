import { createHash } from 'node:crypto';
import { parseVerifiedRecapFromSiwe } from '@tinycloud/node-sdk-wasm';
import { messageAsksSiteErase, parseEncryptionResource, parseSiweFields } from '@openkey/capability-review';
import { getAddress } from 'viem';
import { strictJson } from './issuer-jws';
import { checkSiweOrigin, decodeHexUtf8, isSiweShaped } from './siwe-origin';

// Allowed requesting origins for org-key signing (K1 D3 / D4.1).
export const ORG_KEY_ORIGIN = 'https://credentials.org';
export const ORG_KEY_ORIGINS: readonly string[] = [ORG_KEY_ORIGIN];

export const ORG_ISSUER_AUTHORIZATION_PREFIX = 'tinycloud.org-issuer-authorization/';
export const ORG_ISSUER_AUTHORIZATION_TYPE = 'tinycloud.org-issuer-authorization/v1';
export const ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE = 'org_issuer_authorization_personal_key_refused';
export const ORG_ISSUER_AUTH_PERSONAL_REFUSAL_MESSAGE =
  'Organization issuer authorization statements can only be signed by an organization key.';

const ORG_ID_PATTERN = /^o[a-z2-7]{26}$/;
const HANDLE_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const RESERVED_HANDLES = new Set([
  'issuer', 'orgs', 'witness', 'control', 'account', 'www', 'api', 'app', 'admin', 'mail', 'email',
  'smtp', 'mx', 'auth', 'login', 'id', 'oauth', 'openkey', 'tinycloud-internal', 'status', 'docs',
  'cdn', 'static', 'assets', 'pages', 'billing', 'pay', 'support', 'help', 'security', 'abuse',
  'postmaster', 'hostmaster', 'webmaster', 'root', 'ns', 'ns1', 'ns2', 'dns', 'test', 'staging', 'dev', 'preview',
]);

const PRINTABLE_ASCII_LINE = /^[\x20-\x7e]*$/;
const RFC3339_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.(\d{1,3}))?Z$/;
const BASE64URL_32_BYTES = /^[A-Za-z0-9_-]{43}$/;
const HEX_NONCE = /^[0-9a-fA-F]{32,128}$/;
const POSITIVE_INT = /^[1-9][0-9]*$/;
const MAX_UINT32 = 0xffff_ffff;
const UCAN_REVOCATION_URI = /^ucan:b[a-z2-7]{58,118}$/;
const POLICY_RULE_DIGEST = /^[A-Za-z0-9_-]{32,128}$/;
const ADDRESS_SEGMENT = /^0x[0-9a-fA-F]{40}$/;

const ADMIN_DELEGATION_MAX_MS = 30 * 86_400 * 1000;
const RENEWAL_DELEGATION_MAX_MS = 365 * 86_400 * 1000;

const ALLOWED_VCTS = new Set(['opencredentials.org-membership/v1']);
const FREE_PROFILE = 'tinycloud.org-membership-free/v1';
const PAID_PROFILE = 'tinycloud.org-membership/v1';

const ALLOWED_SQL_NAMED_STATEMENTS = new Set(['list_shares', 'get_share', 'insert_share', 'delete_any_share']);
const ALLOWED_SQL_READ_STATEMENTS = new Set(['list_shares', 'get_share']);

const KV_READ_ABILITIES = new Set(['tinycloud.kv/get', 'tinycloud.kv/list', 'tinycloud.kv/metadata']);
const HOOKS_ABILITIES = new Set(['tinycloud.hooks/register', 'tinycloud.hooks/subscribe']);

export type OrgKeySigningContext = {
  keyId: string;
  address: string;
  orgId: string;
  orgName: string;
  controllerDid: string;
  handle?: string | null;
  tier?: string | null;
};

export type IssuerAuthorizationConsent = {
  kind: 'issuer_authorization';
  action: 'authorize' | 'retire' | 'revoke';
  headline: 'AUTHORISE' | 'RETIRE' | 'REVOKE';
  summary: string;
  org: { orgId: string; slug: string; orgName: string };
  controller: string;
  issuerDid: string;
  kid: string;
  verifiedOrigin: string;
  seq: number;
  validity: { notBefore: string } | { retiredAt: string } | { notAfter: string };
  ownerConfirmationRequired?: boolean;
};

export type OrgSpaceCapabilitySummary = {
  resource: string;
  abilities: string[];
  description: string;
};

export type OrgSpaceSiweConsent = {
  kind: 'org_space_siwe';
  action: 'host_space' | 'delegate_admin' | 'delegate_renewal' | 'revoke_delegation' | 'org_space_access';
  headline: string;
  summary: string;
  org: { orgId: string; slug: string | null; orgName: string };
  space: string;
  domain: string;
  uri: string;
  verifiedOrigin: string;
  issuedAt: string;
  expiresAt: string;
  capabilities: OrgSpaceCapabilitySummary[];
};

export type OrgKeyConsent = IssuerAuthorizationConsent | OrgSpaceSiweConsent;

export type OrgKeyMessageClassification =
  | {
      ok: true;
      kind: 'issuer_authorization' | 'org_space_siwe';
      action: string;
      summary: string;
      consent: OrgKeyConsent;
      consentDigest: string;
    }
  | { ok: false; refusal: string; message: string };

/** Checks whether text (directly or decoded from 0x UTF-8 hex) carries the org issuer statement prefix. */
export function containsOrgIssuerAuthorizationPrefix(value: unknown): boolean {
  if (typeof value !== 'string' || value.length === 0) return false;
  if (value.includes(ORG_ISSUER_AUTHORIZATION_PREFIX)) return true;
  const decoded = decodeHexUtf8(value);
  return decoded !== null && decoded.includes(ORG_ISSUER_AUTHORIZATION_PREFIX);
}

/** Recursively scans structured inputs (such as EIP-712 typed data or permission lists) for the org prefix. */
export function objectContainsOrgIssuerAuthorizationPrefix(value: unknown, depth = 0): boolean {
  if (depth > 16 || value === null || value === undefined) return false;
  if (typeof value === 'string') return containsOrgIssuerAuthorizationPrefix(value);
  if (typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    return value.some((item) => objectContainsOrgIssuerAuthorizationPrefix(item, depth + 1));
  }
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    if (containsOrgIssuerAuthorizationPrefix(key)) return true;
    if (objectContainsOrgIssuerAuthorizationPrefix(item, depth + 1)) return true;
  }
  return false;
}

export function isValidOrgHandle(value: string): boolean {
  return typeof value === 'string'
    && value.length >= 2
    && value.length <= 63
    && HANDLE_PATTERN.test(value)
    && !value.includes('--')
    && !RESERVED_HANDLES.has(value)
    && !ORG_ID_PATTERN.test(value);
}

/** Exact origins from which this org key accepts signing requests (no wildcards). */
export function allowedOrgSigningOrigins(orgKey?: Pick<OrgKeySigningContext, 'handle' | 'tier'>): string[] {
  const origins = [...ORG_KEY_ORIGINS];
  if (orgKey?.tier === 'paid' && typeof orgKey.handle === 'string' && isValidOrgHandle(orgKey.handle)) {
    origins.push(`https://${orgKey.handle}.credentials.org`);
  }
  return origins;
}

function isExactCanonicalHttpsOrigin(origin: string): boolean {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  return url.protocol === 'https:' && !url.username && !url.password && url.origin === origin;
}

/**
 * Resolves the verified requesting origin for an org signing request.
 * Direct callers must send an allowed Credentials origin in `Origin`; OpenKey's own
 * web UI (`Origin` === non-empty `webauthnOrigin`) must supply an allowed `requestOrigin`.
 */
export function resolveOrgSigningOrigin(input: {
  headerOrigin: string | undefined;
  requestOrigin?: unknown;
  webauthnOrigin?: string;
  orgKey?: Pick<OrgKeySigningContext, 'handle' | 'tier'>;
}): string | null {
  const headerOrigin = input.headerOrigin;
  if (!headerOrigin || headerOrigin === 'null') return null;

  const allowed = allowedOrgSigningOrigins(input.orgKey);
  if (allowed.includes(headerOrigin) && isExactCanonicalHttpsOrigin(headerOrigin)) {
    if (input.requestOrigin !== undefined && input.requestOrigin !== headerOrigin) return null;
    return headerOrigin;
  }

  if (input.webauthnOrigin && input.webauthnOrigin.length > 0 && headerOrigin === input.webauthnOrigin) {
    if (
      typeof input.requestOrigin === 'string'
      && allowed.includes(input.requestOrigin)
      && isExactCanonicalHttpsOrigin(input.requestOrigin)
    ) {
      return input.requestOrigin;
    }
  }

  return null;
}

/** Deterministic RFC 8785 JCS serializer for JSON objects, arrays, strings, numbers, booleans, and null. */
export function canonicalJcs(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('Non-finite JSON number');
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJcs(item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = keys
      .filter((key) => record[key] !== undefined)
      .map((key) => `${JSON.stringify(key)}:${canonicalJcs(record[key])}`);
    return `{${entries.join(',')}}`;
  }
  throw new Error('Unsupported JSON value');
}

function refuse(refusal: string, message: string): OrgKeyMessageClassification {
  return { ok: false, refusal, message };
}

function digestConsent(consent: OrgKeyConsent): string {
  return createHash('sha256').update(canonicalJcs(consent), 'utf8').digest('hex');
}

function isValidRfc3339Utc(value: string): boolean {
  const match = RFC3339_UTC.exec(value);
  if (!match) return false;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return false;
  const iso = new Date(ms).toISOString();
  if (iso.slice(0, 19) !== value.slice(0, 19)) return false;
  if (match[1] !== undefined) {
    const padded = match[1].padEnd(3, '0');
    return iso.slice(20, 23) === padded;
  }
  return true;
}

type IssuerStatementAction = 'authorize' | 'retire' | 'revoke';

const ISSUER_HEADLINES: Record<IssuerStatementAction, string> = {
  authorize: 'credentials.org asks your org key to AUTHORISE an issuing key.',
  retire: 'credentials.org asks your org key to RETIRE an issuing key (it stops issuing; existing credentials keep working).',
  revoke: 'credentials.org asks your org key to REVOKE an issuing key (STOP issuing now; ask TinyCloud to invalidate its credentials).',
};

function renderIssuerStatementText(obj: {
  action: IssuerStatementAction;
  slug: string;
  orgId: string;
  controller: string;
  issuerDid: string;
  kid: string;
  publicKey?: string;
  vcts?: string[];
  profiles?: string[];
  notBefore?: string;
  retiredAt?: string;
  notAfter?: string;
  audience: string;
  seq: number;
  nonce: string;
}, digest: string): string {
  const lines: string[] = [
    ISSUER_HEADLINES[obj.action],
    '',
    `Action: ${obj.action}`,
    `Org: ${obj.slug} (${obj.orgId})`,
    `Controller: ${obj.controller}`,
    `Issuer: ${obj.issuerDid}`,
    `Key id: ${obj.kid}`,
  ];
  if (obj.action === 'authorize') {
    lines.push(
      `Public key: ${obj.publicKey}`,
      `Credential types: ${obj.vcts!.join(', ')}`,
      `Profiles: ${obj.profiles!.join(', ')}`,
      `From: ${obj.notBefore}`,
    );
  } else if (obj.action === 'retire') {
    lines.push(`Retire at: ${obj.retiredAt}`);
  } else {
    lines.push(`Invalidate at: ${obj.notAfter}`);
  }
  lines.push(
    `Audience: ${obj.audience}`,
    `Sequence: ${obj.seq}`,
    `Nonce: ${obj.nonce}`,
    `Statement: ${ORG_ISSUER_AUTHORIZATION_TYPE} ${digest}`,
  );
  return lines.join('\n');
}

function classifyIssuerAuthorizationStatement(
  message: string,
  orgKey: OrgKeySigningContext,
  verifiedOrigin: string,
): OrgKeyMessageClassification {
  if (message.includes('\r')) {
    return refuse('issuer_statement_invalid', 'Issuer authorization statement contains invalid line endings');
  }
  const lines = message.split('\n');
  if (!lines.every((line) => PRINTABLE_ASCII_LINE.test(line))) {
    return refuse('issuer_statement_invalid', 'Issuer authorization statement contains forbidden characters');
  }
  if (lines.length < 12 || lines[1] !== '') {
    return refuse('issuer_statement_invalid', 'Issuer authorization statement shape is invalid');
  }

  let action: IssuerStatementAction | null = null;
  if (lines[0] === ISSUER_HEADLINES.authorize) action = 'authorize';
  else if (lines[0] === ISSUER_HEADLINES.retire) action = 'retire';
  else if (lines[0] === ISSUER_HEADLINES.revoke) action = 'revoke';
  if (!action) {
    return refuse('issuer_statement_invalid', 'Issuer authorization headline is invalid');
  }

  const expectedLabels =
    action === 'authorize'
      ? ['Action', 'Org', 'Controller', 'Issuer', 'Key id', 'Public key', 'Credential types', 'Profiles', 'From', 'Audience', 'Sequence', 'Nonce', 'Statement']
      : action === 'retire'
        ? ['Action', 'Org', 'Controller', 'Issuer', 'Key id', 'Retire at', 'Audience', 'Sequence', 'Nonce', 'Statement']
        : ['Action', 'Org', 'Controller', 'Issuer', 'Key id', 'Invalidate at', 'Audience', 'Sequence', 'Nonce', 'Statement'];

  const bodyLines = lines.slice(2);
  if (bodyLines.length !== expectedLabels.length) {
    return refuse('issuer_statement_invalid', 'Issuer authorization statement fields do not match the expected shape');
  }

  const fields = new Map<string, string>();
  for (let i = 0; i < expectedLabels.length; i++) {
    const label = expectedLabels[i]!;
    const prefix = `${label}: `;
    const line = bodyLines[i]!;
    if (!line.startsWith(prefix)) {
      return refuse('issuer_statement_invalid', `Issuer authorization statement line ${label} is missing or out of order`);
    }
    fields.set(label, line.slice(prefix.length));
  }

  if (fields.get('Action') !== action) {
    return refuse('issuer_statement_invalid', 'Issuer authorization Action field mismatch');
  }

  const orgLine = fields.get('Org') ?? '';
  const orgMatch = /^([a-z0-9-]+) \((o[a-z2-7]{26})\)$/.exec(orgLine);
  if (!orgMatch) {
    return refuse('issuer_statement_invalid', 'Issuer authorization Org field is malformed');
  }
  const [, slug, orgId] = orgMatch;
  if (!slug || !orgId || !isValidOrgHandle(slug) || orgId !== orgKey.orgId) {
    return refuse('issuer_statement_org_mismatch', 'Issuer authorization orgId does not match this org key');
  }
  if (!orgKey.handle || slug !== orgKey.handle) {
    return refuse('issuer_statement_org_mismatch', 'Issuer authorization slug does not match this org key');
  }

  let expectedController: string;
  try {
    expectedController = `did:pkh:eip155:1:${getAddress(orgKey.address)}`;
  } catch {
    return refuse('issuer_statement_controller_mismatch', 'Org key controller address is invalid');
  }
  const controller = fields.get('Controller') ?? '';
  if (controller !== orgKey.controllerDid || controller !== expectedController) {
    return refuse('issuer_statement_controller_mismatch', 'Issuer authorization controller does not match this org key');
  }

  const expectedIssuerDid = `did:web:${orgKey.orgId}.orgs.credentials.org`;
  const issuerDid = fields.get('Issuer') ?? '';
  if (issuerDid !== expectedIssuerDid) {
    return refuse('issuer_statement_issuer_mismatch', 'Issuer authorization issuerDid does not match this org key');
  }

  const kid = fields.get('Key id') ?? '';
  const kidPrefix = `${expectedIssuerDid}#issuing-`;
  if (!kid.startsWith(kidPrefix)) {
    return refuse('issuer_statement_invalid', 'Issuer authorization key id is invalid');
  }
  const versionRaw = kid.slice(kidPrefix.length);
  if (!POSITIVE_INT.test(versionRaw) || Number(versionRaw) > MAX_UINT32) {
    return refuse('issuer_statement_invalid', 'Issuer authorization key version is invalid');
  }

  const audience = fields.get('Audience') ?? '';
  if (audience !== verifiedOrigin) {
    return refuse('issuer_statement_audience_mismatch', 'Issuer authorization audience does not match the requesting origin');
  }

  const seqRaw = fields.get('Sequence') ?? '';
  if (!POSITIVE_INT.test(seqRaw)) {
    return refuse('issuer_statement_invalid', 'Issuer authorization sequence is invalid');
  }
  const seq = Number(seqRaw);
  if (!Number.isSafeInteger(seq) || seq < 1) {
    return refuse('issuer_statement_invalid', 'Issuer authorization sequence is invalid');
  }

  const nonce = fields.get('Nonce') ?? '';
  if (!HEX_NONCE.test(nonce)) {
    return refuse('issuer_statement_invalid', 'Issuer authorization nonce is invalid');
  }

  const statementLine = fields.get('Statement') ?? '';
  const stmtPrefix = `${ORG_ISSUER_AUTHORIZATION_TYPE} `;
  if (!statementLine.startsWith(stmtPrefix)) {
    return refuse('issuer_statement_invalid', 'Issuer authorization statement digest header is invalid');
  }
  const providedDigest = statementLine.slice(stmtPrefix.length);

  let jcsObject: Record<string, unknown>;
  let validity: IssuerAuthorizationConsent['validity'];

  if (action === 'authorize') {
    const publicKey = fields.get('Public key') ?? '';
    if (!BASE64URL_32_BYTES.test(publicKey)) {
      return refuse('issuer_statement_invalid', 'Issuer authorization publicKey must be canonical base64url (32 bytes)');
    }
    const pkBytes = Buffer.from(publicKey, 'base64url');
    if (pkBytes.length !== 32 || pkBytes.toString('base64url') !== publicKey) {
      return refuse('issuer_statement_invalid', 'Issuer authorization publicKey encoding is non-canonical');
    }

    const vcts = (fields.get('Credential types') ?? '').split(', ');
    if (vcts.length !== 1 || !ALLOWED_VCTS.has(vcts[0]!)) {
      return refuse('issuer_statement_invalid', 'Issuer authorization credential types are invalid');
    }

    const expectedProfile = orgKey.tier === 'paid' ? PAID_PROFILE : FREE_PROFILE;
    const profiles = (fields.get('Profiles') ?? '').split(', ');
    if (profiles.length !== 1 || profiles[0] !== expectedProfile) {
      return refuse('issuer_statement_profile_mismatch', 'Issuer authorization profile does not match organization tier');
    }

    const notBefore = fields.get('From') ?? '';
    if (!isValidRfc3339Utc(notBefore)) {
      return refuse('issuer_statement_invalid', 'Issuer authorization From timestamp must be RFC 3339 UTC');
    }

    jcsObject = {
      type: ORG_ISSUER_AUTHORIZATION_TYPE,
      action,
      orgId,
      slug,
      controller,
      issuerDid,
      kid,
      alg: 'EdDSA',
      publicKey,
      vcts,
      profiles,
      notBefore,
      seq,
      audience,
      nonce,
    };
    validity = { notBefore };
  } else if (action === 'retire') {
    const retiredAt = fields.get('Retire at') ?? '';
    if (!isValidRfc3339Utc(retiredAt)) {
      return refuse('issuer_statement_invalid', 'Issuer authorization Retire at timestamp must be RFC 3339 UTC');
    }
    jcsObject = {
      type: ORG_ISSUER_AUTHORIZATION_TYPE,
      action,
      orgId,
      slug,
      controller,
      issuerDid,
      kid,
      retiredAt,
      seq,
      audience,
      nonce,
    };
    validity = { retiredAt };
  } else {
    const notAfter = fields.get('Invalidate at') ?? '';
    if (!isValidRfc3339Utc(notAfter)) {
      return refuse('issuer_statement_invalid', 'Issuer authorization Invalidate at timestamp must be RFC 3339 UTC');
    }
    jcsObject = {
      type: ORG_ISSUER_AUTHORIZATION_TYPE,
      action,
      orgId,
      slug,
      controller,
      issuerDid,
      kid,
      notAfter,
      seq,
      audience,
      nonce,
    };
    validity = { notAfter };
  }

  const expectedDigest = createHash('sha256')
    .update(`${ORG_ISSUER_AUTHORIZATION_TYPE}\0`, 'utf8')
    .update(canonicalJcs(jcsObject), 'utf8')
    .digest('base64url');
  if (providedDigest !== expectedDigest) {
    return refuse('issuer_statement_digest_mismatch', 'Issuer authorization statement digest does not match parsed fields');
  }

  const rebuilt = renderIssuerStatementText(
    {
      action,
      slug,
      orgId,
      controller,
      issuerDid,
      kid,
      publicKey: typeof jcsObject.publicKey === 'string' ? jcsObject.publicKey : undefined,
      vcts: Array.isArray(jcsObject.vcts) ? (jcsObject.vcts as string[]) : undefined,
      profiles: Array.isArray(jcsObject.profiles) ? (jcsObject.profiles as string[]) : undefined,
      notBefore: typeof jcsObject.notBefore === 'string' ? jcsObject.notBefore : undefined,
      retiredAt: typeof jcsObject.retiredAt === 'string' ? jcsObject.retiredAt : undefined,
      notAfter: typeof jcsObject.notAfter === 'string' ? jcsObject.notAfter : undefined,
      audience,
      seq,
      nonce,
    },
    expectedDigest,
  );
  if (rebuilt !== message) {
    return refuse('issuer_statement_byte_mismatch', 'Issuer authorization text does not match canonical rendering');
  }

  const headline: IssuerAuthorizationConsent['headline'] =
    action === 'authorize' ? 'AUTHORISE' : action === 'retire' ? 'RETIRE' : 'REVOKE';
  const orgLabel = orgKey.orgName ? `${orgKey.orgName} (${slug})` : slug;
  const summary =
    action === 'authorize'
      ? `Authorise issuing key ${kid} for ${orgLabel} from ${(validity as { notBefore: string }).notBefore}`
      : action === 'retire'
        ? `Retire issuing key ${kid} for ${orgLabel} at ${(validity as { retiredAt: string }).retiredAt} (stops new issuance; existing credentials remain valid)`
        : `Revoke issuing key ${kid} for ${orgLabel} (stops signing now; invalidating members' credentials at ${(validity as { notAfter: string }).notAfter} requires owner confirmation)`;

  const consent: IssuerAuthorizationConsent = {
    kind: 'issuer_authorization',
    action,
    headline,
    summary,
    org: { orgId, slug, orgName: orgKey.orgName },
    controller,
    issuerDid,
    kid,
    verifiedOrigin,
    seq,
    validity,
    ...(action === 'revoke' ? { ownerConfirmationRequired: true } : {}),
  };

  return {
    ok: true,
    kind: 'issuer_authorization',
    action: `${headline.toLowerCase()} issuing key`,
    summary,
    consent,
    consentDigest: digestConsent(consent),
  };
}

function decodeStrictBase64UrlUtf8(encoded: string): string | null {
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) return null;
  const bytes = Buffer.from(encoded, 'base64url');
  if (bytes.length === 0 || bytes.toString('base64url') !== encoded) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function isSafeOrgSubPath(subPath: string): boolean {
  if (!/^[\x21-\x7e]*$/.test(subPath)) return false;
  if (subPath.includes('\\') || subPath.includes('%') || subPath.includes('//')) return false;
  if (subPath.startsWith('/')) return false;
  const segments = subPath.split('/');
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    if (seg === '.' || seg === '..') return false;
    if (i < segments.length - 1 && seg === '') return false;
  }
  return true;
}

function isValidSqlStatementsCaveat(caveats: unknown[], allowedStatements: Set<string>): boolean {
  if (caveats.length === 0) return false;
  for (const item of caveats) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return false;
    const keys = Object.keys(item as Record<string, unknown>);
    if (keys.length !== 1 || keys[0] !== 'statements') return false;
    const rawStatements = (item as Record<string, unknown>).statements;
    let names: string[];
    if (Array.isArray(rawStatements)) {
      if (!rawStatements.every((s): s is string => typeof s === 'string')) return false;
      names = rawStatements;
    } else if (rawStatements && typeof rawStatements === 'object') {
      names = Object.keys(rawStatements as Record<string, unknown>);
    } else {
      return false;
    }
    if (names.length === 0) return false;
    if (!names.every((name) => allowedStatements.has(name))) return false;
  }
  return true;
}

function isValidSqlReadCaveats(caveats: unknown[]): boolean {
  if (caveats.length === 0) return false;
  for (const item of caveats) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return false;
    const keys = Object.keys(item as Record<string, unknown>);
    if (keys.length === 0) continue;
    if (!isValidSqlStatementsCaveat([item], ALLOWED_SQL_READ_STATEMENTS)) return false;
  }
  return true;
}

function validateOrgSpaceRecapEntry(
  resourceUri: string,
  abilityMap: Record<string, unknown>,
  orgEip55: string,
):
  | {
      ok: true;
      abilities: string[];
      description: string;
      hasHost: boolean;
      hasRevoke: boolean;
      isPureRenewalRule: boolean;
      hasAdminWork: boolean;
    }
  | { ok: false; refusal: string; message: string } {
  const orgSpace = `tinycloud:pkh:eip155:1:${orgEip55}:org`;
  const orgDid = `did:pkh:eip155:1:${orgEip55}`;
  const orgEncNetwork = `urn:tinycloud:encryption:${orgDid}:org`;
  const abilities = Object.keys(abilityMap);
  if (abilities.length === 0) {
    return { ok: false, refusal: 'org_space_recap_invalid', message: 'ReCap resource has no abilities' };
  }

  for (const ability of abilities) {
    if (ability.startsWith('tinycloud.credentials/')) {
      return {
        ok: false,
        refusal: 'credentials_capability_refused',
        message: 'Org keys cannot sign tinycloud.credentials/* capabilities',
      };
    }
    if (!Array.isArray(abilityMap[ability])) {
      return { ok: false, refusal: 'org_space_recap_invalid', message: 'ReCap caveats must be arrays' };
    }
  }

  if (resourceUri === orgEncNetwork || resourceUri.startsWith(`${orgEncNetwork}/`)) {
    const parsedEnc = parseEncryptionResource(resourceUri);
    if (!parsedEnc || parsedEnc.ownerDid !== orgDid || parsedEnc.network !== 'org') {
      return {
        ok: false,
        refusal: 'org_space_outside_org_refused',
        message: 'Encryption resource is outside this organization space',
      };
    }
    if (!abilities.every((ability) => ability === 'tinycloud.encryption/decrypt')) {
      return {
        ok: false,
        refusal: 'org_space_capability_refused',
        message: 'Only tinycloud.encryption/decrypt is allowed on the org encryption network',
      };
    }
    return {
      ok: true,
      abilities,
      description: 'Decrypt encrypted shares in the org network',
      hasHost: false,
      hasRevoke: false,
      isPureRenewalRule: false,
      hasAdminWork: true,
    };
  }

  if (resourceUri !== orgSpace && !resourceUri.startsWith(`${orgSpace}/`)) {
    return {
      ok: false,
      refusal: 'org_space_outside_org_refused',
      message: 'ReCap resource targets a space outside this organization',
    };
  }

  const rest = resourceUri === orgSpace ? '' : resourceUri.slice(orgSpace.length + 1);
  if (rest !== '' && !isSafeOrgSubPath(rest)) {
    return {
      ok: false,
      refusal: 'org_space_capability_refused',
      message: 'ReCap resource path contains disallowed segments',
    };
  }

  if (rest === '') {
    let hasHost = false;
    let hasRevoke = false;
    let hasPolicy = false;
    for (const ability of abilities) {
      if (ability === 'tinycloud.space/host') hasHost = true;
      else if (ability === 'tinycloud.delegation/revoke') hasRevoke = true;
      else if (ability === 'tinycloud.policy/register') hasPolicy = true;
      else {
        return {
          ok: false,
          refusal: 'org_space_capability_refused',
          message: `Ability ${ability} is not permitted on the bare org space resource`,
        };
      }
    }
    return {
      ok: true,
      abilities,
      description: hasHost && !hasRevoke && !hasPolicy
        ? 'Host organization space'
        : hasRevoke && !hasHost && !hasPolicy
          ? 'Revoke delegations in the organization space'
          : 'Manage organization space configuration and policies',
      hasHost,
      hasRevoke,
      isPureRenewalRule: false,
      hasAdminWork: hasPolicy,
    };
  }

  const firstSlash = rest.indexOf('/');
  const serviceSeg = firstSlash < 0 ? rest : rest.slice(0, firstSlash);
  const subPath = firstSlash < 0 ? '' : rest.slice(firstSlash + 1);

  if (serviceSeg === 'space') {
    if (subPath !== '' || !abilities.every((a) => a === 'tinycloud.space/host')) {
      return { ok: false, refusal: 'org_space_capability_refused', message: 'Invalid space capability target' };
    }
    return {
      ok: true,
      abilities,
      description: 'Host organization space',
      hasHost: true,
      hasRevoke: false,
      isPureRenewalRule: false,
      hasAdminWork: false,
    };
  }

  if (serviceSeg === 'delegation') {
    if (subPath !== '' || !abilities.every((a) => a === 'tinycloud.delegation/revoke')) {
      return { ok: false, refusal: 'org_space_capability_refused', message: 'Invalid delegation capability target' };
    }
    return {
      ok: true,
      abilities,
      description: 'Revoke delegations in the organization space',
      hasHost: false,
      hasRevoke: true,
      isPureRenewalRule: false,
      hasAdminWork: false,
    };
  }

  if (serviceSeg === 'encryption') {
    if ((subPath !== '' && !subPath.startsWith('shared/')) || !abilities.every((a) => a === 'tinycloud.encryption/decrypt')) {
      return { ok: false, refusal: 'org_space_capability_refused', message: 'Invalid org encryption capability' };
    }
    return {
      ok: true,
      abilities,
      description: 'Decrypt encrypted shares in the org space',
      hasHost: false,
      hasRevoke: false,
      isPureRenewalRule: false,
      hasAdminWork: true,
    };
  }

  if (serviceSeg === 'policy') {
    if (!abilities.every((a) => a === 'tinycloud.policy/register')) {
      return { ok: false, refusal: 'org_space_capability_refused', message: 'Only tinycloud.policy/register is allowed on policy resources' };
    }
    if (subPath === '') {
      return {
        ok: true,
        abilities,
        description: 'Register organization member area policies',
        hasHost: false,
        hasRevoke: false,
        isPureRenewalRule: false,
        hasAdminWork: true,
      };
    }
    if (!POLICY_RULE_DIGEST.test(subPath)) {
      return { ok: false, refusal: 'org_space_capability_refused', message: 'Invalid policy rule digest path' };
    }
    return {
      ok: true,
      abilities,
      description: `Re-register approved policy rule ${subPath.slice(0, 12)}...`,
      hasHost: false,
      hasRevoke: false,
      isPureRenewalRule: true,
      hasAdminWork: false,
    };
  }

  if (serviceSeg === 'kv') {
    if (subPath === 'config/' || subPath.startsWith('config/')) {
      const allowed = new Set([...KV_READ_ABILITIES, 'tinycloud.kv/put']);
      if (!abilities.every((a) => allowed.has(a))) {
        return {
          ok: false,
          refusal: 'org_space_capability_refused',
          message: 'Only get/list/metadata/put are permitted on config/',
        };
      }
      return {
        ok: true,
        abilities,
        description: `Manage org config (${subPath})`,
        hasHost: false,
        hasRevoke: false,
        isPureRenewalRule: false,
        hasAdminWork: true,
      };
    }
    if (subPath === 'shared/' || subPath.startsWith('shared/')) {
      const afterShared = subPath.slice('shared/'.length);
      const firstSharedSeg = afterShared.split('/')[0] ?? '';
      let isCanonicalEip55Writer = false;
      if (firstSharedSeg && ADDRESS_SEGMENT.test(firstSharedSeg)) {
        try {
          isCanonicalEip55Writer = getAddress(firstSharedSeg) === firstSharedSeg;
        } catch {
          isCanonicalEip55Writer = false;
        }
        if (!isCanonicalEip55Writer) {
          return {
            ok: false,
            refusal: 'org_space_capability_refused',
            message: 'Shared writer prefix address must use EIP-55 checksum casing',
          };
        }
      }
      const isWriterPrefix =
        afterShared.length > 0
        && afterShared.includes('/')
        && isCanonicalEip55Writer;

      for (const ability of abilities) {
        if (KV_READ_ABILITIES.has(ability) || ability === 'tinycloud.kv/del') continue;
        if (ability === 'tinycloud.kv/put' && isWriterPrefix) continue;
        return {
          ok: false,
          refusal: 'org_space_capability_refused',
          message: `KV ability ${ability} is not permitted on ${subPath}`,
        };
      }
      return {
        ok: true,
        abilities,
        description: `Access org shared files (${subPath})`,
        hasHost: false,
        hasRevoke: false,
        isPureRenewalRule: false,
        hasAdminWork: true,
      };
    }
    return { ok: false, refusal: 'org_space_capability_refused', message: 'KV access is restricted to shared/ and config/' };
  }

  if (serviceSeg === 'sql') {
    if (subPath !== 'shared-index') {
      return { ok: false, refusal: 'org_space_capability_refused', message: 'SQL access is restricted to shared-index' };
    }
    for (const ability of abilities) {
      const caveats = abilityMap[ability] as unknown[];
      if (ability === 'tinycloud.sql/schema') continue;
      if (ability === 'tinycloud.sql/read') {
        if (!isValidSqlReadCaveats(caveats)) {
          return {
            ok: false,
            refusal: 'org_space_capability_refused',
            message: 'SQL read on shared-index only allows read-only named statements',
          };
        }
        continue;
      }
      if (ability === 'tinycloud.sql/execute' || ability === 'tinycloud.sql/write') {
        if (!isValidSqlStatementsCaveat(caveats, ALLOWED_SQL_NAMED_STATEMENTS)) {
          return {
            ok: false,
            refusal: 'sql_freeform_execute_refused',
            message: 'Free-form SQL execute is refused; only declared shared-index named statements are permitted',
          };
        }
        continue;
      }
      return {
        ok: false,
        refusal: 'org_space_capability_refused',
        message: `SQL ability ${ability} is not permitted on shared-index`,
      };
    }
    return {
      ok: true,
      abilities,
      description: abilities.includes('tinycloud.sql/schema')
        ? 'Create or manage shared-index schema'
        : 'Run named shared-index statements',
      hasHost: false,
      hasRevoke: false,
      isPureRenewalRule: false,
      hasAdminWork: abilities.some((a) => a !== 'tinycloud.sql/schema'),
    };
  }

  if (serviceSeg === 'hooks') {
    if ((subPath !== 'shared/' && !subPath.startsWith('shared/')) || !abilities.every((a) => HOOKS_ABILITIES.has(a))) {
      return { ok: false, refusal: 'org_space_capability_refused', message: 'Hooks are restricted to register/subscribe on shared/' };
    }
    return {
      ok: true,
      abilities,
      description: `Listen for org file updates (${subPath})`,
      hasHost: false,
      hasRevoke: false,
      isPureRenewalRule: false,
      hasAdminWork: true,
    };
  }

  return { ok: false, refusal: 'org_space_capability_refused', message: `Unsupported org space service ${serviceSeg}` };
}

function extractRawSiweResources(message: string): { ok: true; resources: string[] } | { ok: false } {
  const lines = message.split('\n');
  const idx = lines.indexOf('Resources:');
  if (idx < 0) return { ok: true, resources: [] };
  const resources: string[] = [];
  for (let i = idx + 1; i < lines.length; i++) {
    const line = lines[i]!;
    if (!line.startsWith('- ')) return { ok: false };
    resources.push(line.slice(2));
  }
  return resources.length > 0 ? { ok: true, resources } : { ok: false };
}

function classifyOrgSpaceSiwe(
  message: string,
  orgKey: OrgKeySigningContext,
  verifiedOrigin: string,
  now: Date,
): OrgKeyMessageClassification {
  const originCheck = checkSiweOrigin(message, verifiedOrigin);
  if (!originCheck.siwe || !originCheck.ok) {
    return refuse('siwe_origin_refused', originCheck.siwe ? originCheck.message : 'SIWE origin check failed');
  }

  const parsed = parseSiweFields(message);
  if (!parsed.ok) {
    return refuse('siwe_invalid', 'SIWE message could not be parsed cleanly');
  }
  const fields = parsed.fields;
  if (fields.scheme !== undefined) {
    return refuse('siwe_origin_refused', 'SIWE domain must not carry a scheme prefix');
  }

  let orgEip55: string;
  try {
    orgEip55 = getAddress(orgKey.address);
  } catch {
    return refuse('org_key_invalid', 'Org key address is invalid');
  }
  if (fields.address !== orgEip55) {
    return refuse('siwe_address_mismatch', 'SIWE address must equal this org key EIP-55 address');
  }
  if (fields.chainId !== '1') {
    return refuse('siwe_chain_refused', 'Org-space SIWE must use Chain ID 1');
  }
  if (!fields.expirationTime) {
    return refuse('siwe_expiry_required', 'Org-space SIWE must include an Expiration Time');
  }
  const issuedMs = Date.parse(fields.issuedAt);
  const expMs = Date.parse(fields.expirationTime);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expMs) || expMs <= issuedMs || expMs <= now.getTime()) {
    return refuse('siwe_lifetime_invalid', 'Org-space SIWE timestamps are invalid or expired');
  }
  if (fields.notBefore !== undefined) {
    const nbfMs = Date.parse(fields.notBefore);
    if (!Number.isFinite(nbfMs) || nbfMs >= expMs) {
      return refuse('siwe_lifetime_invalid', 'Org-space SIWE Not Before timestamp is invalid');
    }
  }

  const rawRes = extractRawSiweResources(message);
  if (!rawRes.ok) {
    return refuse('org_space_recap_invalid', 'Malformed SIWE Resources block');
  }

  const orgSpace = `tinycloud:pkh:eip155:1:${orgEip55}:org`;

  if (rawRes.resources.length === 0) {
    if (!UCAN_REVOCATION_URI.test(fields.uri) || expMs - issuedMs > ADMIN_DELEGATION_MAX_MS) {
      return refuse('org_space_recap_required', 'Org-space SIWE must carry ReCap capabilities or a bounded UCAN revocation');
    }
    const summary = `Revoke delegation ${fields.uri.slice(5)} for ${orgKey.orgName || orgKey.orgId}`;
    const consent: OrgSpaceSiweConsent = {
      kind: 'org_space_siwe',
      action: 'revoke_delegation',
      headline: 'REVOKE DELEGATION',
      summary,
      org: { orgId: orgKey.orgId, slug: orgKey.handle ?? null, orgName: orgKey.orgName },
      space: orgSpace,
      domain: fields.domain,
      uri: fields.uri,
      verifiedOrigin,
      issuedAt: fields.issuedAt,
      expiresAt: fields.expirationTime,
      capabilities: [{ resource: fields.uri, abilities: ['tinycloud.delegation/revoke'], description: summary }],
    };
    return {
      ok: true,
      kind: 'org_space_siwe',
      action: 'delegation revocation',
      summary,
      consent,
      consentDigest: digestConsent(consent),
    };
  }

  try {
    parseVerifiedRecapFromSiwe(message);
  } catch {
    return refuse('org_space_recap_invalid', 'SIWE statement does not match its ReCap capabilities');
  }

  const summaries: OrgSpaceCapabilitySummary[] = [];
  let hasHost = false;
  let hasRevoke = false;
  let hasAdminWork = false;
  let hasRenewalRule = false;

  for (const res of rawRes.resources) {
    if (!res.startsWith('urn:recap:')) {
      return refuse('org_space_recap_invalid', 'All org-space resources must be urn:recap: URIs');
    }
    const decoded = decodeStrictBase64UrlUtf8(res.slice('urn:recap:'.length));
    if (decoded === null) {
      return refuse('org_space_recap_invalid', 'Malformed ReCap base64url encoding');
    }
    let recapObj: Record<string, unknown>;
    try {
      recapObj = strictJson(decoded);
    } catch {
      return refuse('org_space_recap_invalid', 'Malformed or duplicate-key JSON in ReCap');
    }
    const att = recapObj.att;
    if (!att || typeof att !== 'object' || Array.isArray(att) || Object.keys(att).length === 0) {
      return refuse('org_space_recap_invalid', 'ReCap payload must contain a non-empty att object');
    }
    if (recapObj.prf !== undefined) {
      if (!Array.isArray(recapObj.prf) || !recapObj.prf.every((p) => typeof p === 'string')) {
        return refuse('org_space_recap_invalid', 'ReCap prf must be an array of strings');
      }
    }

    for (const [resourceUri, abilityMapRaw] of Object.entries(att as Record<string, unknown>)) {
      if (!abilityMapRaw || typeof abilityMapRaw !== 'object' || Array.isArray(abilityMapRaw)) {
        return refuse('org_space_recap_invalid', 'ReCap resource ability map must be an object');
      }
      const checked = validateOrgSpaceRecapEntry(
        resourceUri,
        abilityMapRaw as Record<string, unknown>,
        orgEip55,
      );
      if (!checked.ok) return refuse(checked.refusal, checked.message);
      summaries.push({
        resource: resourceUri,
        abilities: checked.abilities,
        description: checked.description,
      });
      if (checked.hasHost) hasHost = true;
      if (checked.hasRevoke) hasRevoke = true;
      if (checked.hasAdminWork) hasAdminWork = true;
      if (checked.isPureRenewalRule) hasRenewalRule = true;
    }
  }

  const pureRenewal = hasRenewalRule && !hasAdminWork && !hasHost && !hasRevoke;
  const maxLifetimeMs = pureRenewal ? RENEWAL_DELEGATION_MAX_MS : ADMIN_DELEGATION_MAX_MS;
  if (expMs - issuedMs > maxLifetimeMs) {
    return refuse(
      'siwe_lifetime_exceeded',
      pureRenewal
        ? 'Renewal key delegation cannot exceed 365 days'
        : 'Org admin / space delegation cannot exceed 30 days',
    );
  }

  let action: OrgSpaceSiweConsent['action'] = 'org_space_access';
  let headline = 'ORG SPACE ACCESS';
  if (pureRenewal) {
    action = 'delegate_renewal';
    headline = 'APPROVE RENEWAL KEY';
  } else if (hasHost && !hasAdminWork && !hasRevoke) {
    action = 'host_space';
    headline = 'HOST ORG SPACE';
  } else if (hasRevoke && !hasAdminWork && !hasHost) {
    action = 'revoke_delegation';
    headline = 'REVOKE DELEGATION';
  } else if (hasAdminWork) {
    action = 'delegate_admin';
    headline = 'AUTHORISE ORG ADMIN KEY';
  }

  const orgLabel = orgKey.orgName ? `${orgKey.orgName}` : orgKey.orgId;
  const actionLabel =
    action === 'host_space'
      ? 'org space hosting'
      : action === 'delegate_renewal'
        ? 'org policy renewal permission'
        : action === 'revoke_delegation'
          ? 'org delegation revocation'
          : action === 'delegate_admin'
            ? 'org admin policy delegation'
            : 'org space access';
  const summary = `Approve ${actionLabel} for ${orgLabel} requested by ${verifiedOrigin}`;

  const consent: OrgSpaceSiweConsent = {
    kind: 'org_space_siwe',
    action,
    headline,
    summary,
    org: { orgId: orgKey.orgId, slug: orgKey.handle ?? null, orgName: orgKey.orgName },
    space: orgSpace,
    domain: fields.domain,
    uri: fields.uri,
    verifiedOrigin,
    issuedAt: fields.issuedAt,
    expiresAt: fields.expirationTime,
    capabilities: summaries,
  };

  return {
    ok: true,
    kind: 'org_space_siwe',
    action: actionLabel,
    summary,
    consent,
    consentDigest: digestConsent(consent),
  };
}

/**
 * Classifies and validates an org-key signing payload. Accepts ONLY:
 *   1. `tinycloud.org-issuer-authorization/v1` (authorize, retire, revoke)
 *   2. Org-space SIWE + ReCap (and bounded `ucan:<cid>` revocations) within `org-shared-space.md` §3.
 * Fails closed on everything else.
 */
export function classifyOrgKeyMessage(
  message: string,
  context?: { orgKey?: OrgKeySigningContext; origin?: string; now?: Date },
): OrgKeyMessageClassification {
  if (message.includes('account-binding/v1') || message.includes('org-binding/v1')) {
    return refuse('binding_bytes_refused', 'Org keys never sign account or org binding bytes');
  }
  if (message.includes('tinycloud.credentials/')) {
    return refuse('credentials_capability_refused', 'Org keys never sign tinycloud.credentials/* capabilities');
  }
  if (messageAsksSiteErase(message)) {
    return refuse('org_space_outside_org_refused', 'Org keys never sign tinycloud.site/erase');
  }

  const isIssuerHeadline =
    message.startsWith('credentials.org asks your org key to ')
    || message.includes(ORG_ISSUER_AUTHORIZATION_PREFIX);

  if (isIssuerHeadline) {
    if (!context?.orgKey || !context?.origin) {
      return refuse('unsupported_message_kind', 'Org key and origin context required');
    }
    return classifyIssuerAuthorizationStatement(message, context.orgKey, context.origin);
  }

  if (isSiweShaped(message)) {
    if (!context?.orgKey || !context?.origin) {
      return refuse('unsupported_message_kind', 'Org key and origin context required');
    }
    return classifyOrgSpaceSiwe(message, context.orgKey, context.origin, context.now ?? new Date());
  }

  return refuse('unsupported_message_kind', 'Message kind is not supported for org keys');
}
