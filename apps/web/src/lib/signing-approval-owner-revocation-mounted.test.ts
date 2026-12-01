// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import { revokedGrantHost, type RenewalLease } from './renewal-leases';
import { parseCapabilityReview } from '../../../../packages/capability-review/src/index';
import type { CapabilityReviewModel } from '../../../../packages/capability-review/src/index';
import { FIXTURE_META, REAL_RECAP_WITH_PATH } from '../../../../packages/capability-review/test/fixtures/index';

const win = new Window({ url: 'http://openkey.test/' });
const browserGlobals: Record<string, unknown> = {
  window: win,
  document: win.document,
  HTMLElement: win.HTMLElement,
  Element: win.Element,
  Node: win.Node,
  Text: win.Text,
  Comment: win.Comment,
  navigator: win.navigator,
  CustomEvent: win.CustomEvent,
  Event: win.Event,
  KeyboardEvent: win.KeyboardEvent,
  MouseEvent: win.MouseEvent,
  getComputedStyle: win.getComputedStyle.bind(win),
  requestAnimationFrame: win.requestAnimationFrame.bind(win),
  cancelAnimationFrame: win.cancelAnimationFrame.bind(win),
};
Object.assign(globalThis, browserGlobals);

// HOME and the tool homes point at a temp dir for this file.
const TEST_HOME = mkdtempSync('/var/tmp/tc4472.');
const savedHomes = ['HOME', 'COURIER_HOME', 'BUN_INSTALL_CACHE_DIR', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'TINYCLOUD_HOME']
  .map((name) => [name, process.env[name]] as const);
for (const [name] of savedHomes) process.env[name] = TEST_HOME;
if (process.env.HOME !== TEST_HOME) throw new Error('HOME is not the test home');

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', '..');
// Compiled components go under .svelte-kit so their `svelte` imports resolve.
mkdirSync(join(WEB_ROOT, '.svelte-kit'), { recursive: true });
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'tc4472.'));
afterAll(() => {
  rmSync(OUT_DIR, { recursive: true, force: true });
  rmSync(TEST_HOME, { recursive: true, force: true });
  for (const [name, value] of savedHomes) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

const require = createRequire(import.meta.url);
interface SvelteClient {
  mount: (component: unknown, options: { target: HTMLElement; props: Record<string, unknown> }) => unknown;
  unmount: (app: unknown) => void;
  flushSync: () => void;
}
const { mount, unmount, flushSync } = (await import(
  pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/index-client.js')).href
)) as SvelteClient;

// Compile a $lib svelte file, pointing its imports at on-disk sources.
const compiled = new Map<string, string>();
async function compileSvelte(libRel: string): Promise<string> {
  const cached = compiled.get(libRel);
  if (cached) return cached;
  const result = compile(readFileSync(join(WEB_ROOT, 'src/lib', libRel), 'utf8'), {
    generate: 'client',
    dev: false,
    name: 'Subject',
    filename: `src/lib/${libRel}`,
  });
  let code = '';
  let cursor = 0;
  const importRe = /from\s+['"]([^'"]+)['"]/g;
  for (let match = importRe.exec(result.js.code); match; match = importRe.exec(result.js.code)) {
    code += result.js.code.slice(cursor, match.index);
    const spec = match[1]!;
    let target = spec;
    if (spec === '@openkey/capability-review') {
      target = pathToFileURL(join(WEB_ROOT, '..', '..', 'packages', 'capability-review', 'src', 'index.ts')).href;
    } else if (spec.startsWith('$lib/')) {
      const rel = spec.slice('$lib/'.length);
      target = rel.endsWith('.svelte')
        ? await compileSvelte(rel)
        : pathToFileURL(join(WEB_ROOT, 'src/lib', rel)).href;
    } else if (spec.startsWith('.')) {
      target = pathToFileURL(join(dirname(join(WEB_ROOT, 'src/lib', libRel)), spec)).href;
    }
    code += `from '${target}'`;
    cursor = match.index + match[0].length;
  }
  code += result.js.code.slice(cursor);
  const out = join(OUT_DIR, `${libRel.replace(/[^A-Za-z0-9]/g, '_')}.mjs`);
  writeFileSync(out, code);
  const url = pathToFileURL(out).href;
  compiled.set(libRel, url);
  return url;
}

const Approval = (await import(await compileSvelte('components/signing/signing-approval.svelte'))).default;

const CID = 'bafyreib2rxk3rybk3aobmv5cjuql3bm2twh4jo5uxgf5kpqcsgzz7nazxe';
const REVOKE = [
  'account.tinycloud.xyz wants you to sign in with your Ethereum account:',
  FIXTURE_META.address, '', '',
  `URI: ucan:${CID}`, 'Version: 1', `Chain ID: ${FIXTURE_META.chainId}`,
  'Nonce: 0123456789abcdef0123456789abcdef',
  'Issued At: 2026-10-26T12:00:00.000Z',
  'Expiration Time: 2026-10-26T12:10:00.000Z',
].join('\n');
const SIGN_IN = REVOKE.replace(`URI: ucan:${CID}`, 'URI: https://account.tinycloud.xyz');

function reviewOf(message: string): CapabilityReviewModel {
  return parseCapabilityReview({
    message,
    signer: { label: 'Key', address: FIXTURE_META.address, chainId: FIXTURE_META.chainId, provenance: 'managed' },
    editable: false,
    metadataTrust: { status: 'unsigned', reason: 'no manifest' },
    reason: { text: '', source: 'none' },
    requester: {
      displayName: 'account.tinycloud.xyz', verifiedOrigin: 'https://account.tinycloud.xyz', appId: null, manifestName: null,
      manifestNameProvenance: 'none', manifestId: null, manifestIdProvenance: 'none', manifestDigest: null,
      domainWarning: false, originWarning: false,
    },
    requesterAddress: null,
    requesterVerified: false,
  });
}

function screen(message: string, extra: Record<string, unknown> = {}) {
  const target = document.createElement('div');
  document.body.appendChild(target);
  const model = reviewOf(message);
  const app = mount(Approval, {
    target,
    props: { model, selection: new Set<string>(), editing: false, onApprove() {}, onCancel() {}, onSelectionChange() {}, onEditingChange() {}, ...extra },
  });
  flushSync();
  const text = (selector: string) => target.querySelector(selector)?.textContent?.replace(/\s+/g, ' ').trim() ?? null;
  const result = {
    headline: text('#signing-approval-headline'),
    hint: text('#signing-approval-hint'),
    permission: text('[data-testid="revoked-permission"]'),
    requester: text('.requester-line'),
    exact: target.textContent ?? '',
  };
  unmount(app);
  target.remove();
  return result;
}

describe('the signing screen for a message that revokes a delegation', () => {
  test('says it removes access, not that it signs in', () => {
    const revoke = screen(REVOKE);
    expect(revoke.headline).toBe('Remove access');
    expect(revoke.hint).toBe("You're signing to stop an app using a permission.");
    expect(revoke.requester).toBe('Requested by account.tinycloud.xyz');
    expect(revoke.exact).toContain(`URI: ucan:${CID}`);
  });

  test('says which permission, by a short CID, and names the host where OpenKey knows it', () => {
    expect(screen(REVOKE).permission).toBe('Permission: bafyreib…qcsgzz7nazxe');
    expect(screen(REVOKE, { revokedHolder: 'food.example' }).permission).toBe('Permission: food.example (bafyreib…qcsgzz7nazxe)');
  });

  test('shows a holder as text, not markup', () => {
    const { permission } = screen(REVOKE, { revokedHolder: '<img src=x onerror=alert(1)>' });
    expect(permission).toContain('<img src=x onerror=alert(1)>');
    expect(document.querySelector('img')).toBeNull();
  });

  test('is the revoke face for any ucan: URI, whatever the CID encoding, statement or end time', () => {
    const base = REVOKE.split('\n');
    const withStatement = [...base.slice(0, 3), 'Keep my files safe', ...base.slice(3)].join('\n');
    for (const message of [withStatement, REVOKE.replace(CID, CID.toUpperCase()), REVOKE.replace(CID, 'zdj7WhuEjrB52m1BisYCtmjH1tQbcDzHj2PMoJm4QqAT5yfSw'), base.slice(0, 9).join('\n')]) {
      expect(screen(message).headline).toBe('Remove access');
    }
  });

  test('leaves a plain sign-in message as it was', () => {
    const signIn = screen(SIGN_IN);
    expect(signIn.headline).toBe('Sign in with Ethereum');
    expect(signIn.hint).toBe('You will sign this exact sign-in message.');
    expect(signIn.permission).toBeNull();
  });

  test('leaves a sign-in with capabilities as it was', () => {
    const recap = screen(REAL_RECAP_WITH_PATH);
    expect(recap.headline).not.toBe('Remove access');
    expect(recap.permission).toBeNull();
  });
});

describe('the host a revoked grant was approved for', () => {
  const lease = (overrides: Partial<RenewalLease>): RenewalLease => ({
    leaseCid: 'bafylease', originalCid: CID, nodeOrigin: 'https://node.example', approvedAt: '2026-10-01T00:00:00Z',
    leaseExpiresAt: '2026-12-01T00:00:00Z', grantExpiresAt: null, signer: 'openkey', reason: 'Disconnect Evil',
    grantSiwe: SIGN_IN.replace('account.tinycloud.xyz wants', 'food.example wants').replace('https://account.tinycloud.xyz', 'https://food.example'),
    ...overrides,
  });

  test('is the domain of the grant a lease holds, for the grant or its lease', () => {
    expect(revokedGrantHost([lease({})], CID)).toBe('food.example');
    expect(revokedGrantHost([lease({})], 'bafylease')).toBe('food.example');
  });

  test('is null for a grant OpenKey holds no lease for, and for a grant it cannot read', () => {
    expect(revokedGrantHost([lease({})], 'bafyother')).toBeNull();
    expect(revokedGrantHost([], CID)).toBeNull();
    expect(revokedGrantHost([lease({ grantSiwe: 'not a sign-in message' })], CID)).toBeNull();
  });
});
