import { expect, test } from 'bun:test';
import {
  classifyExcludedAccounts,
  isInternalAppOrigin,
  isInternalBotEmail,
  isProbeOAuthClient,
  parseExclusions,
  resolveScoreboardExclusions,
  reviewerUserIds,
} from '../services/scoreboard-exclusions';

const address = '0xabcdef0000000000000000000000000000000001';
const accounts = [
  { id: 'listed', email: 'person@example.net', ethereumKeys: [] },
  { id: 'own', email: 'QA@TEAM.EXAMPLE', ethereumKeys: [] },
  { id: 'mailbox', email: 'test@DISPOSABLE.EXAMPLE', ethereumKeys: [] },
  { id: 'exact', email: 'PERSON@EXAMPLE.ORG', ethereumKeys: [] },
  { id: 'key-owner', email: 'key@example.net', ethereumKeys: [{ address: address.toUpperCase() }] },
  { id: 'agent-owner', email: 'service@example.net', ethereumKeys: [] },
  { id: 'unsure', email: 'unsure@example.net', ethereumKeys: [] },
  { id: 'real', email: 'real@sub.team.example', ethereumKeys: [] },
];
const rules = (entries: unknown[]) => parseExclusions(JSON.stringify(entries));

test('an explicit user id excludes one account', () => {
  expect([...classifyExcludedAccounts(accounts, rules([{ kind: 'user_id', value: 'listed' }])).userIds]).toEqual(['listed']);
});
test('listed domains match case-insensitively and exactly, never subdomains', () => {
  const selected = rules([{ kind: 'email_domain', value: 'TEAM.EXAMPLE' }]);
  expect([...classifyExcludedAccounts(accounts, selected).userIds]).toEqual(['own']);
  expect(classifyExcludedAccounts(accounts, rules([])).userIds.size).toBe(0);
});
test('exact emails are case-insensitive', () => {
  expect([...classifyExcludedAccounts(accounts, rules([{ kind: 'email', value: 'person@example.org' }])).userIds]).toEqual(['exact']);
});
test('overlapping rules exclude an account once', () => {
  expect(classifyExcludedAccounts(accounts, rules([
    { kind: 'user_id', value: 'own' }, { kind: 'email', value: 'qa@team.example' },
  ])).userIds.size).toBe(1);
});
test('empty configuration excludes nobody', () => {
  expect(classifyExcludedAccounts(accounts, parseExclusions(undefined)).userIds.size).toBe(0);
  expect(classifyExcludedAccounts(accounts, rules([])).domainOnly).toBe(0);
  expect(classifyExcludedAccounts(accounts, parseExclusions('  ')).userIds.size).toBe(0);
});
test('EVM addresses and pkh DIDs match keys including archived keys and ignore chain for account lookup', () => {
  for (const entry of [
    { kind: 'evm_address', value: address },
    { kind: 'did', value: `did:pkh:eip155:137:${address}` },
  ]) expect([...classifyExcludedAccounts(accounts, rules([entry])).userIds]).toEqual(['key-owner']);
});
test('did:key entries affect only accounts mapped by OpenKey records', () => {
  const entries = rules([{ kind: 'did', value: 'did:key:zSyntheticAgent' }]);
  expect([...classifyExcludedAccounts(accounts, entries, new Set(['agent-owner'])).userIds]).toEqual(['agent-owner']);
  expect(classifyExcludedAccounts(accounts, entries).userIds.size).toBe(0);
});
test('explicit unsure decisions never exclude accounts', () => {
  const entries = rules([
    { kind: 'user_id', value: 'unsure', status: 'UNSURE' },
    { kind: 'email', value: 'unsure@example.net', decision: 'unsure' },
  ]);
  expect(classifyExcludedAccounts(accounts, entries).userIds.size).toBe(0);
});
test('confidence and purge holds do not change explicit identity exclusions', () => {
  const entries = rules([
    { kind: 'email', value: 'person@example.org', confidence: 'medium', purge_hold: true },
    { kind: 'email', value: 'unsure@example.net', confidence: 'unsure', purge_hold: 'unsure' },
  ]);
  expect([...classifyExcludedAccounts(accounts, entries).userIds]).toEqual(['exact', 'unsure']);
});
test('invalid configuration fails without exposing entry values', () => {
  expect(() => parseExclusions('{broken')).toThrow('Invalid scoreboard exclusions');
  expect(() => rules([{ kind: 'unknown', value: 'private-value' }])).toThrow('Invalid scoreboard exclusions');
  expect(() => rules([{ kind: 'evm_address', value: 'bad-address' }])).toThrow('Invalid scoreboard exclusions');
});

test('the new resolver ignores the rollback env whether the new env is set or unset', async () => {
  const database = {
    user: { findMany: async () => accounts },
    $queryRaw: async <T>() => [] as T,
  };
  const env = {
    SCOREBOARD_EXCLUSIONS: JSON.stringify([{ kind: 'user_id', value: 'listed' }]),
    SCOREBOARD_EXCLUDE_USER_IDS: 'own',
  };
  expect([...(await resolveScoreboardExclusions(database, env)).userIds]).toEqual(['listed']);
  expect((await resolveScoreboardExclusions(database, { SCOREBOARD_EXCLUDE_USER_IDS: 'own' })).userIds.size).toBe(0);
});

test('domain-only count excludes overlaps with any exact identity', async () => {
  const selectedAccounts = [
    { id: 'domain-only', email: 'only@DISPOSABLE.EXAMPLE', ethereumKeys: [] },
    { id: 'by-email', email: 'exact@disposable.example', ethereumKeys: [] },
    { id: 'by-address', email: 'key@disposable.example', ethereumKeys: [{ address: address.toUpperCase() }] },
    { id: 'by-did', email: 'agent@disposable.example', ethereumKeys: [] },
    { id: 'subdomain', email: 'real@sub.disposable.example', ethereumKeys: [] },
  ];
  const database = {
    user: { findMany: async () => selectedAccounts },
    $queryRaw: async <T>() => [{ userId: 'by-did' }] as T,
  };
  const env = { SCOREBOARD_EXCLUSIONS: JSON.stringify([
    { kind: 'email_domain', value: 'disposable.example' },
    { kind: 'email_domain', value: 'DISPOSABLE.EXAMPLE' },
    { kind: 'email', value: 'EXACT@DISPOSABLE.EXAMPLE' },
    { kind: 'evm_address', value: address },
    { kind: 'did', value: `did:pkh:eip155:1:${address}` },
    { kind: 'did', value: 'did:key:zSyntheticAgent' },
  ]) };
  const result = await resolveScoreboardExclusions(database, env);
  expect([...result.userIds]).toEqual(['domain-only', 'by-email', 'by-address', 'by-did']);
  expect(result.domainOnly).toBe(1);
});

// TC-4561: rules that apply without any list.
test('isInternalBotEmail: <name>@bot.tinycloud.xyz and every *.tinycloud.xyz, any case; never look-alikes', () => {
  for (const email of ['worker@bot.tinycloud.xyz', 'W@BOT.TINYCLOUD.XYZ', 'x@tinycloud.xyz', 'tcqa+1@qa-mail.tinycloud.xyz', 'a@b.c.tinycloud.xyz']) {
    expect(isInternalBotEmail(email), email).toBe(true);
  }
  for (const email of ['x@nottinycloud.xyz', 'x@tinycloud.xyz.example.net', 'bot.tinycloud.xyz@gmail.com', 'x@tinycloud.com']) {
    expect(isInternalBotEmail(email), email).toBe(false);
  }
});

test('isProbeOAuthClient: the probe and preview name patterns, case-insensitive, by name or client id', () => {
  for (const name of ['OpenKey Test Probe', 'qa-share', 'QA-Notes', 'share-probe', 'Share-PROBE', 'notes-reauth', 'x-ReAuth-2', 'Deploy smoke', 'nightly DEPLOY SMOKE run', 'Notes (test)', 'Notes (Preview)']) {
    expect(isProbeOAuthClient(name), name).toBe(true);
  }
  expect(isProbeOAuthClient('Notes', 'qa-client')).toBe(true);
  for (const name of ['Notes', 'Probe Notes', 'probe-notes', 'aqa-x', 'Testing app', 'reauth', 'preview', 'smoke', '']) {
    expect(isProbeOAuthClient(name), name).toBe(false);
  }
  expect(isProbeOAuthClient(null, null)).toBe(false);
});

test('isInternalAppOrigin: preview hosts, our dashboards and nodes, local development; unknown and non-URLs are kept', () => {
  for (const origin of [
    'https://notes.pages.dev', 'https://A.Notes.PAGES.DEV', 'https://api.x.workers.dev', 'https://sitrep.gbafa.com',
    'https://GK.gbafa.com', 'https://lightning-node-1.example.net', 'http://localhost:5173', 'http://localhost', 'http://127.0.0.1:3000',
  ]) expect(isInternalAppOrigin(origin), origin).toBe(true);
  for (const origin of [
    'unknown', '', 'not a url', 'pages.dev', 'https://notes.acme.io', 'https://pages.dev.acme.io', 'https://gbafa.com.acme.io',
    'https://my-lightning-node-1.io', 'https://www.gbafa.com', 'https://localhost.acme.io', 'http://[bad', null, undefined,
  ]) expect(isInternalAppOrigin(origin as string), String(origin)).toBe(false);
});

test('reviewerUserIds: bound by user id or (case-insensitive) email, or held; no table means none bound', async () => {
  const people = [
    { id: 'bound', email: 'bound@acme.io' }, { id: 'mail', email: 'Review@Acme.io' },
    { id: 'held', email: 'held@acme.io', reviewerHoldAt: new Date() }, { id: 'free', email: 'free@acme.io', reviewerHoldAt: null },
  ];
  const table = { findMany: async () => [{ userId: 'bound', email: 'store@acme.io' }, { userId: null, email: 'review@acme.io' }] };
  expect([...await reviewerUserIds({ reviewerAccount: table }, people)]).toEqual(['bound', 'mail', 'held']);
  expect([...await reviewerUserIds({}, people)]).toEqual(['held']);
});

test('includeAutomaticRules adds *.tinycloud.xyz and reviewer accounts; the default resolver does not', async () => {
  const people = [
    { id: 'real', email: 'real@acme.io', ethereumKeys: [] },
    { id: 'bot', email: 'worker@bot.tinycloud.xyz', ethereumKeys: [] },
    { id: 'held', email: 'held@acme.io', ethereumKeys: [], reviewerHoldAt: new Date() },
    { id: 'bound', email: 'bound@acme.io', ethereumKeys: [] },
  ];
  const database = {
    user: { findMany: async () => people },
    reviewerAccount: { findMany: async () => [{ userId: 'bound', email: 'store@acme.io' }] },
    $queryRaw: async <T>() => [] as T,
  };
  const automatic = await resolveScoreboardExclusions(database, {}, { includeAutomaticRules: true });
  expect([...automatic.userIds].sort()).toEqual(['bot', 'bound', 'held']);
  expect(automatic.domainOnly).toBe(0);
  expect((await resolveScoreboardExclusions(database, {})).userIds.size).toBe(0);
});
