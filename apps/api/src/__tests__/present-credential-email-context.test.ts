import './tc1777-test-env';
import { createHash } from 'node:crypto';
import { describe, expect, test } from 'bun:test';
import { betterAuth } from 'better-auth';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { jwt } from 'better-auth/plugins';
import { createLocalJWKSet, jwtVerify } from 'jose';
import type { EmailProofPending, EmailProofResult } from '@tinycloud/node-sdk-credentials/credentials';
import {
  EMAIL_VERIFICATION_CONTEXT_AUDIENCE,
  EMAIL_VERIFICATION_CONTEXT_HEADER,
  EMAIL_VERIFICATION_CONTEXT_ISSUER,
  EMAIL_VERIFICATION_CONTEXT_PURPOSE,
  EMAIL_VERIFICATION_CONTEXT_REQUESTED_THROUGH,
  PRESENT_CREDENTIAL_ACQUISITIONS_URL,
  PRESENT_CREDENTIAL_WITNESS_ORIGIN,
  PresentCredentialError,
  createPresentCredentialService,
  emailVerificationSha256,
  normalizeRequestedByHost,
  type EmailVerificationContextClaims,
  type PrepareResult,
} from '../services/present-credential';
import {
  EMAIL_DOMAIN_REQUIREMENT,
  NOW,
  accountBindingText,
  harness,
  mintCredential,
} from './present-credential-fixtures';

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

const contextAuth = betterAuth({
  baseURL: 'https://api.openkey.test',
  secret: 'email-context-local-fixture-9Z1m5H3k7P4r8T2v6B0n',
  database: memoryAdapter({ user: [], session: [], account: [], verification: [], jwks: [] }),
  plugins: [jwt()],
});

interface ContextJwtApi {
  signJWT(input: { body: { payload: EmailVerificationContextClaims } }): Promise<{ token: string }>;
  getJwks(): Promise<{ keys: Array<{ kid?: string } & Record<string, unknown>> }>;
}

const jwtApi = contextAuth.api as typeof contextAuth.api & ContextJwtApi;

describe('normalizeRequestedByHost', () => {
  test('accepts valid domains, strips https://, and lowercases ASCII hostnames', () => {
    expect(normalizeRequestedByHost('acme.example')).toBe('acme.example');
    expect(normalizeRequestedByHost('ACME.Example')).toBe('acme.example');
    expect(normalizeRequestedByHost('https://acme.example')).toBe('acme.example');
    expect(normalizeRequestedByHost('HTTPS://Shop.Acme.Co.UK')).toBe('shop.acme.co.uk');
    expect(normalizeRequestedByHost('xn--bcher-kva.example')).toBe('xn--bcher-kva.example');
    expect(normalizeRequestedByHost('a1.b2.io')).toBe('a1.b2.io');
  });

  test('rejects invalid, single-label, trailing-dot, path, port, and non-ASCII values', () => {
    for (const value of [
      '',
      'localhost',
      'acme',
      'acme.example.',
      '.acme.example',
      'acme..example',
      'acme.example/path',
      'https://acme.example/path',
      'https://acme.example/',
      'acme.example:443',
      'acme.example:8443',
      'https://acme.example:8443',
      'http://acme.example',
      'acme.example?a=1',
      'acme.example#frag',
      ' acme.example',
      'acme.example ',
      'acme.example\n',
      'caf\u00e9.example',
      '-acme.example',
      'acme-.example',
      '127.0.0.1',
      'acme.123',
      'acme.c',
      `${'a'.repeat(64)}.example`,
      `${'a.'.repeat(126)}com`,
    ]) {
      expect(normalizeRequestedByHost(value)).toBeNull();
    }
  });
});

describe('presentCredential email verification context header', () => {
  test('attaches a JWKS-verifiable JWT only on POST /v1/acquisitions with exact claims', async () => {
    const jwks = await jwtApi.getJwks();
    const calls: Array<{ url: string; method: string; header: string | null }> = [];
    const h = harness();
    let seenHolderDid = '';

    h.deps.signEmailVerificationContext = async (payload) => (await jwtApi.signJWT({ body: { payload } })).token;
    h.deps.witnessFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
      const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
      calls.push({ url, method, header: headers.get(EMAIL_VERIFICATION_CONTEXT_HEADER) });
      return new Response('{}');
    }) as typeof fetch;
    h.deps.requestEmailCode = async (input) => {
      seenHolderDid = input.holder.did;
      await input.fetch(`${PRESENT_CREDENTIAL_WITNESS_ORIGIN}/.well-known/opencredentials`);
      await input.fetch(new Request(PRESENT_CREDENTIAL_ACQUISITIONS_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      }));
      await input.fetch(`${PRESENT_CREDENTIAL_ACQUISITIONS_URL}/req-1/challenge`, { method: 'POST' });
      await input.fetch(PRESENT_CREDENTIAL_ACQUISITIONS_URL, { method: 'GET' });
      return { type: 'TinyCloudEmailProofPending', address: input.address, holderDid: input.holder.did } as unknown as EmailProofPending;
    };
    h.deps.completeEmailCode = async (input) => {
      await input.fetch(`${PRESENT_CREDENTIAL_WITNESS_ORIGIN}/.well-known/opencredentials`);
      await input.fetch(`${PRESENT_CREDENTIAL_ACQUISITIONS_URL}/req-1/proof`, { method: 'POST' });
      await input.fetch(PRESENT_CREDENTIAL_ACQUISITIONS_URL, { method: 'POST' });
      await input.holder.sign(new TextEncoder().encode(accountBindingText(h.owner.did)));
      return { envelope: { credential: mintCredential({ ownerDid: h.owner.did, email: input.pending.address, issuedAt: NOW }) } } as unknown as EmailProofResult;
    };

    const service = createPresentCredentialService(h.deps);
    const ready = await service.prepare(h.subject, { audience: 'shop.example.com', requirement: EMAIL_DOMAIN_REQUIREMENT }) as PrepareResult;
    await service.acquireStart(h.subject, { intentId: ready.intentId, email: ' A.B@Acme.COM ' });
    await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' });

    expect(seenHolderDid).toBe(h.owner.did);
    expect(calls.map((c) => [c.method, c.url, c.header !== null])).toEqual([
      ['GET', `${PRESENT_CREDENTIAL_WITNESS_ORIGIN}/.well-known/opencredentials`, false],
      ['POST', PRESENT_CREDENTIAL_ACQUISITIONS_URL, true],
      ['POST', `${PRESENT_CREDENTIAL_ACQUISITIONS_URL}/req-1/challenge`, false],
      ['GET', PRESENT_CREDENTIAL_ACQUISITIONS_URL, false],
      ['GET', `${PRESENT_CREDENTIAL_WITNESS_ORIGIN}/.well-known/opencredentials`, false],
      ['POST', `${PRESENT_CREDENTIAL_ACQUISITIONS_URL}/req-1/proof`, false],
      ['POST', PRESENT_CREDENTIAL_ACQUISITIONS_URL, false],
    ]);

    const token = calls[1]!.header!;
    const { payload, protectedHeader } = await jwtVerify(token, createLocalJWKSet(jwks), {
      issuer: EMAIL_VERIFICATION_CONTEXT_ISSUER,
      audience: EMAIL_VERIFICATION_CONTEXT_AUDIENCE,
      currentDate: NOW,
    });
    expect(protectedHeader).toEqual({ alg: 'EdDSA', kid: jwks.keys[0]!.kid });
    const expectedEmailSha = createHash('sha256').update('a.b@acme.com', 'utf8').digest('hex');
    expect(emailVerificationSha256(' A.B@Acme.COM ')).toBe(expectedEmailSha);
    expect(payload).toMatchObject({
      iss: EMAIL_VERIFICATION_CONTEXT_ISSUER,
      aud: EMAIL_VERIFICATION_CONTEXT_AUDIENCE,
      purpose: EMAIL_VERIFICATION_CONTEXT_PURPOSE,
      requestedBy: 'shop.example.com',
      requestedThrough: EMAIL_VERIFICATION_CONTEXT_REQUESTED_THROUGH,
      holderDid: h.owner.did,
      emailSha256: expectedEmailSha,
    });
    expect(String(payload.jti)).toMatch(UUID_V4);
    expect(payload.iat).toBe(Math.floor(NOW.getTime() / 1000));
    expect(Number(payload.exp) - Number(payload.iat)).toBe(60);
  });

  test('fails closed with verify_unavailable when context signing throws', async () => {
    const events: string[] = [];
    const h = harness();
    h.deps.onEvent = (event) => events.push(event);
    h.deps.signEmailVerificationContext = async () => {
      throw new Error('signer unavailable');
    };
    const service = createPresentCredentialService(h.deps);
    const ready = await service.prepare(h.subject, { audience: 'shop.example.com', requirement: EMAIL_DOMAIN_REQUIREMENT }) as PrepareResult;

    let caught: unknown;
    try {
      await service.acquireStart(h.subject, { intentId: ready.intentId, email: 'alex@acme.com' });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(PresentCredentialError);
    expect((caught as PresentCredentialError).code).toBe('verify_unavailable');
    expect(h.witness.sent).toEqual([]);
    expect(events).toEqual(['acquire_failed']);
  });
});
