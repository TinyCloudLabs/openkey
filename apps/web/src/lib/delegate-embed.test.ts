// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import {
  ALLOWED_DELEGATE_EMBED_ORIGINS,
  DELEGATE_EMBED_PROTOCOL_VERSION,
  hasUnexpectedApprovalQuery,
  isValidEmbedRequestId,
  parseDelegateEmbedChannel,
  postDelegateEmbedMessage,
  resolveDelegateEmbedOrigin,
} from './delegate-embed';

describe('resolveDelegateEmbedOrigin', () => {
  test('accepts every exact production web and Tauri TinyCloud One origin', () => {
    for (const origin of ALLOWED_DELEGATE_EMBED_ORIGINS) {
      expect(resolveDelegateEmbedOrigin(origin, { pageHostname: 'openkey.so' }), origin).toBe(origin);
    }
    expect(resolveDelegateEmbedOrigin('tauri://localhost', { pageHostname: 'openkey.so' })).toBe('tauri://localhost');
    expect(resolveDelegateEmbedOrigin('http://tauri.localhost', { pageHostname: 'openkey.so' })).toBe('http://tauri.localhost');
    expect(resolveDelegateEmbedOrigin('https://tauri.localhost', { pageHostname: 'openkey.so' })).toBe('https://tauri.localhost');
  });

  test('rejects unknown, wildcard, null, empty, and path-suffixed origins', () => {
    for (const bad of [
      null,
      undefined,
      '',
      '*',
      'null',
      'https://evil.example',
      'https://tinycloud.one/',
      'https://tinycloud.one/feed',
      'https://sub.tinycloud.one',
      'http://tinycloud.one',
    ]) {
      expect(resolveDelegateEmbedOrigin(bad, { pageHostname: 'openkey.so' }), String(bad)).toBeNull();
    }
  });

  test('allows localhost origins only when served from localhost or 127.0.0.1', () => {
    expect(resolveDelegateEmbedOrigin('http://localhost:5186', { pageHostname: 'openkey.so' })).toBeNull();
    expect(resolveDelegateEmbedOrigin('http://127.0.0.1:4173', { pageHostname: 'openkey.so' })).toBeNull();
    expect(resolveDelegateEmbedOrigin('http://localhost:5186', { pageHostname: 'localhost' })).toBe('http://localhost:5186');
    expect(resolveDelegateEmbedOrigin('https://localhost:5186', { pageHostname: 'localhost' })).toBe('https://localhost:5186');
    expect(resolveDelegateEmbedOrigin('http://127.0.0.1:4173', { pageHostname: '127.0.0.1' })).toBe('http://127.0.0.1:4173');
    expect(resolveDelegateEmbedOrigin('http://localhost:5186/', { pageHostname: 'localhost' })).toBeNull();
    expect(resolveDelegateEmbedOrigin('http://localhost:5186/path', { pageHostname: 'localhost' })).toBeNull();
  });

  test('accepts extra configured origins while ignoring wildcards and null', () => {
    expect(
      resolveDelegateEmbedOrigin('https://preview.tinycloud.one', {
        pageHostname: 'openkey.so',
        extraOrigins: '*, null, https://preview.tinycloud.one , https://other.tinycloud.one',
      }),
    ).toBe('https://preview.tinycloud.one');
    expect(
      resolveDelegateEmbedOrigin('*', { pageHostname: 'openkey.so', extraOrigins: '*' }),
    ).toBeNull();
    expect(
      resolveDelegateEmbedOrigin('null', { pageHostname: 'openkey.so', extraOrigins: 'null' }),
    ).toBeNull();
  });

  test('rejects ancestorOrigins mismatch and nested frame chains', () => {
    expect(
      resolveDelegateEmbedOrigin('https://tinycloud.one', {
        pageHostname: 'openkey.so',
        ancestorOrigins: ['https://tinycloud.one'],
      }),
    ).toBe('https://tinycloud.one');
    expect(
      resolveDelegateEmbedOrigin('https://tinycloud.one', {
        pageHostname: 'openkey.so',
        ancestorOrigins: ['https://evil.example'],
      }),
    ).toBeNull();
    expect(
      resolveDelegateEmbedOrigin('https://tinycloud.one', {
        pageHostname: 'openkey.so',
        ancestorOrigins: ['https://tinycloud.one', 'https://evil.example'],
      }),
    ).toBeNull();
    expect(
      resolveDelegateEmbedOrigin('https://tinycloud.one', {
        pageHostname: 'openkey.so',
        ancestorOrigins: [],
      }),
    ).toBe('https://tinycloud.one');
  });
});

describe('isValidEmbedRequestId & parseDelegateEmbedChannel', () => {
  test('validates request IDs strictly', () => {
    expect(isValidEmbedRequestId('12345678')).toBe(true);
    expect(isValidEmbedRequestId('550e8400-e29b-41d4-a716-446655440000')).toBe(true);
    expect(isValidEmbedRequestId('abc_DEF-123')).toBe(true);
    expect(isValidEmbedRequestId('short')).toBe(false);
    expect(isValidEmbedRequestId('a'.repeat(129))).toBe(false);
    expect(isValidEmbedRequestId('bad space id')).toBe(false);
    expect(isValidEmbedRequestId('bad/slash')).toBe(false);
    expect(isValidEmbedRequestId(null)).toBe(false);
  });

  test('returns channel only when framed with embed=1, allowed origin, and valid requestId', () => {
    const params = new URLSearchParams('embed=1&origin=https://tinycloud.one&requestId=req-12345678');
    expect(parseDelegateEmbedChannel(params, { inFrame: true, pageHostname: 'openkey.so' })).toEqual({
      origin: 'https://tinycloud.one',
      requestId: 'req-12345678',
    });
    expect(parseDelegateEmbedChannel(params, { inFrame: false, pageHostname: 'openkey.so' })).toBeNull();

    const noFlag = new URLSearchParams('origin=https://tinycloud.one&requestId=req-12345678');
    expect(parseDelegateEmbedChannel(noFlag, { inFrame: true, pageHostname: 'openkey.so' })).toBeNull();

    const badOrigin = new URLSearchParams('embed=1&origin=https://evil.example&requestId=req-12345678');
    expect(parseDelegateEmbedChannel(badOrigin, { inFrame: true, pageHostname: 'openkey.so' })).toBeNull();

    const badReq = new URLSearchParams('embed=1&origin=https://tinycloud.one&requestId=short');
    expect(parseDelegateEmbedChannel(badReq, { inFrame: true, pageHostname: 'openkey.so' })).toBeNull();
  });
});

describe('hasUnexpectedApprovalQuery', () => {
  test('allows empty query always, rejects non-embed queries, and restricts embed queries', () => {
    expect(hasUnexpectedApprovalQuery('', false)).toBe(false);
    expect(hasUnexpectedApprovalQuery('', true)).toBe(false);
    expect(hasUnexpectedApprovalQuery('?embed=1&origin=https://tinycloud.one&requestId=req-12345678', false)).toBe(true);
    expect(hasUnexpectedApprovalQuery('?foo=bar', false)).toBe(true);
    expect(hasUnexpectedApprovalQuery('?embed=1&origin=https://tinycloud.one&requestId=req-12345678', true)).toBe(false);
    expect(hasUnexpectedApprovalQuery('?embed=1&origin=https://tinycloud.one&requestId=req-12345678&extra=1', true)).toBe(true);
    expect(hasUnexpectedApprovalQuery('?extra=1', true)).toBe(true);
  });
});

describe('postDelegateEmbedMessage', () => {
  test('posts versioned message strictly to channel.origin', () => {
    const calls: Array<{ data: unknown; targetOrigin: string }> = [];
    const target = {
      postMessage(data: unknown, targetOrigin: string) {
        calls.push({ data, targetOrigin });
      },
    };
    postDelegateEmbedMessage(
      target,
      { origin: 'https://tinycloud.one', requestId: 'req-12345678' },
      { type: 'openkey:approval:result', outcome: 'approved', code: 'SF23-22CS', shortCode: 'SF23-22CS' },
    );
    expect(calls).toEqual([
      {
        data: {
          type: 'openkey:approval:result',
          outcome: 'approved',
          code: 'SF23-22CS',
          shortCode: 'SF23-22CS',
          protocolVersion: DELEGATE_EMBED_PROTOCOL_VERSION,
          requestId: 'req-12345678',
        },
        targetOrigin: 'https://tinycloud.one',
      },
    ]);
  });
});
