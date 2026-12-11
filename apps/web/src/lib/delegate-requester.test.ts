// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { CLI_REQUESTER, REGISTERED_CALLBACK_ENDPOINTS, checkDelegateCallback, delegateRequester } from './delegate-link-policy';

describe('delegateRequester', () => {
  test('an unsigned link is named only when it stays on this device', () => {
    for (const callback of [null, '', 'http://127.0.0.1:53124/callback', 'http://localhost:8787/callback', 'http://[::1]:9000/callback']) {
      expect(delegateRequester(callback)).toEqual(CLI_REQUESTER);
    }
    expect(CLI_REQUESTER).toEqual({ displayName: 'TinyCloud CLI', returnTo: 'the CLI' });
  });

  test('no registered remote callback names its requester, however exact the address', () => {
    for (const endpoint of REGISTERED_CALLBACK_ENDPOINTS) {
      expect(delegateRequester(`${endpoint}?state=t.n.sig`)).toBeNull();
      expect(delegateRequester(endpoint)).toBeNull();
    }
  });

  test('look-alikes, other transports and unreadable callbacks are not named either', () => {
    for (const callback of [
      'https://mcp.tinycloud.xyz/claude/connect/callback/extra',
      'https://mcp.tinycloud.xyz.evil.example/claude/connect/callback',
      'https://mcp.tinycloud.xyz@evil.example/claude/connect/callback',
      'https://user:pw@mcp.tinycloud.xyz/claude/connect/callback',
      'http://mcp.tinycloud.xyz/claude/connect/callback',
      'https://evil.example/claude/connect/callback',
      'https://localhost.evil.example/callback',
      'https://mcp.tinycloud.xyz/__proto__',
      'not a url',
    ]) {
      expect(delegateRequester(callback), callback).toBeNull();
    }
  });

  test('link parameters never name a requester, and the callback stays registered for delivery', () => {
    const callback = 'https://mcp.tinycloud.xyz/connect/callback?name=Claude&client=Grok&state=/claude/connect/callback';
    expect(checkDelegateCallback(callback, REGISTERED_CALLBACK_ENDPOINTS).ok).toBe(true);
    expect(delegateRequester(callback)).toBeNull();
  });
});
