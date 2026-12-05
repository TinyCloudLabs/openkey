// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, it } from 'bun:test';
import { ownNodeAddress } from './account-setup';

// The page's format check before it sends a node address (TC-4436). It passes what the server could take and stops
// only the typos the owner should fix; the server decides the rest with one refusal for everything.
describe('ownNodeAddress', () => {
  it('takes an https DNS name, trimmed, lowercased, without a trailing slash', () => {
    expect(ownNodeAddress('https://node.example.com')).toBe('https://node.example.com');
    expect(ownNodeAddress('  HTTPS://Node.Example.COM/ ')).toBe('https://node.example.com');
    expect(ownNodeAddress('https://xn--nd-fka.example')).toBe('https://xn--nd-fka.example');
  });

  it.each([
    ['', 'empty'],
    ['node.example.com', 'no scheme'],
    ['http://node.example.com', 'http'],
    ['https://node.example.com:8443', 'a port'],
    ['https://node.example.com:443', 'an explicit 443'],
    ['https://node.example.com/path', 'a path'],
    ['https://node.example.com/?q=1', 'a query'],
    ['https://node.example.com#x', 'a fragment'],
    ['https://user@node.example.com', 'credentials'],
    ['https://localhost', 'a single label'],
    ['https://127.0.0.1', 'an IPv4 literal'],
    ['https://[::1]', 'an IPv6 literal'],
    ['https://', 'no host'],
    ['https://node .example.com', 'a space'],
  ])('refuses %p (%s)', (raw: string) => {
    expect(ownNodeAddress(raw)).toBeNull();
  });
});
