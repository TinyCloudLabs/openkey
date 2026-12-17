// The login page refuses to be framed; the sign pages and every other page keep their headers.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { framePolicyFor, withFramePolicy } from './frame-policy';

const POLICY = "frame-ancestors 'none'";

describe('which pages refuse framing', () => {
  test('the login and top-level widget setup/registration pages, with or without a trailing slash', () => {
    for (const path of ['/auth/login', '/auth/login/', '/widget/account-setup', '/widget/account-setup/', '/widget/space-register', '/widget/space-register/']) {
      expect(framePolicyFor(path), path).toBe(POLICY);
    }
  });

  test('the biometric consent pages, including percent-encoded spellings of the same path', () => {
    for (const path of [
      '/biometrics/consent-link/abc', '/a/bcl_abc', '/a/bcl_abc/',
      '/a/%62cl_abc', '/biometrics/%63onsent-link/abc', '/dashboard/keys/k1/%65xport', '/auth/%6Cogin', '/a/%E0%A4%A',
    ]) {
      expect(framePolicyFor(path), path).toBe(POLICY);
    }
    expect(framePolicyFor('/a/abc')).toBeNull();
  });

  test('the sign pages stay framable, and so does every other page', () => {
    for (const path of [
      '/widget/sign', '/widget/sign/', '/widget/sign/extra',
      '/widget/embed/sign', '/widget/embed/connect', '/widget/embed/space-register', '/widget/embed', '/widget/connect', '/widget/sign-typed-data', '/widget/signing',
      '/widget', '/auth/login/extra', '/auth/register', '/auth/recover', '/auth/terms', '/auth/social',
      '/', '/dashboard', '/delegate', '/oauth/consent', '/console', '/device', '/constructor', '/__proto__', '/toString',
    ]) {
      expect(framePolicyFor(path), path).toBeNull();
    }
  });
});

describe('key export pages refuse framing (TC-1441)', () => {
  test('the export ceremony, the email cancel page and settings', () => {
    for (const path of ['/export/cancel', '/export/cancel/', '/dashboard/settings', '/dashboard/keys/abc123/export', '/dashboard/keys/abc123/export/']) {
      expect(framePolicyFor(path), path).toBe(POLICY);
    }
  });

  test('nearby pages keep their headers', () => {
    for (const path of ['/dashboard/keys', '/dashboard/keys/abc123', '/dashboard/keys/a/b/export', '/export', '/dashboard/keys/abc123/export/extra']) {
      expect(framePolicyFor(path), path).toBeNull();
    }
  });
});

describe('the response', () => {
  test('gets the policy on the login page and keeps everything else', async () => {
    for (const path of ['/auth/login']) {
      const original = new Response('<html></html>', { status: 200, statusText: 'OK', headers: { 'content-type': 'text/html', 'x-keep': '1' } });
      const result = withFramePolicy(original, path);
      expect(result.headers.get('content-security-policy')).toBe(POLICY);
      expect(result.headers.get('content-type')).toBe('text/html');
      expect(result.headers.get('x-keep')).toBe('1');
      expect(result.status).toBe(200);
      expect(await result.text()).toBe('<html></html>');
      expect(result.headers.get('x-frame-options')).toBeNull();
    }
  });

  test('joins a policy the response already has instead of replacing it', () => {
    const original = new Response('', { headers: { 'content-security-policy': "default-src 'self'" } });
    const result = withFramePolicy(original, '/auth/login');
    expect(result.headers.get('content-security-policy')).toBe(`default-src 'self', ${POLICY}`);
  });

  test('a redirect keeps its status and location and gets it too', () => {
    const redirect = Response.redirect('https://openkey.test/auth/login', 302);
    const result = withFramePolicy(redirect, '/auth/login');
    expect(result.status).toBe(302);
    expect(result.headers.get('location')).toBe('https://openkey.test/auth/login');
    expect(result.headers.get('content-security-policy')).toBe(POLICY);
  });

  test('every other page gets the same response back, untouched', () => {
    for (const path of ['/widget/embed/sign', '/widget/sign', '/dashboard', '/']) {
      const original = new Response('x', { headers: { 'content-type': 'text/html' } });
      const result = withFramePolicy(original, path);
      expect(result).toBe(original);
      expect(result.headers.get('content-security-policy')).toBeNull();
    }
  });
});

describe('the server hook', () => {
  test('applies the policy to the response the app resolves, after the console host routing', () => {
    const source = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'hooks.server.ts'), 'utf8');
    expect(source).toContain("import { withFramePolicy } from '$lib/frame-policy';");
    expect(source).toContain('return withFramePolicy(await resolve(event), event.url.pathname);');
    expect(source).not.toMatch(/return resolve\(event\)/);
  });
});
