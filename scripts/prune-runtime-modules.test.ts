import { afterEach, describe, expect, test } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pruneRuntimeModules } from './prune-runtime-modules';

let root = '';
afterEach(() => rmSync(root, { recursive: true, force: true }));

function tree(manifests: Record<string, object>) {
  root = mkdtempSync(join(tmpdir(), 'openkey-prune-'));
  for (const [dir, manifest] of Object.entries(manifests)) {
    mkdirSync(join(root, dir), { recursive: true });
    writeFileSync(join(root, dir, 'package.json'), JSON.stringify(manifest));
  }
}
const has = (dir: string) => existsSync(join(root, dir));

describe('pruneRuntimeModules', () => {
  test('keeps dependencies, required peers and workspaces; removes build tools and optional peers', () => {
    tree({
      'apps/api': { dependencies: { '@openkey/tee': 'workspace:*', auth: '1' }, devDependencies: { compiler: '1' } },
      'packages/tee': { dependencies: { sdk: '1' }, devDependencies: { compiler: '1' } },
      'node_modules/sdk': { peerDependencies: { hashes: '^1' }, optionalDependencies: { absent: '1', extra: '1' } },
      'node_modules/sdk/node_modules/hashes': { version: '1.0.0' },
      'node_modules/hashes': { version: '2.0.0' },
      'node_modules/extra': {},
      'node_modules/auth': { peerDependencies: { framework: '*' }, peerDependenciesMeta: { framework: { optional: true } } },
      'node_modules/framework': { dependencies: { 'framework-dep': '1' } },
      'node_modules/framework-dep': {},
      'node_modules/compiler': {},
      'node_modules/@scope/tool': {},
    });
    mkdirSync(join(root, 'node_modules/@openkey'), { recursive: true });
    symlinkSync('../../packages/tee', join(root, 'node_modules/@openkey/tee'));

    expect(pruneRuntimeModules(root)).toEqual({ kept: 6, removed: 5 });
    for (const dir of ['@openkey/tee', 'sdk', 'sdk/node_modules/hashes', 'extra', 'auth']) expect(has(join('node_modules', dir))).toBe(true);
    for (const dir of ['hashes', 'framework', 'framework-dep', 'compiler', '@scope/tool']) expect(has(join('node_modules', dir))).toBe(false);
  });

  test('refuses a tree in which a needed package is missing, and removes nothing', () => {
    tree({
      'apps/api': { dependencies: { sdk: '1' } },
      'node_modules/sdk': { peerDependencies: { hashes: '^1' } },
      'node_modules/compiler': {},
    });
    expect(() => pruneRuntimeModules(root)).toThrow('needs hashes');
    expect(has('node_modules/compiler')).toBe(true);
  });
});
