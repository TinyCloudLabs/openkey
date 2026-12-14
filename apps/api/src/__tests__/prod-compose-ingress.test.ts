import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const prodComposePath = resolve(import.meta.dir, '../../../../docker-compose.prod.yml');

type ComposeDoc = {
  services?: {
    'dstack-ingress'?: {
      entrypoint?: unknown;
      command?: unknown;
    };
  };
};

test('dstack-ingress sets explicit nginx CMD alongside fast-start entrypoint wrapper', () => {
  const compose = Bun.YAML.parse(readFileSync(prodComposePath, 'utf8')) as ComposeDoc;
  const ingress = compose.services?.['dstack-ingress'];
  expect(ingress).toBeDefined();

  expect(Array.isArray(ingress?.entrypoint)).toBe(true);
  const entrypoint = ingress?.entrypoint as unknown[];
  expect(entrypoint.slice(0, 2)).toEqual(['/bin/bash', '-c']);
  expect(typeof entrypoint[2]).toBe('string');
  expect(entrypoint[3]).toBe('ingress-wrapper');

  // Guard against PR #870 regression: overriding entrypoint clears Docker CMD in Compose,
  // so command must be set explicitly to preserve the image's default CMD.
  expect(ingress?.command).toEqual(['nginx', '-g', 'daemon off;']);

  const rawScript = entrypoint[2] as string;
  const unescapedScript = rawScript.replaceAll('$$', '$');
  expect(unescapedScript).toContain('openssl x509 -checkend 86400');
  expect(unescapedScript).toContain('exec /scripts/entrypoint.sh "$@"');

  const syntax = Bun.spawnSync(['bash', '-n', '-c', unescapedScript], {
    stdout: 'pipe',
    stderr: 'pipe',
  });
  expect(syntax.exitCode).toBe(0);
});
