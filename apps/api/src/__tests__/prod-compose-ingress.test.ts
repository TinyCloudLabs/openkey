import { expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const prodComposePath = resolve(import.meta.dir, '../../../../docker-compose.prod.yml');

type ComposeDoc = {
  services?: {
    'dstack-ingress'?: {
      environment?: unknown;
      entrypoint?: unknown;
      command?: unknown;
    };
  };
};

test('dstack-ingress sets explicit nginx CMD alongside no-DNS fast-start entrypoint wrapper', () => {
  const compose = Bun.YAML.parse(readFileSync(prodComposePath, 'utf8')) as ComposeDoc;
  const ingress = compose.services?.['dstack-ingress'];
  expect(ingress).toBeDefined();

  expect(Array.isArray(ingress?.environment)).toBe(true);
  const envEntries = ingress?.environment as string[];
  expect(envEntries).toContain('SET_CAA=false');
  expect(envEntries).not.toContain('SET_CAA=true');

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
  expect(unescapedScript).toContain('exec bash /tmp/entrypoint.no-dns.sh "$@"');
  expect(unescapedScript).not.toContain('exec /scripts/entrypoint.sh "$@"');

  const syntax = Bun.spawnSync(['bash', '-n', '-c', unescapedScript], {
    stdout: 'pipe',
    stderr: 'pipe',
  });
  expect(syntax.exitCode).toBe(0);
});

test('dstack-ingress wrapper strips set_alias_record and set_txt_record on both fallback and fast-start paths while preserving certbot dns-01 and nginx', () => {
  const compose = Bun.YAML.parse(readFileSync(prodComposePath, 'utf8')) as ComposeDoc;
  const rawScript = (compose.services?.['dstack-ingress']?.entrypoint as string[])[2];
  const unescapedScript = rawScript.replaceAll('$$', '$');

  const dir = mkdtempSync(join(tmpdir(), 'openkey-ingress-test-'));
  try {
    const stockScript = join(dir, 'entrypoint.sh');
    const noDnsScript = join(dir, 'entrypoint.no-dns.sh');
    const tolerantScript = join(dir, 'entrypoint.tolerant.sh');

    // Representative excerpt of dstacktee/dstack-ingress:20250924 /scripts/entrypoint.sh.
    writeFileSync(
      stockScript,
      `#!/bin/bash
set -e
set_alias_record() {
    echo "CALLED_ALIAS:$1"
    exit 1
}
set_txt_record() {
    echo "CALLED_TXT:$1"
    exit 1
}
set_caa_record() {
    if [ "$SET_CAA" != "true" ]; then
        echo "SKIPPED_CAA:$1"
        return
    fi
    echo "CALLED_CAA:$1"
}
process_domain() {
    local domain="$1"
    set_alias_record "$domain"
    set_txt_record "$domain"
    echo "RENEW_CERT:$domain"
    set_caa_record "$domain"
    echo "RENEW_CERT_2:$domain"
}
process_domain "api.openkey.so"
exec "$@"
`,
    );

    const noDnsSed = unescapedScript.match(/sed -e 's\/\^\\\(\[\[:space:\]\]\*\\\)set_alias_record[\s\S]*?\/scripts\/entrypoint\.sh > \/tmp\/entrypoint\.no-dns\.sh/);
    expect(noDnsSed).not.toBeNull();
    const runNoDnsSed = noDnsSed![0]
      .replace('/scripts/entrypoint.sh', stockScript)
      .replace('/tmp/entrypoint.no-dns.sh', noDnsScript);
    expect(Bun.spawnSync(['bash', '-c', runNoDnsSed]).exitCode).toBe(0);
    expect(Bun.spawnSync(['bash', '-n', noDnsScript]).exitCode).toBe(0);

    // Fallback path: runs noDnsScript directly and executes final command without DNS/CAA writes.
    const fallbackRun = Bun.spawnSync(['bash', noDnsScript, 'echo', 'STARTED_NGINX'], {
      env: { ...process.env, SET_CAA: 'false' },
      stdout: 'pipe',
      stderr: 'pipe',
    });
    expect(fallbackRun.exitCode).toBe(0);
    const fallbackOut = fallbackRun.stdout.toString();
    expect(fallbackOut).not.toContain('CALLED_ALIAS');
    expect(fallbackOut).not.toContain('CALLED_TXT');
    expect(fallbackOut).not.toContain('CALLED_CAA');
    expect(fallbackOut).toContain('skipping set_alias_record');
    expect(fallbackOut).toContain('skipping set_txt_record');
    expect(fallbackOut).toContain('RENEW_CERT:api.openkey.so');
    expect(fallbackOut).toContain('SKIPPED_CAA:api.openkey.so');
    expect(fallbackOut).toContain('STARTED_NGINX');

    // Fast-start background path: derives tolerant script from noDnsScript and reloads nginx instead of exec "$@".
    const tolerantSed = unescapedScript.match(/sed -e '\/\^set -e\$\/d'[\s\S]*?\/tmp\/entrypoint\.no-dns\.sh > \/tmp\/entrypoint\.tolerant\.sh/);
    expect(tolerantSed).not.toBeNull();
    const runTolerantSed = tolerantSed![0]
      .replace('/tmp/entrypoint.no-dns.sh', noDnsScript)
      .replace('/tmp/entrypoint.tolerant.sh', tolerantScript);
    expect(Bun.spawnSync(['bash', '-c', runTolerantSed]).exitCode).toBe(0);
    expect(Bun.spawnSync(['bash', '-n', tolerantScript]).exitCode).toBe(0);

    const tolerantContents = readFileSync(tolerantScript, 'utf8');
    expect(tolerantContents).toContain('nginx -s reload || true');
    expect(tolerantContents).not.toMatch(/^[ \t]*(set_alias_record|set_txt_record)[ \t]+/m);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
