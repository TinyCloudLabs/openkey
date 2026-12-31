import { expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const prodComposePath = resolve(import.meta.dir, '../../../../docker-compose.prod.yml');
const entrypointFixturePath = resolve(import.meta.dir, 'fixtures/dstack-ingress-entrypoint.sh');

// Pinned image digest in docker-compose.prod.yml and sha256 of its /scripts/entrypoint.sh
// extracted and hash-verified from the public registry layer. Refresh both together when
// bumping the dstack-ingress image pin, and run scripts/test-ingress-access-log.sh: the wrapper
// doesn't start nginx if the new image's nginx.conf isn't the one it knows.
const PINNED_INGRESS_IMAGE =
  'ghcr.io/tinycloudlabs/openkey-ingress@sha256:b9b8128b6e562c3c273d7725068282c3ed6eb7da781535eb6223c7b74848cb27';
const PINNED_ENTRYPOINT_SHA256 =
  '9f09cfdec7ad69824269a7d70345d41cd5aebc70be95c44f4c5372d61063a372';

type ComposeDoc = {
  services?: {
    api?: {
      environment?: unknown;
    };
    'dstack-ingress'?: {
      image?: unknown;
      environment?: unknown;
      entrypoint?: unknown;
      command?: unknown;
    };
  };
};

function readIngressConfig() {
  const compose = Bun.YAML.parse(readFileSync(prodComposePath, 'utf8')) as ComposeDoc;
  const ingress = compose.services?.['dstack-ingress'];
  expect(ingress).toBeDefined();
  const entrypoint = ingress?.entrypoint as unknown[];
  const rawScript = entrypoint[2] as string;
  const unescapedScript = rawScript.replaceAll('$$', '$');
  return { ingress: ingress!, entrypoint, unescapedScript };
}

function extractNoDnsAndGuard(unescapedScript: string): { noDnsSed: string; guardBlock: string; tolerantSed: string } {
  const noDnsMatch = unescapedScript.match(
    /sed -e 's\/\^\\\(\[\[:space:\]\]\*\\\)set_alias_record[\s\S]*?\/scripts\/entrypoint\.sh > \/tmp\/entrypoint\.no-dns\.sh/,
  );
  expect(noDnsMatch).not.toBeNull();

  const guardMatch = unescapedScript.match(
    /if sed -e '\/\^set_alias_record\(\) \{\$\/,\/\^\}\$\/d'[\s\S]*?exit 1\nfi/,
  );
  expect(guardMatch).not.toBeNull();

  const tolerantMatch = unescapedScript.match(
    /sed -e '\/\^set -e\$\/d'[\s\S]*?\/tmp\/entrypoint\.no-dns\.sh > \/tmp\/entrypoint\.tolerant\.sh/,
  );
  expect(tolerantMatch).not.toBeNull();

  return {
    noDnsSed: noDnsMatch![0],
    guardBlock: guardMatch![0],
    tolerantSed: tolerantMatch![0],
  };
}

test('dstack-ingress image pin matches vendored sha256-verified entrypoint fixture', () => {
  const { ingress } = readIngressConfig();
  expect(ingress.image).toBe(PINNED_INGRESS_IMAGE);

  const fixtureBytes = readFileSync(entrypointFixturePath);
  const actualSha256 = createHash('sha256').update(fixtureBytes).digest('hex');
  expect(actualSha256).toBe(PINNED_ENTRYPOINT_SHA256);
});

test('dstack-ingress sets explicit nginx CMD alongside no-DNS fast-start entrypoint wrapper', () => {
  const { ingress, entrypoint, unescapedScript } = readIngressConfig();

  expect(Array.isArray(ingress.environment)).toBe(true);
  const envEntries = ingress.environment as string[];
  expect(envEntries).toContain('SET_CAA=false');
  expect(envEntries).not.toContain('SET_CAA=true');

  expect(Array.isArray(entrypoint)).toBe(true);
  expect(entrypoint.slice(0, 2)).toEqual(['/bin/bash', '-c']);
  expect(typeof entrypoint[2]).toBe('string');
  expect(entrypoint[3]).toBe('ingress-wrapper');

  // Guard against PR #870 regression: overriding entrypoint clears Docker CMD in Compose,
  // so command must be set explicitly to preserve the image's default CMD.
  expect(ingress.command).toEqual(['nginx', '-g', 'daemon off;']);

  expect(unescapedScript).toContain('openssl x509 -checkend 86400');
  expect(unescapedScript).toContain('exec bash /tmp/entrypoint.no-dns.sh "$@"');
  expect(unescapedScript).not.toContain('exec /scripts/entrypoint.sh "$@"');

  const syntax = Bun.spawnSync(['bash', '-n', '-c', unescapedScript], {
    stdout: 'pipe',
    stderr: 'pipe',
  });
  expect(syntax.exitCode).toBe(0);
});

test('dstack-ingress wrapper strips set_alias_record and set_txt_record from the real pinned entrypoint on both paths while preserving certbot dns-01 and nginx', () => {
  const { unescapedScript } = readIngressConfig();
  const { noDnsSed, guardBlock, tolerantSed } = extractNoDnsAndGuard(unescapedScript);

  const dir = mkdtempSync(join(tmpdir(), 'openkey-ingress-test-'));
  try {
    const noDnsScript = join(dir, 'entrypoint.no-dns.sh');
    const tolerantScript = join(dir, 'entrypoint.tolerant.sh');
    const binDir = join(dir, 'bin');
    const logFile = join(dir, 'calls.log');

    Bun.spawnSync(['mkdir', '-p', binDir]);
    const makeStub = (name: string, body: string) => {
      const p = join(binDir, name);
      writeFileSync(p, `#!/bin/bash\n${body}\n`);
      chmodSync(p, 0o755);
    };
    makeStub('dnsman.py', `echo "DNSMAN:$*" >> "${logFile}"; exit 99`);
    makeStub('certman.py', `echo "CERTMAN:$*" >> "${logFile}"`);
    makeStub('get-all-domains.sh', 'echo "api.openkey.so"');
    makeStub('renew-certificate.sh', `echo "RENEW_CERT:$*" >> "${logFile}"`);
    makeStub('generate-evidences.sh', `echo "EVIDENCES" >> "${logFile}"`);
    makeStub('renewal-daemon.sh', `echo "RENEWAL_DAEMON" >> "${logFile}"`);
    makeStub('nginx', `echo "NGINX:$*" >> "${logFile}"`);

    const runNoDnsAndGuard =
      noDnsSed
        .replace('/scripts/entrypoint.sh', entrypointFixturePath)
        .replace('/tmp/entrypoint.no-dns.sh', noDnsScript) +
      '\n' +
      guardBlock.replace('/tmp/entrypoint.no-dns.sh', noDnsScript);

    const rewriteRes = Bun.spawnSync(['bash', '-c', runNoDnsAndGuard], { stdout: 'pipe', stderr: 'pipe' });
    expect(rewriteRes.exitCode).toBe(0);
    expect(Bun.spawnSync(['bash', '-n', noDnsScript]).exitCode).toBe(0);

    // Execute the rewritten real pinned entrypoint's process_domain function directly (avoids writing /etc/nginx or /.bootstrapped).
    const noDnsContents = readFileSync(noDnsScript, 'utf8');
    const fallbackProbe = Bun.spawnSync(
      [
        'bash',
        '-c',
        `source <(sed -n '/^set_alias_record() {/,/^bootstrap() {/p' "${noDnsScript}" | sed '$d')
process_domain "api.openkey.so"`,
      ],
      {
        env: { ...process.env, PATH: `${binDir}:${process.env.PATH}`, SET_CAA: 'false' },
        stdout: 'pipe',
        stderr: 'pipe',
      },
    );
    expect(fallbackProbe.exitCode).toBe(0);
    const probeOut = fallbackProbe.stdout.toString();
    expect(probeOut).toContain('skipping CNAME alias update');
    expect(probeOut).toContain('skipping TXT app-address update');
    expect(probeOut).toContain('Skipping CAA record setup');

    const callLog = readFileSync(logFile, 'utf8');
    expect(callLog).not.toContain('DNSMAN:');
    expect(callLog).toContain('RENEW_CERT:api.openkey.so');

    // Verify setup_nginx_conf extraction used by the fast-start path still matches the real pinned script.
    const setupConfCheck = Bun.spawnSync(
      ['bash', '-c', `sed -n '/^setup_nginx_conf() {$/,/^EOF$/p' "${entrypointFixturePath}"`],
      { stdout: 'pipe', stderr: 'pipe' },
    );
    expect(setupConfCheck.exitCode).toBe(0);
    expect(setupConfCheck.stdout.toString()).toContain('ssl_certificate /etc/letsencrypt/live/${DOMAIN}/fullchain.pem;');

    // Fast-start background path: derives tolerant script from noDnsScript and reloads nginx instead of exec "$@".
    const runTolerantSed = tolerantSed
      .replace('/tmp/entrypoint.no-dns.sh', noDnsScript)
      .replace('/tmp/entrypoint.tolerant.sh', tolerantScript);
    expect(Bun.spawnSync(['bash', '-c', runTolerantSed]).exitCode).toBe(0);
    expect(Bun.spawnSync(['bash', '-n', tolerantScript]).exitCode).toBe(0);

    const tolerantContents = readFileSync(tolerantScript, 'utf8');
    expect(tolerantContents).toContain('nginx -s reload || true');
    expect(tolerantContents).not.toContain('exec "$@"');
    expect(noDnsContents).toContain('exec "$@"');
    expect(noDnsContents).toContain('renewal-daemon.sh &');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('fail-closed guard rejects compound or direct DNS write invocations outside function definitions', () => {
  const { unescapedScript } = readIngressConfig();
  const { guardBlock } = extractNoDnsAndGuard(unescapedScript);

  const dir = mkdtempSync(join(tmpdir(), 'openkey-ingress-guard-'));
  try {
    const adversarialCases = [
      'if ! set_alias_record "$domain"; then exit 1; fi',
      'true && set_txt_record "$domain"',
      'out=$(set_alias_record "$domain")',
      'dnsman.py set_alias --domain "$domain" --content "$GATEWAY_DOMAIN"',
      'dnsman.py set_txt --domain "_dstack-app-address.$domain" --content "$APP_ID:$PORT"',
    ];

    for (const payload of adversarialCases) {
      const candidate = join(dir, 'candidate.sh');
      writeFileSync(
        candidate,
        `#!/bin/bash
set_alias_record() {
  dnsman.py set_alias --domain "$1"
}
set_txt_record() {
  dnsman.py set_txt --domain "$1"
}
process_domain() {
  ${payload}
}
`,
      );
      const res = Bun.spawnSync(
        ['bash', '-c', guardBlock.replace('/tmp/entrypoint.no-dns.sh', candidate)],
        { stdout: 'pipe', stderr: 'pipe' },
      );
      expect(res.exitCode).toBe(1);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('ingress access records have a fixed label for every first path segment the API mounts', () => {
  const { unescapedScript } = readIngressConfig();
  const [, routes] = unescapedScript.match(/map \$uri \$tc_route \{\n([\s\S]*?)\n\}/)!;
  const lines = routes!.split('\n').map((line) => line.trim());
  expect(lines[0]).toMatch(/^default\s+"<other>";$/);
  const labels = lines.slice(1).map((line) => {
    const [, pattern, label] = line.match(/^~(\S+)\s+(\/[a-z./-]+);$/)!;
    // The label is the pattern's own fixed text, so it can't hold anything from a request.
    expect(pattern!.replace(/^\^|(\(\/\|\$\)|\$|\/)$/g, '').replaceAll('\\.', '.')).toBe(label!);
    return label!;
  });

  const source = (file: string) => readFileSync(resolve(import.meta.dir, '..', file), 'utf8');
  const segment = (path: string) => path.match(/^\/api\/[^/:*]+|^\/[^/:*]+/)?.[0];
  const mounted = [
    ...source('index.ts').matchAll(/^app\.(?:route|get|post|put|patch|delete)\(\s*'([^']+)'/gm),
    ...[...source('routes/approval-requests.ts').matchAll(/^approvalRequestRouter\.(?:get|post|put|patch|delete)\(\s*'([^']+)'/gm)]
      .map(([all, path]) => [all, `/api${path}`]),
    ...source('services/org-owner-check.ts').matchAll(/ORG_OWNER_CHECK_PATH = '([^']+)'/g),
  ].map(([, path]) => segment(path!)!);
  const own = ['/evidences'];
  expect([...new Set(labels)].sort()).toEqual([...new Set([...mounted.filter((path) => path !== '/api'), '/api/auth', ...own])].sort());
});

test('api service in docker-compose.prod.yml pins NODE_ENV=production and never test', () => {
  const compose = Bun.YAML.parse(readFileSync(prodComposePath, 'utf8')) as ComposeDoc;
  const env = compose.services?.api?.environment;
  const entries = Array.isArray(env)
    ? env.filter((entry): entry is string => typeof entry === 'string')
    : Object.entries((env ?? {}) as Record<string, unknown>).map(([k, v]) => `${k}=${String(v ?? '')}`);
  const nodeEnvEntries = entries.filter((entry) => entry.startsWith('NODE_ENV='));
  expect(nodeEnvEntries).toEqual(['NODE_ENV=production']);
  expect(entries.some((entry) => entry === 'NODE_ENV=test' || entry.includes('${NODE_ENV'))).toBe(false);
});
