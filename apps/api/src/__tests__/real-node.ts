// A real tinycloud-node on loopback for the opt-in `*.real-node.test.ts` files: a private data directory and a fresh
// identity per start, removed by `stop`.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

export type RealNode = { host: string; stop(): Promise<void> };

async function freePort(): Promise<number> {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address() as { port: number };
  server.close();
  await once(server, 'close');
  return port;
}

/** Starts `binary`. Without `namedKeys` it lists no `encryption-named-keys-v1`, as a node from before them does. */
export async function startRealNode(binary: string, options: { namedKeys: boolean }): Promise<RealNode> {
  // Each test has a disposable DB, not a durability test. Avoid a shared disk's fsync queue on Linux.
  const directory = mkdtempSync(join(existsSync('/dev/shm') ? '/dev/shm' : tmpdir(), 'openkey-real-node-'));
  const dataDir = join(directory, 'data');
  mkdirSync(join(dataDir, 'blocks'), { recursive: true, mode: 0o700 });
  const port = await freePort();
  const host = `http://127.0.0.1:${port}`;
  const config = join(directory, 'tinycloud.toml');
  writeFileSync(config, [
    '[default]', 'address = "127.0.0.1"', `port = ${port}`, 'log_level = "critical"', '',
    '[default.storage]', `datadir = ${JSON.stringify(dataDir)}`, `database = ${JSON.stringify(`sqlite:${join(dataDir, 'caps.db')}?mode=rwc`)}`, '',
    '[default.keys]', 'type = "Static"', `secret = ${JSON.stringify(randomBytes(32).toString('base64url'))}`, '',
    '[default.encryption_network]', `named_keys_v1 = ${options.namedKeys}`,
    ...(options.namedKeys ? [`deletion_ledger_path = ${JSON.stringify(join(dataDir, 'deletion-ledger.jsonl'))}`] : []), '',
    '[default.telemetry]', 'enabled = false', '',
  ].join('\n'), { mode: 0o600 });
  const logPath = join(directory, 'node.log');
  const log = openSync(logPath, 'a', 0o600);
  const node = spawn(binary, [], {
    cwd: directory,
    env: { PATH: '/usr/bin:/bin', HOME: directory, TC_HOME: directory, TINYCLOUD_CONFIG_FILE: config, ROCKET_ADDRESS: '127.0.0.1', ROCKET_PORT: String(port) },
    stdio: ['ignore', log, log],
  });
  closeSync(log);
  const stop = async () => {
    if (node.exitCode === null && node.signalCode === null) {
      node.kill('SIGTERM');
      await Promise.race([once(node, 'exit'), delay(10_000)]);
      if (node.exitCode === null && node.signalCode === null) node.kill('SIGKILL');
    }
    rmSync(directory, { recursive: true, force: true });
  };
  for (let attempt = 0; attempt < 240; attempt++) {
    if (node.exitCode !== null) break;
    try { if ((await fetch(`${host}/info`)).ok) return { host, stop }; } catch { /* not up yet */ }
    await delay(250);
  }
  const output = readFileSync(logPath, 'utf8').slice(-2000);
  await stop();
  throw new Error(`tinycloud-node did not start:\n${output}`);
}
