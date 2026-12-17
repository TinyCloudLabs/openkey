import { describe, expect, mock, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { join } from 'node:path';

const TEE_DIR = join(import.meta.dir, '..');

if (process.env.OPENKEY_TEE_REUSE_CHILD !== '1') {
  test('reuses a singleton DstackClient across TeeClient instances and recovers from init errors', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: TEE_DIR,
      env: {
        ...process.env,
        OPENKEY_TEE_REUSE_CHILD: '1',
        TEE_MODE: 'production',
      },
      stdout: 'pipe',
      stderr: 'pipe',
    });
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ]);
    expect(exitCode, stdout + stderr).toBe(0);
  });
} else {
  let ctorCalls = 0;
  let shouldThrow = true;
  let getKeyCalls = 0;
  let getQuoteCalls = 0;

  function makeValidTdxQuote(reportData: Buffer): string {
    const header = Buffer.alloc(48);
    header.writeUInt16LE(4, 0);
    header.writeUInt16LE(2, 2);
    header.writeUInt32LE(0x81, 4);
    const body = Buffer.concat([Buffer.alloc(520), reportData]);
    const sigLen = Buffer.alloc(4);
    sigLen.writeUInt32LE(64, 0);
    return Buffer.concat([header, body, sigLen, Buffer.alloc(64, 0x5a)]).toString('hex');
  }

  class MockDstackClient {
    constructor() {
      ctorCalls += 1;
      if (shouldThrow) {
        throw new Error('transient dstack init failure');
      }
    }

    async getKey(path: string) {
      getKeyCalls += 1;
      return {
        key: new Uint8Array(createHash('sha256').update(`key:${path}`).digest()),
        signature_chain: [],
      };
    }

    async getQuote(digest: Buffer) {
      getQuoteCalls += 1;
      const expected = Buffer.concat([digest, Buffer.alloc(32)]);
      return {
        quote: makeValidTdxQuote(expected),
        event_log: '[]',
        report_data: expected.toString('hex'),
        vm_config: '{}',
      };
    }
  }

  mock.module('@phala/dstack-sdk', () => ({
    DstackClient: MockDstackClient,
  }));

  const { createTeeClient } = await import('../src/index');

  describe('production DstackClient reuse', () => {
    test('clears the cached promise on constructor error and instantiates only once after recovery', async () => {
      const clientA = createTeeClient();
      const clientB = createTeeClient();

      // First call fails transiently; cached promise must be cleared so subsequent calls retry.
      await expect(clientA.deriveKey('openkey/key/test-1')).rejects.toThrow('transient dstack init failure');
      expect(ctorCalls).toBe(1);

      shouldThrow = false;

      // Concurrent and repeated deriveKey/getQuote calls across multiple TeeClient instances share one DstackClient.
      const [k1, k2, q1, q2] = await Promise.all([
        clientA.deriveKey('openkey/key/test-1'),
        clientB.deriveKey('openkey/key/test-2'),
        clientA.getQuote('binding-1'),
        clientB.getQuote('binding-2'),
      ]);

      expect(ctorCalls).toBe(2);
      expect(k1).toHaveLength(32);
      expect(k2).toHaveLength(32);
      expect(q1.reportDataSha256).toBe(createHash('sha256').update('binding-1', 'utf8').digest('hex'));
      expect(q2.reportDataSha256).toBe(createHash('sha256').update('binding-2', 'utf8').digest('hex'));

      // Subsequent calls from a third TeeClient instance still reuse the same DstackClient.
      const clientC = createTeeClient();
      await clientC.deriveKey('openkey/key/test-3');
      await clientC.getQuote('binding-3');

      expect(ctorCalls).toBe(2);
      expect(getKeyCalls).toBe(3);
      expect(getQuoteCalls).toBe(3);
    });
  });
}
