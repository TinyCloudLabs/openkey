// TC-946 optional item 8: run the pinned bootstrap (OpenKey 56ac88d6 wrapper + @tinycloud/bootstrap 2.8.0-beta.1
// + sdk-core 2.6.1) against a LOCAL tinycloud-node with an instrumented fetch. Never against prod.
// Usage: TINYCLOUD_BOOTSTRAP_HOST=http://127.0.0.1:9146 bun run tc946-bootstrap-local.ts [runs]
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

const host = process.env.TINYCLOUD_BOOTSTRAP_HOST;
if (!host || !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(host)) {
  throw new Error('refusing: TINYCLOUD_BOOTSTRAP_HOST must be a local http://127.0.0.1:<port> node');
}
if (process.env.NODE_ENV === 'production') throw new Error('refusing: NODE_ENV=production');

type Rec = { seq: number; t0: number; t1: number; method: string; path: string; status: number | string; inflightAtStart: number };
const recs: Rec[] = [];
let inflight = 0;
let seq = 0;
const realFetch = globalThis.fetch;
globalThis.fetch = (async (input: any, init?: any) => {
  const url = typeof input === 'string' ? input : input.url;
  const method = (init?.method ?? 'GET').toUpperCase();
  const path = url.replace(host, '').replace(/tinycloud:pkh:eip155:1:0x[0-9a-fA-F]{40}:/g, '<pkh>:').replace(/did:pkh:eip155:1:0x[0-9a-fA-F]{40}/g, '<did>');
  const rec: Rec = { seq: ++seq, t0: performance.now(), t1: 0, method, path, status: 'pending', inflightAtStart: inflight };
  inflight++;
  recs.push(rec);
  try {
    const res = await realFetch(input, init);
    rec.status = res.status;
    return res;
  } catch (e: any) {
    rec.status = `ERR ${e?.code ?? e?.name ?? ''}`;
    throw e;
  } finally {
    inflight--;
    rec.t1 = performance.now();
  }
}) as any;

// Minimal in-memory stand-in for the two Prisma delegates the wrapper uses.
function fakePrisma() {
  const rows = new Map<string, any>();
  const k = (w: any) => JSON.stringify(w.keyId_chainId_tinycloudHost_bootstrapVersion ?? [w.keyId, w.chainId, w.tinycloudHost, w.bootstrapVersion]);
  const match = (row: any, where: any) => Object.entries(where).every(([key, v]) => key === 'OR' ? (v as any[]).some((o) => match(row, o)) : (typeof v === 'object' && v && 'not' in (v as any)) ? row[key] !== (v as any).not : (typeof v === 'object' && v && 'lt' in (v as any)) ? row[key] < (v as any).lt : row[key] === v);
  return {
    user: { findUnique: async () => ({ autoSignEnabled: true }) },
    tinyCloudBootstrapState: {
      findUnique: async ({ where }: any) => rows.get(k(where)) ?? null,
      create: async ({ data }: any) => { const key = k(data); if (rows.has(key)) throw new Error('unique'); rows.set(key, { ...data }); return data; },
      updateMany: async ({ where, data }: any) => { let count = 0; for (const row of rows.values()) if (match(row, where)) { Object.assign(row, data); count++; } return { count }; },
    },
    _rows: rows,
  };
}

const { ensureTinyCloudBootstrap } = await import('./src/services/tinycloud-bootstrap');
const runs = Number(process.argv[2] ?? 1);
for (let run = 1; run <= runs; run++) {
  recs.length = 0; seq = 0;
  const pk = generatePrivateKey();
  const address = privateKeyToAccount(pk).address;
  const prisma = fakePrisma();
  const T0 = performance.now();
  const outcome = await ensureTinyCloudBootstrap({ prisma: prisma as any, userId: 'u', key: { id: `k${run}`, address, keyType: 'MANAGED' }, privateKey: pk, host, chainId: 1 });
  const T1 = performance.now();
  const row = [...prisma._rows.values()][0];
  console.log(`\n=== run ${run}: outcome=${JSON.stringify(outcome)} total=${(T1 - T0).toFixed(0)} ms requests=${recs.length} row.status=${row?.status} reason=${row?.failureReason ?? ''}`);
  // Group into rounds: a new round starts when a request begins after all earlier ones have finished.
  let roundNo = 0; let roundEnd = -1; const rounds: Array<Rec[]> = [];
  for (const r of recs.slice().sort((a, b) => a.t0 - b.t0)) {
    if (r.t0 >= roundEnd - 0.5) { roundNo++; rounds.push([]); }
    rounds[rounds.length - 1].push(r);
    roundEnd = Math.max(roundEnd, r.t1);
  }
  console.log('seq  start_ms  dur_ms  par  method path -> status');
  for (const r of recs) console.log(`${String(r.seq).padStart(3)}  ${(r.t0 - T0).toFixed(0).padStart(7)}  ${(r.t1 - r.t0).toFixed(0).padStart(6)}  ${String(r.inflightAtStart + 1).padStart(3)}  ${r.method} ${r.path} -> ${r.status}`);
  console.log(`rounds=${rounds.length}: ` + rounds.map((g, i) => `R${i + 1}[n=${g.length}, ${(Math.max(...g.map((x) => x.t1)) - Math.min(...g.map((x) => x.t0))).toFixed(0)} ms]`).join(' '));
  const byPath = new Map<string, number[]>();
  for (const r of recs) { const key = `${r.method} ${r.path.replace(/<pkh>:[a-z]+/g, '<space>').replace(/\/invoke$/, '/invoke')}`; byPath.set(key, [...(byPath.get(key) ?? []), r.t1 - r.t0]); }
  console.log('per-endpoint median ms: ' + [...byPath.entries()].map(([p, ds]) => `${p}=${ds.sort((a, b) => a - b)[Math.floor(ds.length / 2)].toFixed(0)}(n=${ds.length})`).join('; '));
  console.log('dns stats:', JSON.stringify((await import('bun')).dns.getCacheStats()));
}
