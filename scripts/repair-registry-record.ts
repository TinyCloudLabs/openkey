#!/usr/bin/env bun
// Completes an owner's existing, incomplete TinyCloud location record (v2) for an OpenKey-managed key. One-off operator
// tool for records that account setup won't touch because a record already exists (it answers `present`). The logic and
// its safety rules are in apps/api/src/services/account-record-repair.ts: it only adds the missing account spaces
// (read-write on the record's node) and fills a null encryption node; it never removes or changes anything, and it
// refuses before signing if the merged record isn't exactly the current record plus those additions.
//
// Usage
//   bun run scripts/repair-registry-record.ts --address 0x… [--node-did did:key:… --node-url https://…] [--apply]
//
//   Without --apply it is a dry run: it reads the registry and the node (public, read-only), prints the current record
//   and the record it would publish, and stops before anything is signed. With --apply it signs with the owner's managed
//   key and publishes. Pass --node-did/--node-url only when the record names more than one node, or to add a node the
//   record doesn't name yet (its identity is checked first).
//
// Environment and access
//   TEE_MODE=production  Required (the API's modules refuse to load without it). A dry run never derives a key.
//   DATABASE_URL         The production OpenKey database. Optional for a dry run (the key isn't checked then);
//                        required with --apply, to read the owner's ethereum_keys row (sealedBlob, sealingContext).
//   dstack               --apply unseals the key exactly as the API does (managed-key-signing.ts): the sealing key is
//                        derived from the openkey-api app's dstack KMS through /var/run/dstack.sock. That derivation only
//                        gives the right key inside the openkey-api CVM (same app id), so --apply must run there, from an
//                        image that contains this script. Anywhere else unsealing fails and nothing is published.
//   Network              https://registry.tinycloud.xyz and the record's node (https://tee.node.tinycloud.xyz).
import { getAddress, isAddress } from 'viem';
import { parseArgs } from 'node:util';
import { createPrismaClient } from '../packages/db/src/index';
import { repairAccountRecord, type RepairKey } from '../apps/api/src/services/account-record-repair';

// The API's log module replaces `console` with redacted structured events; this tool's output goes to the streams.
const print = (text: string) => process.stdout.write(`${text}\n`);
const warn = (text: string) => process.stderr.write(`${text}\n`);

function usage(message: string): never {
  warn(`${message}\nusage: bun run scripts/repair-registry-record.ts --address 0x… [--node-did did:key:… --node-url https://…] [--apply]`);
  process.exit(2);
}

async function loadKey(address: string): Promise<RepairKey | undefined> {
  if (!process.env.DATABASE_URL) return undefined;
  const database = createPrismaClient();
  try {
    const key = await database.ethereumKey.findFirst({
      where: { address: { equals: address, mode: 'insensitive' }, archivedAt: null },
      select: { userId: true, address: true, keyType: true, sealedBlob: true, sealingContext: true },
    });
    if (!key) throw new Error(`No live OpenKey key row for ${address}.`);
    if (key.keyType !== 'MANAGED' || !key.sealedBlob) throw new Error(`The key for ${address} isn't an OpenKey-managed key with a sealed blob.`);
    return key;
  } finally {
    await database.$disconnect();
  }
}

async function main() {
  const { values } = parseArgs({
    options: {
      address: { type: 'string' },
      apply: { type: 'boolean', default: false },
      'node-did': { type: 'string' },
      'node-url': { type: 'string' },
    },
    strict: true,
  });
  if (!values.address || !isAddress(values.address, { strict: false })) usage('--address must be an Ethereum address.');
  if (Boolean(values['node-did']) !== Boolean(values['node-url'])) usage('--node-did and --node-url go together.');
  const address = getAddress(values.address);
  const apply = values.apply === true;
  if (apply && !process.env.DATABASE_URL) usage('--apply needs DATABASE_URL to load the managed key.');

  const key = await loadKey(address);
  if (!key) warn('DATABASE_URL is not set: the owner\'s key was not checked (dry run only).');

  const result = await repairAccountRecord({
    address,
    apply,
    ...(key ? { key } : {}),
    ...(values['node-did'] ? { node: { did: values['node-did'], url: values['node-url']! } } : {}),
  });

  const out = (label: string, value: unknown) => print(`${label}\n${JSON.stringify(value, null, 2)}\n`);
  if (result.state === 'complete') {
    out('Current record (complete, nothing to do):', result.current);
    return;
  }
  out('Current record:', result.current);
  out('Node:', result.node);
  out('Spaces added:', result.addedSpaces);
  print(`Encryption node: ${result.setsEncryptionNode ? `set to ${result.node.did}` : 'unchanged'}\n`);
  if (result.state === 'planned') {
    out('Proposed record (not signed, not published):', result.proposed);
    print('Dry run. Re-run with --apply to sign and publish.');
    return;
  }
  out('Published record:', result.record);
  print(`Verify: curl https://registry.tinycloud.xyz/v2/locations/${address}`);
}

if (import.meta.main) {
  main().catch((error) => {
    const code = error && typeof error === 'object' && 'code' in error ? ` [${String((error as { code: unknown }).code)}]` : '';
    warn(`${error instanceof Error ? error.message : String(error)}${code}`);
    process.exit(1);
  });
}
