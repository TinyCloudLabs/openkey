import { test, expect } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createPrismaClient } from '../packages/db/src/index';
import { manageOneClients } from './one-voiceprint-clients';

test('only the pinned pair can be prepared, enabled and disabled; drift never revives a previous approval', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'one-voiceprint-'));
  try {
    const database = new PGlite(dir);
    try {
      const root = join(import.meta.dir, '../packages/db/prisma/migrations');
      const files = await readdir(root, { withFileTypes: true });
      for (const migration of files.filter(f => f.isDirectory()).map(f => f.name).sort()) {
        await database.exec(await Bun.file(join(root, migration, 'migration.sql')).text());
      }
    } finally { await database.close(); }
    const db = createPrismaClient({ connectionString: `pglite:${dir}` });
    try {
      const common = { name: 'One', uri: 'https://tinycloud.one', public: true, tokenEndpointAuthMethod: 'none',
        scopes: ['openid', 'email', 'keys', 'offline_access'], contacts: [] };
      const web = { ...common, id: 'web', clientId: 'ok_b7f45f3f3a0cb66ebc361bd4badfe15d', type: 'spa',
        redirectUris: ['https://tinycloud.one/voiceprint-connect/'] };
      const native = { ...common, id: 'native', clientId: 'ok_8612b49215b1b22710ddb40f4a6d1828', type: 'native',
        redirectUris: ['xyz.tinycloud.exo://oauth/voiceprints', 'http://127.0.0.1:49173/oauth/voiceprints'] };
      const legacy = { ...web, id: 'other', clientId: 'unrelated', redirectUris: [...web.redirectUris, 'http://localhost:5173/voiceprint-connect/'] };
      await db.oauthClient.createMany({ data: [web, native, legacy] });
      const run = (mode: string) => manageOneClients(db, mode, `${mode}-one-voiceprints`);
      expect(await run('audit')).toMatchObject({ active: false, implicitPKCE: 2 });
      await expect(run('enable')).rejects.toThrow('Prepare PKCE');
      await db.oauthClient.update({ where: { id: 'web' }, data: { redirectUris: legacy.redirectUris } });
      await expect(run('prepare')).rejects.toThrow('Unexpected web');
      expect(await db.oauthClient.count({ where: { requirePKCE: true } })).toBe(0);
      await db.oauthClient.update({ where: { id: 'web' }, data: { redirectUris: web.redirectUris } });
      expect(await run('prepare')).toMatchObject({ active: false, verifiedMembers: 0, implicitPKCE: 0 });
      expect((await db.oauthClient.findUniqueOrThrow({ where: { id: legacy.id } })).requirePKCE).toBeNull();
      await expect(manageOneClients(db, 'enable', 'prepare-one-voiceprints')).rejects.toThrow('confirmation');
      await db.biometricFamilyMember.create({ data: { clientId: legacy.clientId, kind: 'web' } });
      await expect(run('enable')).rejects.toThrow('Unexpected membership');
      await db.biometricFamilyMember.delete({ where: { clientId: legacy.clientId } });
      expect(await run('enable')).toMatchObject({ active: true, verifiedMembers: 2 });
      const previous = await db.biometricFamilyMember.findMany({ orderBy: { id: 'asc' } });
      await run('enable');
      expect(await db.biometricFamilyMember.findMany({ orderBy: { id: 'asc' } })).toEqual(previous);
      await db.oauthClient.update({ where: { id: native.id }, data: { disabled: true } });
      await expect(run('enable')).rejects.toThrow('Unexpected native');
      expect(await run('disable')).toEqual({ removed: 2, remaining: 0 });
      await db.oauthClient.update({ where: { id: native.id }, data: { disabled: false } });
      await run('enable');
      expect(await db.biometricFamilyMember.count({ where: { id: { in: previous.map(m => m.id) } } })).toBe(0);
    } finally { await db.$disconnect(); }
  } finally { await rm(dir, { recursive: true, force: true }); }
}, 60_000);
