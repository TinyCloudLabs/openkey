#!/usr/bin/env bun
// Leaves only the packages the API can load in node_modules, for the runtime image.
//
//   bun scripts/prune-runtime-modules.ts [repo root]
//
// Starts at apps/api and follows dependencies, optionalDependencies and required peers the way
// Node resolves them. Build tools and optional peers no workspace asks for (the Prisma CLI, the web
// framework) are not reached, so they are removed. Every package that stays keeps its version and
// its place, so it resolves exactly what it resolved before.
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

type Manifest = {
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  peerDependenciesMeta?: Record<string, { optional?: boolean }>;
};

/** The directory `name` resolves to from `from`, never looking above `root`. */
function find(name: string, from: string, root: string): string | undefined {
  for (let dir = from; ; dir = dirname(dir)) {
    const candidate = join(dir, 'node_modules', name);
    if (existsSync(join(candidate, 'package.json'))) return realpathSync(candidate);
    if (dir === root || dir === dirname(dir)) return undefined;
  }
}

export function reachable(root: string, entry: string): Set<string> {
  const kept = new Set<string>();
  const queue = [join(root, entry)];
  while (queue.length > 0) {
    const dir = queue.pop()!;
    if (kept.has(dir)) continue;
    kept.add(dir);
    const manifest: Manifest = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
    const optional = manifest.optionalDependencies ?? {};
    const required = new Set(Object.keys(manifest.dependencies ?? {}).filter((name) => !(name in optional)));
    for (const name of Object.keys(manifest.peerDependencies ?? {})) {
      if (!manifest.peerDependenciesMeta?.[name]?.optional && !(name in optional)) required.add(name);
    }
    for (const name of [...required, ...Object.keys(optional)]) {
      const found = find(name, dir, root);
      if (found) queue.push(found);
      else if (required.has(name)) throw new Error(`${dir} needs ${name}, which is not installed`);
    }
  }
  return kept;
}

/** Removes every package under a node_modules directory that is not in `kept`. */
function prune(modules: string, kept: Set<string>): number {
  if (!existsSync(modules)) return 0;
  let removed = 0;
  rmSync(join(modules, '.bin'), { recursive: true, force: true });
  const names = readdirSync(modules).flatMap((name) =>
    name.startsWith('@') ? readdirSync(join(modules, name)).map((child) => join(name, child)) : [name],
  );
  for (const name of names) {
    const path = join(modules, name);
    const link = lstatSync(path).isSymbolicLink();
    if (!link && !existsSync(join(path, 'package.json'))) continue;
    // A package nested in a removed one is unreachable too: resolution to it starts at its parent.
    if (existsSync(path) && kept.has(realpathSync(path))) {
      if (!link) removed += prune(join(path, 'node_modules'), kept);
    } else {
      rmSync(path, { recursive: true, force: true });
      removed += 1;
    }
  }
  return removed;
}

export function pruneRuntimeModules(root: string, entry = 'apps/api'): { kept: number; removed: number } {
  const base = realpathSync(root);
  const kept = reachable(base, entry);
  let removed = prune(join(base, 'node_modules'), kept);
  for (const dir of kept) {
    if (!dir.includes('/node_modules/')) removed += prune(join(dir, 'node_modules'), kept);
  }
  return { kept: kept.size, removed };
}

if (import.meta.main) {
  const { kept, removed } = pruneRuntimeModules(resolve(process.argv[2] ?? join(import.meta.dir, '..')));
  console.log(`runtime modules: kept ${kept}, removed ${removed}`);
}
