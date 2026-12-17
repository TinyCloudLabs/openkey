// app.html's %openkey.*% placeholders are filled by hooks.server.ts's page transform. A placeholder that is left in
// place makes its inline script a syntax error, so every one, however many times it appears, must be replaced.
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const appHtml = readFileSync(resolve(import.meta.dir, '../app.html'), 'utf8');
const hooks = readFileSync(resolve(import.meta.dir, '../hooks.server.ts'), 'utf8');

describe('app.html placeholders', () => {
  const placeholders = [...new Set(appHtml.match(/%openkey\.[a-z_]+%/g) ?? [])];

  test('the page has placeholders to fill', () => {
    expect(placeholders.length).toBeGreaterThan(0);
  });

  test.each(placeholders)('%s is replaced everywhere it appears', (placeholder) => {
    expect(hooks).toContain(`.replaceAll('${placeholder}'`);
    expect(hooks).not.toContain(`.replace('${placeholder}'`);
  });
});
