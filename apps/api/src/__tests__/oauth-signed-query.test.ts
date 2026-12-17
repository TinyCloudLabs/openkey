import { describe, expect, test } from 'bun:test';
import {
  noRepeatsOutsideSignedNames,
  queryRecordParams,
  signedQueryNamesExact,
} from '../services/oauth-signed-query';

describe('oauth signed query parameter envelope', () => {
  test('accepts a well-formed signed query with repeated ba_param', () => {
    const query = new URLSearchParams([
      ['client_id', 'client-1'],
      ['exp', '1900000000'],
      ['ba_iat', '1899999000'],
      ['ba_param', 'ba_iat'],
      ['ba_param', 'ba_param'],
      ['ba_param', 'client_id'],
      ['ba_param', 'exp'],
      ['sig', 'deadbeef'],
    ]);
    expect(signedQueryNamesExact(query)).toBe(true);
    expect(noRepeatsOutsideSignedNames(query)).toBe(true);
  });

  test('rejects duplicate non-ba_param keys, missing ba_param entries, or duplicate ba_param entries', () => {
    const duplicateClient = new URLSearchParams([
      ['client_id', 'a'],
      ['client_id', 'b'],
      ['ba_param', 'ba_param'],
      ['ba_param', 'client_id'],
      ['sig', 'deadbeef'],
    ]);
    expect(signedQueryNamesExact(duplicateClient)).toBe(false);
    expect(noRepeatsOutsideSignedNames(duplicateClient)).toBe(false);

    const extraUnsignedParam = new URLSearchParams([
      ['client_id', 'a'],
      ['scope', 'openid'],
      ['ba_param', 'ba_param'],
      ['ba_param', 'client_id'],
      ['sig', 'deadbeef'],
    ]);
    expect(signedQueryNamesExact(extraUnsignedParam)).toBe(false);
    expect(noRepeatsOutsideSignedNames(extraUnsignedParam)).toBe(false);

    const duplicateBaParam = new URLSearchParams([
      ['client_id', 'a'],
      ['ba_param', 'ba_param'],
      ['ba_param', 'client_id'],
      ['ba_param', 'client_id'],
      ['sig', 'deadbeef'],
    ]);
    expect(signedQueryNamesExact(duplicateBaParam)).toBe(false);
  });

  test('allows unsigned continuations with repeated ba_param but no other repeated keys', () => {
    const unsigned = new URLSearchParams([
      ['client_id', 'a'],
      ['ba_param', 'ba_param'],
      ['ba_param', 'client_id'],
    ]);
    expect(noRepeatsOutsideSignedNames(unsigned)).toBe(true);
    unsigned.append('client_id', 'b');
    expect(noRepeatsOutsideSignedNames(unsigned)).toBe(false);
  });

  test('converts Better Auth ctx.query records with array values', () => {
    const params = queryRecordParams({ client_id: 'c1', ba_param: ['ba_param', 'client_id'], unused: undefined });
    expect(params.get('client_id')).toBe('c1');
    expect(params.getAll('ba_param')).toEqual(['ba_param', 'client_id']);
    expect(params.has('unused')).toBe(false);
  });
});
