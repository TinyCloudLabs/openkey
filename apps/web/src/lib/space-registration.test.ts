// @ts-expect-error bun:test is a runtime-only module
import { describe, expect, test } from 'bun:test';
import {
  SPACE_REGISTRATION_COPY,
  SPACE_REGISTRATION_PROTOCOL_VERSION,
  SPACE_REGISTRATION_REQUEST,
  SPACE_REGISTRATION_RESPONSE,
  isValidSpaceName,
  readSpaceRegistrationBearer,
  readSpaceRegistrationRequest,
  spaceRegistrationAnswer,
  spaceRegistrationFailure,
  spaceRegistrationSuccess,
} from './space-registration';

const APP_ORIGIN = 'https://app.example';
const OPENKEY_ORIGIN = 'https://openkey.so';
const opener = { name: 'opener' } as unknown as MessageEventSource;
const foreignSource = { name: 'foreign' } as unknown as MessageEventSource;

describe('space-registration protocol helpers', () => {
  test('isValidSpaceName enforces canonical slug regex', () => {
    expect(isValidSpaceName('credentials')).toBe(true);
    expect(isValidSpaceName('a')).toBe(true);
    expect(isValidSpaceName('notes.2026_v1-dev')).toBe(true);
    expect(isValidSpaceName('')).toBe(false);
    expect(isValidSpaceName('Caps')).toBe(false);
    expect(isValidSpaceName('.leading')).toBe(false);
    expect(isValidSpaceName('a'.repeat(64))).toBe(false);
  });

  test('readSpaceRegistrationRequest verifies counterparty, origin, slug, and relayed requester', () => {
    const valid = {
      origin: APP_ORIGIN,
      source: opener,
      data: {
        type: SPACE_REGISTRATION_REQUEST,
        requestId: 'req-1',
        protocolVersion: SPACE_REGISTRATION_PROTOCOL_VERSION,
        spaceName: 'credentials',
        keyId: 'key-1',
      },
    };
    expect(readSpaceRegistrationRequest(valid, APP_ORIGIN, opener, false)).toEqual({
      requestId: 'req-1',
      protocolVersion: 1,
      spaceName: 'credentials',
      keyId: 'key-1',
      requester: APP_ORIGIN,
    });

    expect(readSpaceRegistrationRequest({ ...valid, origin: 'https://evil.example' }, APP_ORIGIN, opener, false)).toBeNull();
    expect(readSpaceRegistrationRequest({ ...valid, source: foreignSource }, APP_ORIGIN, opener, false)).toBeNull();
    expect(readSpaceRegistrationRequest({ ...valid, data: { ...valid.data, spaceName: 'BAD' } }, APP_ORIGIN, opener, false)).toBeNull();
    expect(readSpaceRegistrationRequest({ ...valid, data: { ...valid.data, protocolVersion: 2 } }, APP_ORIGIN, opener, false)).toBeNull();

    const relayed = {
      origin: OPENKEY_ORIGIN,
      source: opener,
      data: {
        type: SPACE_REGISTRATION_REQUEST,
        requestId: 'req-2',
        protocolVersion: 1,
        spaceName: 'notes',
        requestOrigin: APP_ORIGIN,
        sessionToken: 'bearer-tok-123',
      },
    };
    expect(readSpaceRegistrationRequest(relayed, OPENKEY_ORIGIN, opener, true)).toEqual({
      requestId: 'req-2',
      protocolVersion: 1,
      spaceName: 'notes',
      keyId: null,
      requester: APP_ORIGIN,
    });
    expect(readSpaceRegistrationBearer(relayed, OPENKEY_ORIGIN, opener, true)).toBe('bearer-tok-123');
    expect(readSpaceRegistrationBearer(relayed, OPENKEY_ORIGIN, opener, false)).toBeNull();
  });

  test('response and answer builders match the wire contract', () => {
    const req = {
      requestId: 'r1',
      protocolVersion: 1 as const,
      spaceName: 'notes',
      keyId: null,
      requester: APP_ORIGIN,
    };
    expect(spaceRegistrationSuccess(req, 'published')).toEqual({
      type: SPACE_REGISTRATION_RESPONSE,
      requestId: 'r1',
      protocolVersion: 1,
      success: true,
      outcome: 'published',
    });
    expect(spaceRegistrationFailure(req, 'SPACE_REGISTRATION_UNAVAILABLE', 'Unavailable')).toEqual({
      type: SPACE_REGISTRATION_RESPONSE,
      requestId: 'r1',
      protocolVersion: 1,
      success: false,
      error: {
        code: 'SPACE_REGISTRATION_UNAVAILABLE',
        message: 'Unavailable',
        setupUrl: 'https://tinycloud.one/?finish-setup=registry',
      },
    });
    expect(spaceRegistrationAnswer(req, {
      success: false,
      error: { code: 'POPUP_BLOCKED', message: 'Blocked' },
    })).toEqual({
      type: SPACE_REGISTRATION_RESPONSE,
      requestId: 'r1',
      protocolVersion: 1,
      success: false,
      error: { code: 'SPACE_REGISTRATION_FAILED', message: 'Blocked' },
    });
  });

  test('plain English copy builders match product UX wording', () => {
    expect(SPACE_REGISTRATION_COPY.defaultHeading).toBe('Additional configuration required');
    expect(SPACE_REGISTRATION_COPY.defaultBody('notes', 'node.tinycloud.xyz')).toBe(
      "Your notes space isn't registered on your TinyCloud server yet. Continue to register it on node.tinycloud.xyz.",
    );
    expect(SPACE_REGISTRATION_COPY.chooseHeading('notes')).toBe('Register your notes space');
    expect(SPACE_REGISTRATION_COPY.chooseBody('notes')).toBe(
      'Choose which TinyCloud server should host your notes space.',
    );
  });
});
