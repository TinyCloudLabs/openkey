// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import {
  LONG_EXPIRY_MS,
  LONG_EXPIRY_WARNING,
  ONCE_DEFAULT_EXPIRY_MS,
  expiryAt,
  daysOverTwoDays,
  formatDuration,
  formatDurationWithEnd,
  formatExpiry,
  onceCautionLine,
  onceDefaultExpiryMs,
  onceLongerChoice,
  parseExpiry,
  requestedExpiryMs,
  approvalRequestStartSeconds,
  DEFAULT_LEASE_MS,
  LEASE_PRESETS,
  MAX_LEASE_MS,
  SENSITIVE_LEASE_PRESETS,
  SENSITIVE_MAX_LEASE_MS,
  SENSITIVE_RENEWAL_DEFAULT_WINDOW_MS,
  SENSITIVE_RENEWAL_WINDOW_MS,
  defaultLeaseMs,
  leaseCapMs,
  leasePresetsFor,
  durationPlaceholder,
  sensitiveWindowLimitNote,
  renewalLine,
} from './approval-expiry';

const S = 1000;
const M = 60 * S;
const H = 60 * M;
const D = 24 * H;

describe('parseExpiry', () => {
  test.each([
    ['5600s', 5600 * S],
    ['90m', 90 * M],
    ['1h', H],
    ['40d', 40 * D],
    ['2w', 14 * D],
    ['1y', 365 * D],
  ])('%s', (text: string, ms: number) => {
    expect(parseExpiry(text)).toEqual({ ok: true, ms });
  });

  test('units are case-insensitive and surrounding space is ignored', () => {
    expect(parseExpiry('  40D ')).toEqual({ ok: true, ms: 40 * D });
    expect(parseExpiry('1Y')).toEqual({ ok: true, ms: 365 * D });
    expect(parseExpiry('7 d')).toEqual({ ok: true, ms: 7 * D });
  });

  test.each(['', '   ', 'abc', '5', 'd', '1.5h', '1,5h', '-1d', '+1d', '0d', '000s', '5x', '1d2h', '1 day', '١d', '1e3s'])(
    'refuses %p with a plain message',
    (text: string) => {
      const result = parseExpiry(text);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.message.length).toBeGreaterThan(0);
    },
  );

  test('zero and negative get their own message', () => {
    const zero = parseExpiry('0d');
    const negative = parseExpiry('-5d');
    expect(zero.ok || zero.message).toBe('Enter a time longer than zero.');
    expect(negative.ok || negative.message).toBe('Enter a time longer than zero.');
  });

  test('an absurd value is refused without integer overflow', () => {
    for (const text of ['99999999999999999999999y', '9007199254740993d', '300000y', '9999999999999999s']) {
      const result = parseExpiry(text);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.message).toBe('That is too far in the future.');
    }
  });

  test('the last representable year is accepted, one past it is refused', () => {
    const now = Date.UTC(2026, 9, 31);
    const max = Date.UTC(9999, 11, 31, 23, 59, 59);
    const ok = parseExpiry(`${Math.floor((max - now) / S)}s`, now);
    expect(ok.ok).toBe(true);
    const over = parseExpiry(`${Math.floor((max - now) / S) + 2}s`, now);
    expect(over.ok).toBe(false);
  });
});

describe('formatExpiry', () => {
  test.each([
    [7 * D, '7d'],
    [30 * D, '30d'],
    [24 * H, '1d'],
    [H, '1h'],
    [90 * M, '90m'],
    [5600 * S, '5600s'],
    [365 * D, '1y'],
    [730 * D, '2y'],
  ])('%d ms -> %s', (ms: number, label: string) => {
    expect(formatExpiry(ms)).toBe(label);
  });

  test('round trips through parseExpiry', () => {
    for (const ms of [5600 * S, 90 * M, 40 * D, 365 * D, 3 * H]) {
      expect(parseExpiry(formatExpiry(ms))).toEqual({ ok: true, ms });
    }
  });
});

describe('requestedExpiryMs', () => {
  test('is the span the app asked for, rounded to the nearest second', () => {
    expect(requestedExpiryMs('2026-10-31T00:00:00.000Z', '2026-11-07T00:00:00.000Z')).toBe(7 * D);
    expect(requestedExpiryMs('2026-10-31T00:00:00.400Z', '2026-11-07T00:00:00.000Z')).toBe(7 * D);
  });

  test('absorbs a few seconds of clock skew so a 7d request reads 7d', () => {
    expect(formatExpiry(requestedExpiryMs('2026-10-31T00:00:03.000Z', '2026-11-07T00:00:00.000Z')!)).toBe('7d');
    expect(formatExpiry(requestedExpiryMs('2026-10-31T00:00:00.000Z', '2026-11-07T00:00:02.000Z')!)).toBe('7d');
  });

  test('is null when either time is missing or the span is not positive', () => {
    expect(requestedExpiryMs(undefined, '2026-11-07T00:00:00.000Z')).toBeNull();
    expect(requestedExpiryMs('2026-10-31T00:00:00.000Z', 'nope')).toBeNull();
    expect(requestedExpiryMs('2026-11-07T00:00:00.000Z', '2026-10-31T00:00:00.000Z')).toBeNull();
  });
});

describe('presets, warning and expiry time', () => {
  test('the warning threshold is more than one year', () => {
    expect(LONG_EXPIRY_MS).toBe(365 * D);
    expect(LONG_EXPIRY_WARNING).toBe("That's a long time. OpenKey can't cancel it early once you approve.");
  });

  test('expiryAt adds the duration to now, as an ISO string', () => {
    expect(expiryAt(7 * D, Date.UTC(2026, 9, 31))).toBe('2026-11-07T00:00:00.000Z');
  });
});

describe('the one-minute floor', () => {
  test.each(['1s', '30s', '59s'])('%s is refused', (text: string) => {
    const result = parseExpiry(text);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.message).toBe('Use at least 1m.');
  });
  test('60s and 1m are accepted', () => {
    expect(parseExpiry('60s')).toEqual({ ok: true, ms: 60 * S });
    expect(parseExpiry('1m')).toEqual({ ok: true, ms: 60 * S });
  });
});

describe('expiryAtCapped', () => {
  const now = Date.UTC(2026, 9, 31);
  test('is now plus the duration, but never past the time the requester asked for', async () => {
    const { expiryAtCapped } = await import('./approval-expiry');
    expect(expiryAtCapped(H, '2026-11-07T00:00:00.000Z', now)).toBe('2026-10-31T01:00:00.000Z');
    expect(expiryAtCapped(7 * D, '2026-11-05T00:00:00.000Z', now)).toBe('2026-11-05T00:00:00.000Z');
    expect(expiryAtCapped(H, null, now)).toBe('2026-10-31T01:00:00.000Z');
    expect(expiryAtCapped(H, 'not a time', now)).toBe('2026-10-31T01:00:00.000Z');
  });
});

describe('onceDefaultExpiryMs (TC-3111)', () => {
  test('a one-time request that asks for more than an hour starts at one hour', () => {
    expect(ONCE_DEFAULT_EXPIRY_MS).toBe(H);
    expect(onceDefaultExpiryMs(true, H + S)).toBe(H);
    expect(onceDefaultExpiryMs(true, 7 * D)).toBe(H);
  });

  test('an hour or less, an unknown request, or a request that is not one-time keeps what the app asked for', () => {
    expect(onceDefaultExpiryMs(true, H)).toBeNull();
    expect(onceDefaultExpiryMs(true, 30 * M)).toBeNull();
    expect(onceDefaultExpiryMs(true, null)).toBeNull();
    expect(onceDefaultExpiryMs(false, 7 * D)).toBeNull();
  });
});

describe('approvalRequestStartSeconds', () => {
  test('a request without a valid suggestion starts at its signed maximum', () => {
    expect(approvalRequestStartSeconds(7 * 86_400)).toBe(7 * 86_400);
    expect(approvalRequestStartSeconds(8000 * 365 * 86_400)).toBe(8000 * 365 * 86_400);
    expect(approvalRequestStartSeconds(7 * 86_400, 0)).toBe(7 * 86_400);
  });
  test('a request for less than an hour starts at what it asked for', () => {
    expect(approvalRequestStartSeconds(600)).toBe(600);
    expect(approvalRequestStartSeconds(7 * 86_400, 1800)).toBe(1800);
  });
  test('a valid suggestion sets the start, and one above the maximum is ignored', () => {
    expect(approvalRequestStartSeconds(30 * 86_400, 7 * 86_400)).toBe(7 * 86_400);
    expect(approvalRequestStartSeconds(7200, 30 * 86_400)).toBe(7200);
    expect(approvalRequestStartSeconds(900, 30 * 86_400)).toBe(900);
  });
});

describe('formatDuration over two days', () => {
  const over: Array<[number, string]> = [
    [700 * H, '30 days'],
    [745 * H, '32 days'],
    [720 * H, '30 days'],
    [49 * H, '3 days'],
    [3 * D, '3 days'],
    [(30 * D) + (5 * H) + (7 * M), '31 days'],
    [400 * D, '400 days'],
    [365 * D, '1 year'],
    [730 * D, '2 years'],
  ];
  for (const [ms, label] of over) {
    test(`${ms} ms reads as ${label}`, () => {
      expect(formatDuration(ms)).toBe(label);
    });
  }

  const within: Array<[number, string]> = [
    [47 * H, '47 hours'],
    [36 * H, '36 hours'],
    [90 * M, '90 minutes'],
    [H, '1 hour'],
    [45 * S, '45 seconds'],
  ];
  for (const [ms, label] of within) {
    test(`${ms} ms, two days or less, keeps its smaller unit: ${label}`, () => {
      expect(formatDuration(ms)).toBe(label);
    });
  }

  const exact: Array<[number, string]> = [
    [5600 * S, '1 hour 33 minutes 20 seconds'],
    [90 * S, '1 minute 30 seconds'],
    [H + S, '1 hour 1 second'],
    [2 * H + 5 * M + 7 * S, '2 hours 5 minutes 7 seconds'],
    [H + 20 * S, '1 hour 20 seconds'],
    [47 * H + 59 * M + 59 * S, '47 hours 59 minutes 59 seconds'],
    [S, '1 second'],
    [100, '0 seconds'],
  ];
  for (const [ms, label] of exact) {
    test(`${ms} ms that is not a whole day, hour or minute names every unit, largest first: ${label}`, () => {
      expect(formatDuration(ms)).toBe(label);
    });
  }

  test('no duration over two days is ever worded in hours', () => {
    for (let hours = 49; hours <= 24 * 400; hours += 7) {
      expect(formatDuration(hours * H)).not.toMatch(/hour|minute|second/);
    }
  });

  test('the days shown never cover less time than the grant', () => {
    for (let minutes = 2 * 24 * 60 + 1; minutes <= 400 * 24 * 60; minutes += 977) {
      const ms = minutes * M;
      expect(daysOverTwoDays(ms)! * D).toBeGreaterThanOrEqual(ms);
    }
  });

  test('daysOverTwoDays is null for two days or less and rounds the rest up', () => {
    expect(daysOverTwoDays(2 * D)).toBeNull();
    expect(daysOverTwoDays(2 * D + 1)).toBe(3);
    expect(daysOverTwoDays(700 * H)).toBe(30);
  });
});

describe('formatDurationWithEnd', () => {
  const now = Date.UTC(2026, 10, 18, 4, 30);

  test('over two days names the length and the day it ends, month first', () => {
    expect(formatDurationWithEnd(30 * D, now, 'UTC')).toBe('30 days, until Dec 18');
    expect(formatDurationWithEnd(700 * H, now, 'UTC')).toBe('30 days, until Dec 17');
  });

  test('the day follows the instant, not the rounded days', () => {
    // 23:30 UTC plus 30 days is still the 18th; plus 30 days 1 hour is the 19th.
    const late = Date.UTC(2026, 10, 18, 23, 30);
    expect(formatDurationWithEnd(30 * D, late, 'UTC')).toBe('30 days, until Dec 18');
    expect(formatDurationWithEnd(30 * D + H, late, 'UTC')).toBe('31 days, until Dec 19');
  });

  test('the day is the owner\'s own, not the UTC one', () => {
    // The window ends Dec 18 02:00 UTC: still the evening of Dec 17 in New York, already Dec 18 afternoon in Tokyo.
    const start = Date.UTC(2026, 10, 18, 2, 0);
    expect(formatDurationWithEnd(30 * D, start, 'UTC')).toBe('30 days, until Dec 18');
    expect(formatDurationWithEnd(30 * D, start, 'America/New_York')).toBe('30 days, until Dec 17');
    expect(formatDurationWithEnd(30 * D, start, 'Asia/Tokyo')).toBe('30 days, until Dec 18');
    expect(formatDurationWithEnd(30 * D, Date.UTC(2026, 10, 17, 20, 0), 'Asia/Tokyo')).toBe('30 days, until Dec 18');
  });

  test('a day in another year carries the year', () => {
    expect(formatDurationWithEnd(60 * D, now, 'UTC')).toBe('60 days, until Jan 17, 2027');
    expect(formatDurationWithEnd(365 * D, now, 'UTC')).toBe('1 year, until Nov 18, 2027');
  });

  test('two days or less has no date', () => {
    expect(formatDurationWithEnd(36 * H, now, 'UTC')).toBe('36 hours');
    expect(formatDurationWithEnd(H, now, 'UTC')).toBe('1 hour');
  });
});

describe('onceLongerChoice', () => {
  test('offers nothing when the app asked for an hour or less, or for nothing', () => {
    expect(onceLongerChoice(null, null)).toBeNull();
    expect(onceLongerChoice(30 * M, null)).toBeNull();
    expect(onceLongerChoice(H, 7 * D)).toBeNull();
  });

  test('offers the asked length when it is over an hour and within the cap, or where no cap applies', () => {
    expect(onceLongerChoice(3 * D, 7 * D)).toEqual({ ms: 3 * D, label: '3 days (what the app asked)' });
    expect(onceLongerChoice(30 * D, null)).toEqual({ ms: 30 * D, label: '30 days (what the app asked)' });
  });

  test('reads "what the app asked" for exactly the cap', () => {
    expect(onceLongerChoice(7 * D, 7 * D)).toEqual({ ms: 7 * D, label: '7 days (what the app asked)' });
  });

  test('offers the cap, labelled the longest allowed, when the app asked for more', () => {
    expect(onceLongerChoice(30 * D, 7 * D)).toEqual({ ms: 7 * D, label: '7 days (the longest allowed)' });
    expect(onceLongerChoice(7 * D + S, 7 * D)).toEqual({ ms: 7 * D, label: '7 days (the longest allowed)' });
  });
});

describe('onceCautionLine', () => {
  test('names what each reach can open', () => {
    expect(onceCautionLine('network')).toBe('This access can open all your encrypted data.');
    expect(onceCautionLine('secrets')).toBe('This access can open all your secrets.');
    expect(onceCautionLine('wide')).toBe('This access can open a wide range of your data.');
  });
});

describe('sensitive renewal caps (TC-4599)', () => {
  test('each renewed window may last 30 days; ticking proposes 7 days, shorter than the 30-day lease', () => {
    expect(SENSITIVE_RENEWAL_WINDOW_MS).toBe(30 * D);
    expect(SENSITIVE_RENEWAL_DEFAULT_WINDOW_MS).toBe(7 * D);
    expect(SENSITIVE_MAX_LEASE_MS).toBe(30 * D);
    expect(SENSITIVE_RENEWAL_DEFAULT_WINDOW_MS).toBeLessThan(SENSITIVE_MAX_LEASE_MS);
  });

  test('a sensitive lease is capped at 30 days; other grants keep what the requester signed, within a year', () => {
    expect(leaseCapMs(365 * D, true)).toBe(30 * D);
    expect(leaseCapMs(90 * D, true)).toBe(30 * D);
    expect(leaseCapMs(14 * D, true)).toBe(14 * D);
    expect(leaseCapMs(365 * D, false)).toBe(MAX_LEASE_MS);
    expect(leaseCapMs(400 * D, false)).toBe(MAX_LEASE_MS);
    expect(leaseCapMs(90 * D, false)).toBe(90 * D);
  });

  test('a sensitive opt-in proposes 30 days, a valid lease, and the presets go up to 30 days', () => {
    const cap = leaseCapMs(365 * D, true);
    expect(defaultLeaseMs(cap)).toBe(30 * D);
    expect(defaultLeaseMs(leaseCapMs(365 * D, false))).toBe(DEFAULT_LEASE_MS);
    expect(leasePresetsFor(cap)).toBe(SENSITIVE_LEASE_PRESETS);
    expect(SENSITIVE_LEASE_PRESETS).toEqual([
      { label: '7 days', ms: 7 * D },
      { label: '14 days', ms: 14 * D },
      { label: '30 days', ms: 30 * D },
    ]);
    expect(leasePresetsFor(cap).every((preset) => preset.ms <= cap)).toBe(true);
    expect(leasePresetsFor(MAX_LEASE_MS)).toBe(LEASE_PRESETS);
    expect(LEASE_PRESETS.map((preset) => preset.label)).toEqual(['90 days', '6 months', '1 year']);
    expect(formatDuration(30 * D)).toBe('30 days');
  });

  test('TC-4627: every lease cap has presets within it', () => {
    const within = (cap: number) => leasePresetsFor(cap).filter((preset) => preset.ms <= cap).map((preset) => preset.label);
    expect(within(14 * D)).toEqual(['7 days', '14 days']);
    expect(within(30 * D)).toEqual(['7 days', '14 days', '30 days']);
    expect(within(60 * D)).toEqual(['7 days', '14 days', '30 days']);
    expect(within(90 * D)).toEqual(['90 days']);
    expect(within(MAX_LEASE_MS)).toEqual(['90 days', '6 months', '1 year']);
  });

  test('TC-4627: the typed-time example never exceeds the longest allowed', () => {
    expect(durationPlaceholder(null)).toBe('e.g. 40d');
    expect(durationPlaceholder(365 * D)).toBe('e.g. 40d');
    expect(durationPlaceholder(40 * D)).toBe('e.g. 40d');
    expect(durationPlaceholder(30 * D)).toBe('e.g. 14d');
    expect(durationPlaceholder(7 * D)).toBe('e.g. 3d');
    expect(durationPlaceholder(D)).toBe('e.g. 12h');
    expect(durationPlaceholder(H)).toBe('e.g. 30m');
    expect(durationPlaceholder(10 * M)).toBe('e.g. 5m');
    expect(durationPlaceholder(2 * M)).toBe('e.g. 1m');
    for (const max of [2 * M, 10 * M, H, D, 7 * D, 30 * D, 365 * D]) {
      const typed = parseExpiry(durationPlaceholder(max).slice('e.g. '.length));
      expect(typed.ok && typed.ms <= max).toBe(true);
    }
  });

  test('TC-4627: the renewed-window note says what each renewal may last, not what the app asked', () => {
    expect(sensitiveWindowLimitNote(SENSITIVE_RENEWAL_WINDOW_MS)).toBe('Each renewal of this access can last up to 30 days. Choose that or less.');
    expect(sensitiveWindowLimitNote(SENSITIVE_RENEWAL_WINDOW_MS)).not.toContain('asked');
  });

  test('secretDefaultLengthNote never attributes a 1-hour default start to the app', () => {
    const { secretDefaultLengthNote } = require('./approval-expiry') as typeof import('./approval-expiry');
    const note = secretDefaultLengthNote(H, 7 * D);
    expect(note).toBe('Requests for secret keys start at 1 hour. You can choose up to 7 days.');
    expect(note).not.toContain('as the app asked');
  });
});

describe('renewalLine', () => {
  test('names the 30-day window and 90-day lease from approval', () => {
    expect(renewalLine(30 * D, 90 * D)).toBe('Access lasts 30 days at a time and renews automatically for up to 90 days from approval.');
  });

  test('uses the duration formatter for a 7-day window, 30-day lease and one-year lease', () => {
    expect(renewalLine(7 * D, 30 * D)).toBe('Access lasts 7 days at a time and renews automatically for up to 30 days from approval.');
    expect(renewalLine(30 * D, 365 * D)).toBe('Access lasts 30 days at a time and renews automatically for up to 1 year from approval.');
  });

  test('a one-day window has singular units', () => {
    expect(renewalLine(D, 7 * D)).toBe('Access lasts 1 day at a time and renews automatically for up to 7 days from approval.');
  });
});
