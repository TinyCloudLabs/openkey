// Mounts ApprovalExpiryControl directly and verifies that inline duration controls never compete:
// at most one duration selector (once-choice, compact toggle, or the inline expiry fold) is rendered at a time,
// including across renewal toggles and custom durations, while keeping chooser={false} behavior unchanged.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import { ONCE_DEFAULT_EXPIRY_MS, onceLongerChoice, secretLongerChoice } from './approval-expiry';

const win = new Window({ url: 'http://openkey.test/' });
Object.assign(globalThis, {
  window: win,
  document: win.document,
  HTMLElement: win.HTMLElement,
  Element: win.Element,
  Node: win.Node,
  HTMLMediaElement: win.HTMLMediaElement,
  HTMLInputElement: win.HTMLInputElement,
  HTMLSelectElement: win.HTMLSelectElement,
  HTMLTextAreaElement: win.HTMLTextAreaElement,
  HTMLFormElement: win.HTMLFormElement,
  Text: win.Text,
  Comment: win.Comment,
  navigator: win.navigator,
  CustomEvent: win.CustomEvent,
  Event: win.Event,
  KeyboardEvent: win.KeyboardEvent,
  MouseEvent: win.MouseEvent,
  getComputedStyle: win.getComputedStyle.bind(win),
  requestAnimationFrame: win.requestAnimationFrame.bind(win),
  cancelAnimationFrame: win.cancelAnimationFrame.bind(win),
});

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', '..');
mkdirSync(join(WEB_ROOT, '.svelte-kit'), { recursive: true });
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'expiry-control.'));
afterAll(() => rmSync(OUT_DIR, { recursive: true, force: true }));

const require = createRequire(import.meta.url);
interface SvelteClient {
  mount: (component: unknown, options: { target: HTMLElement; props: Record<string, unknown> }) => unknown;
  unmount: (app: unknown) => void;
  flushSync: () => void;
}
const { mount, unmount, flushSync } = (await import(
  pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/index-client.js')).href
)) as SvelteClient;
const { SvelteMap } = (await import(
  pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/reactivity/index-client.js')).href
)) as { SvelteMap: new <K, V>() => Map<K, V> };

const compiled = new Map<string, string>();
async function compileSvelte(libRel: string): Promise<string> {
  const cached = compiled.get(libRel);
  if (cached) return cached;
  const result = compile(readFileSync(join(WEB_ROOT, 'src/lib', libRel), 'utf8'), {
    generate: 'client',
    dev: false,
    name: 'Subject',
    filename: `src/lib/${libRel}`,
  });
  let code = '';
  let cursor = 0;
  const importRe = /from\s+['"]([^'"]+)['"]/g;
  for (let match = importRe.exec(result.js.code); match; match = importRe.exec(result.js.code)) {
    code += result.js.code.slice(cursor, match.index);
    const spec = match[1]!;
    let target = spec;
    if (spec === '@openkey/capability-review') {
      target = pathToFileURL(join(WEB_ROOT, '..', '..', 'packages', 'capability-review', 'src', 'index.ts')).href;
    } else if (spec.startsWith('$lib/')) {
      const rel = spec.slice('$lib/'.length);
      target = rel.endsWith('.svelte') ? await compileSvelte(rel) : pathToFileURL(join(WEB_ROOT, 'src/lib', rel)).href;
    } else if (spec.startsWith('.')) {
      target = pathToFileURL(join(dirname(join(WEB_ROOT, 'src/lib', libRel)), spec)).href;
    }
    code += `from '${target}'`;
    cursor = match.index + match[0].length;
  }
  code += result.js.code.slice(cursor);
  const out = join(OUT_DIR, `${libRel.replace(/[^A-Za-z0-9]/g, '_')}.mjs`);
  writeFileSync(out, code);
  const url = pathToFileURL(out).href;
  compiled.set(libRel, url);
  return url;
}

const ApprovalExpiryControl = (await import(await compileSvelte('components/signing/approval-expiry-control.svelte'))).default;

const H = 60 * 60 * 1000;
const D = 24 * H;
const SEVEN_DAYS = 7 * D;
const THIRTY_DAYS = 30 * D;
const NINETY_DAYS = 90 * D;
const ONE_YEAR = 365 * D;

interface MountOptions {
  requestedMs?: number | null;
  chosenMs?: number | null;
  maxMs?: number | null;
  chooser?: boolean;
  sensitive?: boolean;
  onceChoice?: { longer: ReturnType<typeof onceLongerChoice>; caution: string } | null;
  compact?: {
    longer: ReturnType<typeof secretLongerChoice>;
    caution: string;
    name: string | null;
    explicit: boolean;
    endsAt: string | null;
  } | null;
  renewal?: { leaseMs: number | null; maxLeaseMs?: number } | null;
}

function mountControl(options: MountOptions = {}) {
  const state = new SvelteMap<string, unknown>();
  state.set('chosenMs', options.chosenMs ?? null);
  state.set('leaseMs', options.renewal ? options.renewal.leaseMs : null);
  const hasRenewal = options.renewal !== undefined && options.renewal !== null;
  const maxLeaseMs = options.renewal?.maxLeaseMs ?? ONE_YEAR;
  const expiryCalls: Array<number | null> = [];
  const renewalCalls: Array<{ leaseMs: number | null; windowMs: number | null | undefined }> = [];

  const target = document.createElement('div');
  document.body.appendChild(target);

  const app = mount(ApprovalExpiryControl, {
    target,
    props: {
      requestedMs: options.requestedMs ?? SEVEN_DAYS,
      get chosenMs() {
        return state.get('chosenMs') as number | null;
      },
      maxMs: options.maxMs ?? null,
      chooser: options.chooser ?? true,
      sensitive: options.sensitive ?? false,
      onceChoice: options.onceChoice ?? null,
      compact: options.compact ?? null,
      onChange: (ms: number | null) => {
        expiryCalls.push(ms);
        state.set('chosenMs', ms);
      },
      get renewal() {
        if (!hasRenewal) return null;
        return {
          leaseMs: state.get('leaseMs') as number | null,
          maxLeaseMs,
          onChange: (leaseMs: number | null, windowMs?: number | null) => {
            renewalCalls.push({ leaseMs, windowMs });
            state.set('leaseMs', leaseMs);
            if (windowMs !== undefined) state.set('chosenMs', windowMs);
          },
        };
      },
    },
  });
  flushSync();

  return {
    target,
    expiryCalls,
    renewalCalls,
    setChosenMs(ms: number | null) {
      state.set('chosenMs', ms);
      flushSync();
    },
    setLeaseMs(ms: number | null) {
      state.set('leaseMs', ms);
      flushSync();
    },
    cleanup() {
      unmount(app);
      target.remove();
    },
  };
}

const onceChoiceEl = (t: HTMLElement) => t.querySelector<HTMLElement>('[data-testid="approval-expiry-once-choice"]');
const compactToggleEl = (t: HTMLElement) => t.querySelector<HTMLElement>('[data-testid="approval-expiry-toggle"]');
const expiryFoldEl = (t: HTMLElement) => t.querySelector<HTMLDetailsElement>('.expiry-fold');
const renewalBox = (t: HTMLElement) => t.querySelector<HTMLInputElement>('.renewal-box');
const text = (el: Element | null | undefined) => el?.textContent?.replace(/\s+/g, ' ').trim() ?? null;

function durationControlCount(t: HTMLElement): number {
  return [onceChoiceEl(t), compactToggleEl(t), expiryFoldEl(t)].filter((el) => el !== null).length;
}

function toggleRenewal(t: HTMLElement, checked: boolean) {
  const box = renewalBox(t)!;
  expect(box).not.toBeNull();
  box.checked = checked;
  box.dispatchEvent(new win.Event('change', { bubbles: true }) as unknown as Event);
  flushSync();
}

const SAMPLE_ONCE_CHOICE = {
  longer: onceLongerChoice(SEVEN_DAYS, SEVEN_DAYS),
  caution: 'This access can open all your secrets.',
};

const SAMPLE_COMPACT = {
  longer: secretLongerChoice(SEVEN_DAYS, SEVEN_DAYS),
  caution: 'Only API_TOKEN. No other secret.',
  name: 'API_TOKEN',
  explicit: false,
  endsAt: '2026-12-08T00:00:00.000Z',
};

describe('ApprovalExpiryControl single duration control invariant', () => {
  test('onceChoice with chooser=true and renewal unticked shows once-choice and hides expiry-fold', () => {
    const { target, cleanup } = mountControl({
      requestedMs: SEVEN_DAYS,
      chosenMs: ONCE_DEFAULT_EXPIRY_MS,
      onceChoice: SAMPLE_ONCE_CHOICE,
      renewal: { leaseMs: null },
      sensitive: true,
    });

    expect(onceChoiceEl(target)).not.toBeNull();
    expect(compactToggleEl(target)).toBeNull();
    expect(expiryFoldEl(target)).toBeNull();
    expect(durationControlCount(target)).toBe(1);

    const caution = target.querySelector('[data-testid="approval-expiry-once-caution"]');
    expect(text(caution)).toBe(SAMPLE_ONCE_CHOICE.caution);
    expect(onceChoiceEl(target)!.getAttribute('aria-describedby')).toBe(caution!.id);

    cleanup();
  });

  test('onceChoice with chooser=true: toggling renewal ON switches to expiry-fold, toggling OFF returns to once-choice', () => {
    const { target, renewalCalls, cleanup } = mountControl({
      requestedMs: SEVEN_DAYS,
      chosenMs: ONCE_DEFAULT_EXPIRY_MS,
      onceChoice: SAMPLE_ONCE_CHOICE,
      renewal: { leaseMs: null },
      sensitive: true,
    });

    expect(onceChoiceEl(target)).not.toBeNull();
    expect(expiryFoldEl(target)).toBeNull();

    // Toggle renewal ON (no confirmation dialog; immediately enables lease and switches to expiry-fold).
    toggleRenewal(target, true);
    expect(renewalCalls).toHaveLength(1);
    // TC-4599: a sensitive grant proposes its 30-day maximum lease.
    expect(renewalCalls[0]!.leaseMs).toBe(THIRTY_DAYS);
    expect(target.querySelector('[role="dialog"]')).toBeNull();
    expect(onceChoiceEl(target)).toBeNull();
    expect(compactToggleEl(target)).toBeNull();
    expect(expiryFoldEl(target)).not.toBeNull();
    expect(durationControlCount(target)).toBe(1);
    expect(text(target.querySelector('[data-testid="approval-expiry-fold-current"]'))).toBe('7 days');
    // Inside the fold, ApprovalExpiryChooser exposes both window and renewal lease choices.
    expect(expiryFoldEl(target)!.querySelectorAll('.expiry-panel fieldset')).toHaveLength(2);
    expect(text(target.querySelector('[data-testid="approval-expiry-once-caution"]'))).toBe(SAMPLE_ONCE_CHOICE.caution);

    // Toggle renewal back OFF -> once-choice returns and expiry-fold hides again (shownMs is 7 days, matching longer.ms).
    toggleRenewal(target, false);
    expect(onceChoiceEl(target)).not.toBeNull();
    expect(expiryFoldEl(target)).toBeNull();
    expect(durationControlCount(target)).toBe(1);
    const radios = [...onceChoiceEl(target)!.querySelectorAll<HTMLInputElement>('input[type="radio"]')];
    expect(radios.map((r) => r.checked)).toEqual([false, true]);

    cleanup();
  });

  test('onceChoice with custom duration outside {1h, longer} hides once-choice and shows expiry-fold', () => {
    const { target, cleanup } = mountControl({
      requestedMs: SEVEN_DAYS,
      chosenMs: 24 * H,
      onceChoice: SAMPLE_ONCE_CHOICE,
      renewal: { leaseMs: null },
    });

    expect(onceChoiceEl(target)).toBeNull();
    expect(compactToggleEl(target)).toBeNull();
    expect(expiryFoldEl(target)).not.toBeNull();
    expect(durationControlCount(target)).toBe(1);
    expect(text(target.querySelector('[data-testid="approval-expiry-fold-current"]'))).toBe('1 day');

    cleanup();
  });

  test('compact with chooser=true and renewal unticked shows length toggle and hides expiry-fold', () => {
    const { target, cleanup } = mountControl({
      requestedMs: SEVEN_DAYS,
      chosenMs: null,
      compact: SAMPLE_COMPACT,
      renewal: { leaseMs: null },
      sensitive: true,
    });

    expect(compactToggleEl(target)).not.toBeNull();
    expect(onceChoiceEl(target)).toBeNull();
    expect(expiryFoldEl(target)).toBeNull();
    expect(durationControlCount(target)).toBe(1);

    const describedBy = compactToggleEl(target)!.getAttribute('aria-describedby')!.split(' ');
    expect(describedBy).toHaveLength(2);
    for (const id of describedBy) {
      expect(target.querySelector(`#${id}`)).not.toBeNull();
    }
    expect(target.querySelector('[data-testid="approval-expiry-announcement"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="approval-expiry-length-line"]')).toBeNull();

    cleanup();
  });

  test('compact with chooser=true: toggling renewal ON hides length toggle, shows expiry-fold and live length line; toggling OFF restores toggle', () => {
    const { target, cleanup } = mountControl({
      requestedMs: SEVEN_DAYS,
      chosenMs: null,
      compact: SAMPLE_COMPACT,
      renewal: { leaseMs: null },
      sensitive: true,
    });

    expect(compactToggleEl(target)).not.toBeNull();
    expect(expiryFoldEl(target)).toBeNull();

    // Toggle renewal ON.
    toggleRenewal(target, true);
    expect(compactToggleEl(target)).toBeNull();
    expect(onceChoiceEl(target)).toBeNull();
    expect(expiryFoldEl(target)).not.toBeNull();
    expect(durationControlCount(target)).toBe(1);
    expect(expiryFoldEl(target)!.querySelectorAll('.expiry-panel fieldset')).toHaveLength(2);

    // Live region renders the visible length line instead of the sr-only toggle announcement.
    expect(target.querySelector('[data-testid="approval-expiry-announcement"]')).toBeNull();
    expect(text(target.querySelector('[data-testid="approval-expiry-length-line"]'))).toContain('Access lasts 7 days');
    expect(text(target.querySelector('[data-testid="approval-expiry-compact-caution"]'))).toBe(SAMPLE_COMPACT.caution);
    expect(text(target.querySelector('[data-testid="approval-expiry-line"]'))).toBe('Access lasts 7 days at a time and renews automatically for up to 30 days from approval.');

    // Toggle renewal back OFF -> compact length toggle returns and expiry-fold hides again.
    toggleRenewal(target, false);
    expect(compactToggleEl(target)).not.toBeNull();
    expect(expiryFoldEl(target)).toBeNull();
    expect(durationControlCount(target)).toBe(1);
    expect(target.querySelector('[data-testid="approval-expiry-announcement"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="approval-expiry-length-line"]')).toBeNull();

    cleanup();
  });

  test('compact with chooser=true and custom duration outside {1h, longer} hides toggle and shows expiry-fold', () => {
    const { target, cleanup } = mountControl({
      requestedMs: SEVEN_DAYS,
      chosenMs: 24 * H,
      compact: SAMPLE_COMPACT,
      renewal: { leaseMs: null },
    });

    expect(compactToggleEl(target)).toBeNull();
    expect(expiryFoldEl(target)).not.toBeNull();
    expect(durationControlCount(target)).toBe(1);
    expect(text(target.querySelector('[data-testid="approval-expiry-length-line"]'))).toContain('Access lasts 1 day');

    cleanup();
  });

  test('ordinary request (no onceChoice, no compact) with chooser=true always shows expiry-fold whether renewal is unticked or ticked', () => {
    const { target, cleanup } = mountControl({
      requestedMs: THIRTY_DAYS,
      chosenMs: null,
      renewal: { leaseMs: null },
    });

    expect(onceChoiceEl(target)).toBeNull();
    expect(compactToggleEl(target)).toBeNull();
    expect(expiryFoldEl(target)).not.toBeNull();
    expect(durationControlCount(target)).toBe(1);
    expect(expiryFoldEl(target)!.querySelectorAll('.expiry-panel fieldset')).toHaveLength(1);

    toggleRenewal(target, true);
    expect(onceChoiceEl(target)).toBeNull();
    expect(compactToggleEl(target)).toBeNull();
    expect(expiryFoldEl(target)).not.toBeNull();
    expect(durationControlCount(target)).toBe(1);
    expect(expiryFoldEl(target)!.querySelectorAll('.expiry-panel fieldset')).toHaveLength(2);

    cleanup();
  });

  test('chooser=false never renders expiry-fold and preserves once-choice and compact toggle behavior across renewal toggles', () => {
    // onceChoice with chooser=false
    const onceMount = mountControl({
      requestedMs: SEVEN_DAYS,
      chosenMs: ONCE_DEFAULT_EXPIRY_MS,
      onceChoice: SAMPLE_ONCE_CHOICE,
      renewal: { leaseMs: null },
      chooser: false,
      sensitive: true,
    });
    expect(onceChoiceEl(onceMount.target)).not.toBeNull();
    expect(expiryFoldEl(onceMount.target)).toBeNull();

    toggleRenewal(onceMount.target, true);
    expect(onceChoiceEl(onceMount.target)).toBeNull();
    expect(expiryFoldEl(onceMount.target)).toBeNull();
    onceMount.cleanup();

    // compact with chooser=false keeps compactToggle even when renewal is ticked
    const compactMount = mountControl({
      requestedMs: SEVEN_DAYS,
      chosenMs: null,
      compact: SAMPLE_COMPACT,
      renewal: { leaseMs: null },
      chooser: false,
      sensitive: true,
    });
    expect(compactToggleEl(compactMount.target)).not.toBeNull();
    expect(expiryFoldEl(compactMount.target)).toBeNull();

    toggleRenewal(compactMount.target, true);
    expect(compactToggleEl(compactMount.target)).not.toBeNull();
    expect(expiryFoldEl(compactMount.target)).toBeNull();
    compactMount.cleanup();

    // ordinary with chooser=false
    const ordinaryMount = mountControl({
      requestedMs: THIRTY_DAYS,
      chosenMs: null,
      renewal: { leaseMs: NINETY_DAYS },
      chooser: false,
    });
    expect(onceChoiceEl(ordinaryMount.target)).toBeNull();
    expect(compactToggleEl(ordinaryMount.target)).toBeNull();
    expect(expiryFoldEl(ordinaryMount.target)).toBeNull();
    ordinaryMount.cleanup();
  });
});

// TC-4627: a sensitive grant whose app asked for a 90-day lease opens on what it can approve: 30 days at most, with
// every choice and example within that.
describe('a sensitive renewal is capped upfront', () => {
  const presetLabels = (fieldset: Element | null) =>
    Array.from(fieldset?.querySelectorAll('.choice-preset') ?? []).map((button) => text(button));
  const alerts = (t: HTMLElement) => t.querySelectorAll('[role="alert"]');

  function typeAndSet(t: HTMLElement, id: string, value: string) {
    const input = t.querySelector<HTMLInputElement>(`#${id}-custom`)!;
    input.value = value;
    input.dispatchEvent(new win.Event('input', { bubbles: true }) as unknown as Event);
    flushSync();
    input.form!.dispatchEvent(new win.Event('submit', { bubbles: true, cancelable: true }) as unknown as Event);
    flushSync();
  }

  test('the box offers and, ticked, says 30 days; the fold offers nothing longer and no error shows', () => {
    const mounted = mountControl({
      requestedMs: SEVEN_DAYS,
      sensitive: true,
      renewal: { leaseMs: null, maxLeaseMs: NINETY_DAYS },
    });
    expect(text(mounted.target.querySelector('.renewal-line'))).toBe('Renew automatically for up to 30 days');

    toggleRenewal(mounted.target, true);
    expect(mounted.renewalCalls[0]!.leaseMs).toBe(THIRTY_DAYS);
    expect(text(mounted.target.querySelector('.renewal-line'))).toBe('Access lasts 7 days at a time and renews automatically for up to 30 days from approval.');
    expect(text(mounted.target.querySelector('.renewal-line'))).not.toContain('90 days');

    const fold = expiryFoldEl(mounted.target)!;
    const [windowChoice, leaseChoice] = Array.from(fold.querySelectorAll('.expiry-panel fieldset'));
    expect(presetLabels(leaseChoice!)).toEqual(['7 days', '14 days', '30 days']);
    expect(presetLabels(windowChoice!).every((label) => label !== null && !label.includes('90'))).toBe(true);
    for (const input of Array.from(fold.querySelectorAll<HTMLInputElement>('.choice-input'))) {
      expect(input.placeholder).toBe('e.g. 14d');
    }
    expect(alerts(mounted.target)).toHaveLength(0);
    mounted.cleanup();
  });

  test('a 90-day lease handed in reads as 30 days, never 90', () => {
    const mounted = mountControl({
      requestedMs: SEVEN_DAYS,
      sensitive: true,
      renewal: { leaseMs: NINETY_DAYS, maxLeaseMs: NINETY_DAYS },
    });
    expect(text(mounted.target.querySelector('.renewal-line'))).toBe('Access lasts 7 days at a time and renews automatically for up to 30 days from approval.');
    const legend = expiryFoldEl(mounted.target)!.querySelectorAll('.expiry-panel fieldset')[1]!.querySelector('legend');
    expect(text(legend)).toBe('Renews for up to 30 days');
    mounted.cleanup();
  });

  test('with renewal on, "Expires after" stops at 30 days and says each renewal lasts up to that', () => {
    const mounted = mountControl({
      requestedMs: SEVEN_DAYS,
      sensitive: true,
      renewal: { leaseMs: THIRTY_DAYS, maxLeaseMs: NINETY_DAYS },
    });
    typeAndSet(mounted.target, 'approval-expiry', '40d');
    expect(text(mounted.target.querySelector('#approval-expiry-error'))).toBe('Each renewal of this access can last up to 30 days. Choose that or less.');
    expect(mounted.expiryCalls).toEqual([]);
    typeAndSet(mounted.target, 'approval-expiry', '30d');
    expect(mounted.expiryCalls).toEqual([THIRTY_DAYS]);
    expect(alerts(mounted.target)).toHaveLength(0);
    mounted.cleanup();
  });

  test('an ordinary grant keeps its 90-day lease, longer choices and the 40d example', () => {
    const mounted = mountControl({
      requestedMs: SEVEN_DAYS,
      renewal: { leaseMs: NINETY_DAYS, maxLeaseMs: NINETY_DAYS },
    });
    expect(text(mounted.target.querySelector('.renewal-line'))).toBe('Access lasts 7 days at a time and renews automatically for up to 90 days from approval.');
    const fold = expiryFoldEl(mounted.target)!;
    expect(presetLabels(fold.querySelectorAll('.expiry-panel fieldset')[1]!)).toEqual(['90 days']);
    expect(fold.querySelector<HTMLInputElement>('#approval-expiry-custom')!.placeholder).toBe('e.g. 40d');
    mounted.cleanup();
  });
});

describe('renewal sentence on the approval face', () => {
  test('the checked label outside the closed fold names both the 30-day window and 90-day lease', () => {
    const { target, cleanup } = mountControl({ requestedMs: THIRTY_DAYS, renewal: { leaseMs: NINETY_DAYS } });
    const label = target.querySelector('label.renewal-line')!;
    const fold = expiryFoldEl(target)!;
    expect(renewalBox(target)!.checked).toBe(true);
    expect(fold.open).toBe(false);
    expect(fold.contains(label)).toBe(false);
    expect(text(label)).toBe('Access lasts 30 days at a time and renews automatically for up to 90 days from approval.');
    cleanup();
  });

  test('the checked sensitive label names its 7-day window and 30-day lease outside the fold', () => {
    const { target, cleanup } = mountControl({ requestedMs: SEVEN_DAYS, sensitive: true, renewal: { leaseMs: THIRTY_DAYS } });
    const label = target.querySelector('label.renewal-line')!;
    expect(expiryFoldEl(target)!.open).toBe(false);
    expect(expiryFoldEl(target)!.contains(label)).toBe(false);
    expect(text(label)).toBe('Access lasts 7 days at a time and renews automatically for up to 30 days from approval.');
    cleanup();
  });

  test('a window equal to its lease does not claim renewal', () => {
    const { target, cleanup } = mountControl({ requestedMs: THIRTY_DAYS, renewal: { leaseMs: THIRTY_DAYS } });
    const label = text(target.querySelector('label.renewal-line'))!;
    expect(renewalBox(target)!.checked).toBe(true);
    expect(label).toMatch(/^This app's access to your data lasts 30 days, until /);
    expect(label).not.toContain('renews automatically');
    cleanup();
  });
});
