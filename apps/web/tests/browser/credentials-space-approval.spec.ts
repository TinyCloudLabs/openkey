// TC-4759: Credential-gated site approval rows (`credentials` space KV grants).
// Driven in Chromium through the dev-only parity harness at phone and desktop
// viewports. Set CREDENTIALS_ROW_SHOTS_DIR to capture screenshots.

import { test, expect, type Page } from '@playwright/test';
import { parseCapabilityReview } from '../../../../packages/capability-review/src/index';
import {
  FIXTURE_META,
  makeRecapResource,
  siweWithResources,
} from '../../../../packages/capability-review/test/fixtures/index';

const SHOTS = process.env.CREDENTIALS_ROW_SHOTS_DIR;
const SIGNER = FIXTURE_META.address;
const SIGNER_LOWER = SIGNER.toLowerCase();
const CHAIN = FIXTURE_META.chainId;
const CRED_SPACE = `tinycloud:pkh:eip155:${CHAIN}:${SIGNER}:credentials`;

function buildGateModel(includePut: boolean) {
  const heldAbilities: Record<string, unknown[]> = {
    'tinycloud.kv/get': [{}],
    'tinycloud.kv/list': [{}],
    ...(includePut ? { 'tinycloud.kv/put': [{}] } : {}),
  };
  return parseCapabilityReview({
    message: siweWithResources([
      makeRecapResource({
        [`${CRED_SPACE}/kv/v1/held/${SIGNER_LOWER}/`]: heldAbilities,
        [`${CRED_SPACE}/kv/v1/records/`]: {
          'tinycloud.kv/get': [{}],
          'tinycloud.kv/list': [{}],
        },
        [`${CRED_SPACE}/capabilities`]: {
          'tinycloud.capabilities/read': [{}],
        },
      }),
    ]),
    editable: true,
    metadataTrust: { status: 'unsigned', reason: 'no manifest supplied' },
    reason: { text: '', source: 'none' },
    requester: {
      displayName: 'artful-reed-0f25be.tinycloud.site',
      verifiedOrigin: 'https://artful-reed-0f25be.tinycloud.site',
      appId: null,
      manifestName: null,
      manifestNameProvenance: 'none',
      manifestId: null,
      manifestIdProvenance: 'none',
      manifestDigest: null,
      domainWarning: false,
      originWarning: false,
    },
    signer: {
      label: 'Managed key',
      address: SIGNER,
      chainId: CHAIN,
      provenance: 'managed',
    },
  });
}

async function load(page: Page, includePut: boolean) {
  const m = buildGateModel(includePut);
  const initialSelection = m.permissions.flatMap((g) =>
    g.actions.filter((a) => a.selected).map((a) => a.id),
  );
  await page.addInitScript(
    (cfg) => {
      (window as unknown as Record<string, unknown>).__openkeyParityHarness = {
        ...cfg,
        surface: 'iframe',
        calls: [],
      };
    },
    { model: m, initialSelection, withExpiry: true, canUseAuthorizeSign: true },
  );
  await page.goto('/__parity_harness');
  await page.waitForFunction(
    () => (window as unknown as Record<string, unknown>).__openkeyParityHarnessReady === true,
  );
}

test.describe('Credentials space approval rows', () => {
  test('shows "Read and change your credentials" cleanly at phone width (390x844)', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await load(page, true);
    const dialog = page.locator('[role="dialog"]');
    await expect(dialog).toContainText('Sign in to artful-reed-0f25be.tinycloud.site');
    await expect(dialog).toContainText('1 permission is marked Sensitive');
    await expect(dialog).toContainText('Read and change your credentials');
    await expect(dialog).toContainText('See which permissions are already granted');
    await expect(dialog).not.toContainText('Read and change your data');
    await expect(dialog).not.toContainText('Read your data');

    const credRow = dialog.locator('.summary-statement').filter({ hasText: 'Read and change your credentials' });
    await expect(credRow.locator('.summary-sensitive-pill')).toHaveText('Sensitive');
    expect(await dialog.locator('.summary-statement').count()).toBe(2);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

    if (SHOTS) {
      await page.screenshot({ path: `${SHOTS}/390x844-credentials-write.png`, fullPage: false });
    }
  });

  test('shows read-only "Read your credentials" without Sensitive badge at desktop width (1280x800)', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await load(page, false);
    const dialog = page.locator('[role="dialog"]');
    await expect(dialog).toContainText('Read your credentials');
    await expect(dialog).toContainText('See which permissions are already granted');
    await expect(dialog).not.toContainText('marked Sensitive');
    await expect(dialog.locator('.summary-sensitive-pill')).toHaveCount(0);

    if (SHOTS) {
      await page.screenshot({ path: `${SHOTS}/1280x800-credentials-read.png`, fullPage: false });
    }
  });
});
