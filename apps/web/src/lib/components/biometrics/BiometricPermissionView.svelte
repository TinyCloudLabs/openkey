<script lang="ts">
  // The biometric permission screen: an app or person asks to check speakers against the owner's voiceprint.
  // It is deliberately not the consolidated approval card: biometric grants get their own chrome, their own
  // explicit checkbox (unticked), a duration of at most 12 months, and no automatic renewal. Only a match-only,
  // unbundled request can be allowed; raw template access or a bundle with other permissions is refused here
  // (and by the server). Details: TC-4607
  import type { CapabilityReviewModel } from '@openkey/capability-review';
  import {
    buildBiometricPermissionViewModel,
    type BiometricDurationPreset,
    type BiometricProcessingSurface,
    type BiometricPurpose,
    type BiometricRequesterInput,
  } from '$lib/biometrics-consent';

  interface Props {
    reviewModel: CapabilityReviewModel;
    requester?: BiometricRequesterInput | null;
    verifiedRequester?: boolean;
    verifiedRequesterLegalEntity?: string | null;
    purpose?: BiometricPurpose;
    processingSurface?: BiometricProcessingSurface;
    /** The duration the requester asked for, in ms (clamped to 365 days). */
    requestedDurationMs?: number | null;
    /** The longest duration the request allows, in ms; longer presets are not offered. */
    maxDurationMs?: number | null;
    approving?: boolean;
    declining?: boolean;
    notice?: string | null;
    error?: string | null;
    /** Shown with the error when the server refused for a missing biometric release: where to sign one. */
    releaseHref?: string | null;
    nowMs?: number;
    onallow?: (choice: { durationMs: number; presetId: string }) => void;
    ondeny?: () => void;
  }

  let {
    reviewModel,
    requester = null,
    verifiedRequester = false,
    verifiedRequesterLegalEntity = null,
    purpose = 'voiceprint_app_match',
    processingSurface = 'attested_tee',
    requestedDurationMs = null,
    maxDurationMs = null,
    approving = false,
    declining = false,
    notice = null,
    error = null,
    releaseHref = null,
    nowMs,
    onallow,
    ondeny,
  }: Props = $props();

  const view = $derived(buildBiometricPermissionViewModel({
    reviewModel,
    requester,
    verifiedRequester,
    verifiedRequesterLegalEntity,
    purpose,
    processingSurface,
    expiryChoiceMs: requestedDurationMs,
    nowMs,
  }));

  type DurationOption = { id: string; label: string; ms: number };

  function formatDays(ms: number): string {
    const hours = Math.max(1, Math.round(ms / 3_600_000));
    if (hours < 48) return `${hours} hour${hours === 1 ? '' : 's'}`;
    const days = Math.round(hours / 24);
    return `${days} days`;
  }

  // Presets longer than the request allows are not offered; when none fits, the request's own length is the only one.
  const options = $derived.by((): DurationOption[] => {
    const limit = typeof maxDurationMs === 'number' && maxDurationMs > 0 ? maxDurationMs : null;
    const fitting: DurationOption[] = view.durationPresets
      .filter((preset: BiometricDurationPreset) => limit === null || preset.ms <= limit)
      .map((preset) => ({ id: preset.id, label: preset.label, ms: preset.ms }));
    if (fitting.length > 0) return fitting;
    const only = Math.min(limit ?? view.defaultPreset.ms, view.durationPresets.at(-1)!.ms);
    return [{ id: 'requested', label: formatDays(only), ms: only }];
  });

  let pickedId = $state<string | null>(null);
  const selected = $derived(
    options.find((option) => option.id === pickedId)
      ?? options.find((option) => option.id === view.defaultPreset.id)
      ?? options.at(-1)!,
  );

  let biometricConsentChecked = $state(false);
  const busy = $derived(approving || declining);
  const canAllow = $derived(view.allowable && biometricConsentChecked && !busy);

  function allow(): void {
    if (!canAllow) return;
    onallow?.({ durationMs: selected.ms, presetId: selected.id });
  }
</script>

<section class="bio-perm" data-testid="biometric-permission-view" aria-labelledby="bio-perm-title">
  <div class="bio-perm__banner" data-testid="biometric-access-banner">
    <svg class="bio-perm__shield" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" fill="currentColor" opacity="0.25" />
      <path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" />
      <path d="M8.5 12.5c1-2.2 2-2.2 3.5 0s2.5 2.2 3.5 0" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
    </svg>
    <div>
      <p class="bio-perm__badge">Biometric Access Request</p>
      <h1 id="bio-perm-title" class="bio-perm__title">{view.requesterName} asks to check speakers against your voiceprint</h1>
    </div>
  </div>

  <dl class="bio-perm__facts">
    <div>
      <dt>Requester</dt>
      <dd data-testid="biometric-requester-name">
        {view.requesterName}
        {#if !view.requesterVerified}<span class="bio-perm__flag">Unverified</span>{/if}
      </dd>
    </div>
    <div>
      <dt>Legal entity</dt>
      <dd data-testid="biometric-requester-entity">
        {view.requesterLegalEntity}
        {#if !view.legalEntityVerified}<span class="bio-perm__flag">Not verified</span>{/if}
      </dd>
    </div>
    <div>
      <dt>Purpose</dt>
      <dd data-testid="biometric-purpose">
        {view.purposeLabel}
        {#if view.statedReason}<span class="bio-perm__reason">Stated reason: “{view.statedReason}”</span>{/if}
      </dd>
    </div>
    <div>
      <dt>Processing</dt>
      <dd>
        <span class="bio-perm__surface" data-testid="biometric-processing-surface" data-surface={view.processingSurface}>
          {view.processingSurfaceLabel}
        </span>
        <span class="bio-perm__muted">{view.processingSurfaceDescription}</span>
      </dd>
    </div>
  </dl>

  {#if view.lines.length > 0}
    <ul class="bio-perm__lines" aria-label="What this permission allows">
      {#each view.lines as line (line.text)}
        <li class:bio-perm__line--raw={!line.matchOnly}>{line.text}</li>
      {/each}
    </ul>
  {/if}

  {#if view.allowable}
    <div class="bio-perm__guarantee" role="note" data-testid="biometric-match-only">
      Match only: {view.requesterName} can only ask whether a speaker matches your voiceprint. It can never read,
      download or decrypt your stored voiceprint.
    </div>
  {:else}
    <div class="bio-perm__refusal" role="alert" data-testid="biometric-refusal">
      <p class="bio-perm__refusal-title">This request cannot be allowed</p>
      <p>{view.refusal}</p>
      <p>Biometric permissions cannot include raw template access or be bundled with other permissions.</p>
    </div>
  {/if}

  {#if view.allowable}
    <fieldset class="bio-perm__duration" disabled={busy}>
      <legend>How long (12 months at most)</legend>
      <div class="bio-perm__duration-options">
        {#each options as option (option.id)}
          <label class="bio-perm__duration-option">
            <input
              type="radio"
              name="biometric-duration"
              value={option.id}
              data-testid={`biometric-duration-${option.id}`}
              checked={selected.id === option.id}
              onchange={() => { pickedId = option.id; }}
            />
            <span>{option.label}</span>
          </label>
        {/each}
      </div>
      <p class="bio-perm__muted">This permission does not renew on its own. When it ends, the app has to ask again.</p>
    </fieldset>

    <p class="bio-perm__muted" data-testid="biometric-revoke-note">
      You can revoke this at any time in your OpenKey Settings. Revoking stops future matching immediately;
      transcripts already produced stay under the control of the meeting or app host.
    </p>

    <label class="bio-perm__check">
      <input
        type="checkbox"
        data-testid="biometric-consent-checkbox"
        bind:checked={biometricConsentChecked}
        disabled={busy}
      />
      <span>
        I explicitly allow {view.requesterName} to check speakers against my voiceprint for the purpose and time
        shown above.
      </span>
    </label>
  {/if}

  {#if notice}
    <div class="bio-perm__notice" role="status" data-testid="biometric-notice">{notice}</div>
  {/if}

  {#if error}
    <div class="bio-perm__error" role="alert">
      <span data-testid="biometric-error">{error}</span>
      {#if releaseHref}
        <a class="bio-perm__error-link" href={releaseHref} data-testid="biometric-release-link">Sign the voiceprint release</a>
      {/if}
    </div>
  {/if}

  <div class="bio-perm__actions">
    <button
      type="button"
      class="bio-btn bio-btn--secondary"
      data-testid="biometric-deny"
      onclick={() => ondeny?.()}
      disabled={busy}
    >
      {declining ? 'Denying…' : 'Deny'}
    </button>
    {#if view.allowable}
      <button
        type="button"
        class="bio-btn bio-btn--primary"
        data-testid="biometric-allow"
        onclick={allow}
        disabled={!canAllow}
      >
        {approving ? 'Allowing…' : 'Allow Biometric Access'}
      </button>
    {/if}
  </div>
</section>

<style>
  .bio-perm {
    box-sizing: border-box;
    width: 100%;
    max-width: 36rem;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 0.9rem;
    border: 2px solid #0f766e;
    border-radius: 1rem;
    background: #ffffff;
    padding: 0 0 1rem;
    overflow: hidden;
    overflow-wrap: anywhere;
    color: #0f172a;
  }
  .bio-perm > :not(.bio-perm__banner) { margin-left: 1rem; margin-right: 1rem; }
  .bio-perm__banner {
    display: flex;
    align-items: flex-start;
    gap: 0.75rem;
    padding: 1rem;
    background: #134e4a;
    color: #ccfbf1;
  }
  .bio-perm__shield { width: 2.25rem; height: 2.25rem; flex: 0 0 auto; color: #5eead4; }
  .bio-perm__badge {
    margin: 0;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #5eead4;
  }
  .bio-perm__title { margin: 0.2rem 0 0; font-size: 1.05rem; font-weight: 650; color: #ffffff; }
  .bio-perm__facts { margin: 0; display: flex; flex-direction: column; gap: 0.6rem; font-size: 0.9rem; }
  .bio-perm__facts div { display: flex; flex-direction: column; gap: 0.1rem; }
  .bio-perm__facts dt { font-size: 0.72rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #475569; }
  .bio-perm__facts dd { margin: 0; display: flex; flex-wrap: wrap; align-items: baseline; gap: 0.35rem; }
  .bio-perm__flag {
    font-size: 0.72rem;
    font-weight: 700;
    color: #92400e;
    background: #fef3c7;
    border: 1px solid #fcd34d;
    border-radius: 999px;
    padding: 0 0.45rem;
  }
  .bio-perm__reason { width: 100%; color: #334155; }
  .bio-perm__surface {
    font-weight: 600;
    background: #ccfbf1;
    color: #134e4a;
    border-radius: 0.5rem;
    padding: 0.05rem 0.45rem;
  }
  .bio-perm__muted { margin: 0; color: #475569; font-size: 0.85rem; }
  .bio-perm__lines { margin: 0; padding-left: 1.1rem; font-size: 0.88rem; display: flex; flex-direction: column; gap: 0.25rem; }
  .bio-perm__line--raw { color: #b91c1c; font-weight: 600; }
  .bio-perm__guarantee {
    border: 1px solid #5eead4;
    background: #f0fdfa;
    color: #134e4a;
    border-radius: 0.75rem;
    padding: 0.6rem 0.75rem;
    font-size: 0.88rem;
  }
  .bio-perm__refusal {
    border: 1px solid #fecaca;
    background: #fef2f2;
    color: #991b1b;
    border-radius: 0.75rem;
    padding: 0.6rem 0.75rem;
    font-size: 0.88rem;
  }
  .bio-perm__refusal p { margin: 0.2rem 0; }
  .bio-perm__refusal-title { font-weight: 700; }
  .bio-perm__duration { border: 1px solid #cbd5e1; border-radius: 0.75rem; padding: 0.6rem 0.75rem; min-width: 0; }
  .bio-perm__duration legend { font-size: 0.85rem; font-weight: 600; padding: 0 0.25rem; }
  .bio-perm__duration-options { display: flex; flex-wrap: wrap; gap: 0.5rem 1rem; margin-bottom: 0.4rem; }
  .bio-perm__duration-option { display: inline-flex; align-items: center; gap: 0.35rem; font-size: 0.9rem; cursor: pointer; }
  .bio-perm__check { display: flex; align-items: flex-start; gap: 0.6rem; font-size: 0.9rem; line-height: 1.45; cursor: pointer; }
  .bio-perm__check input { margin-top: 0.2rem; width: 1.1rem; height: 1.1rem; flex: 0 0 auto; }
  .bio-perm__error-link { display: block; margin-top: 0.35rem; color: inherit; font-weight: 600; text-decoration: underline; }
  .bio-perm__notice {
    border: 1px solid #cbd5e1;
    background: #f8fafc;
    color: #334155;
    border-radius: 0.75rem;
    padding: 0.6rem 0.75rem;
    font-size: 0.88rem;
  }
  .bio-perm__error {
    border: 1px solid #fecaca;
    background: #fef2f2;
    color: #b91c1c;
    border-radius: 0.75rem;
    padding: 0.6rem 0.75rem;
    font-size: 0.88rem;
  }
  .bio-perm__actions { display: flex; flex-direction: column; gap: 0.6rem; }
  @media (min-width: 640px) {
    .bio-perm__actions { flex-direction: row; }
    .bio-perm__actions .bio-btn { flex: 1 1 0; }
  }
  .bio-btn {
    box-sizing: border-box;
    width: 100%;
    min-height: 2.75rem;
    padding: 0.6rem 1rem;
    border-radius: 0.75rem;
    font-size: 0.95rem;
    font-weight: 600;
    line-height: 1.25;
    white-space: normal;
    text-align: center;
    cursor: pointer;
  }
  .bio-btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .bio-btn--primary { border: 2px solid #134e4a; background: #134e4a; color: #fff; }
  .bio-btn--secondary { border: 2px solid #134e4a; background: #fff; color: #134e4a; }
</style>
