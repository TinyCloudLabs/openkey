<script lang="ts">
  // Confirms an approval with an email code or a phone when this window can't show a passkey prompt. Mounted once in
  // the root layout; an approval screen opens it through `requestApprovalStepUp` and gets the step-up's id back.
  import { onDestroy, tick } from 'svelte';
  import Button from '$lib/components/ui/button.svelte';
  import { api } from '$lib/api';
  import { qrSvgPath } from '$lib/qr-code';
  import {
    approvalStepUpCopy as copy,
    approvalStepUpRequest,
    emailStepUpErrorMessage,
    initialStepUpView,
    isStepUpChallengeExpired,
    qrStatusText,
    sanitizeApprovalCode,
    secondsLeft,
    sessionSkipOffered,
    type ApprovalStepUpMethod,
    type ApprovalStepUpRequest,
    type ApprovalStepUpStarted,
    type ApprovalStepUpStatus,
    type ApprovalStepUpView,
  } from '$lib/approval-step-up';

  const POLL_MS = 2000;
  /** How long the screen keeps trying after the status check stops answering. */
  const RECONNECT_GIVE_UP_MS = 20000;
  /** How long "Confirmed. Finishing up..." shows before the approval goes on. */
  const FINISH_DELAY_MS = 500;

  type QrPhase = 'waiting' | 'expired' | 'declined' | 'lost';

  let request = $state.raw<ApprovalStepUpRequest | null>(null);
  let view = $state<ApprovalStepUpView>('chooser');
  let trust = $state(false);
  let started = $state.raw<ApprovalStepUpStarted | null>(null);
  let busy = $state(false);
  let status = $state('');
  let error = $state('');
  /** The API no longer keeps this request's challenge: only Close is left, and closing it asks for a new offer. */
  let challengeExpired = $state(false);

  let code = $state('');
  let verifying = $state(false);

  let qrPhase = $state<QrPhase>('waiting');
  let qrStatus = $state<ApprovalStepUpStatus>('pending');
  let reconnecting = $state(false);
  let now = $state(Date.now());
  let copyMessage = $state('');

  let dialog = $state<HTMLDivElement | null>(null);
  let codeInput = $state<HTMLInputElement | null>(null);

  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  let clockTimer: ReturnType<typeof setInterval> | null = null;
  let finishTimer: ReturnType<typeof setTimeout> | null = null;
  let failingSince: number | null = null;
  /** Bumped whenever a new step-up starts or the dialog closes, so late answers for an older one are ignored. */
  let generation = 0;

  const stepUp = $derived(request?.stepUp ?? null);
  const methods = $derived<ApprovalStepUpMethod[]>(stepUp?.methods ?? []);
  const callerLabel = $derived(stepUp?.callerLabel ?? null);
  const managedSigning = $derived(stepUp?.managedSigning ?? false);
  const offersQr = $derived(methods.includes('qr_passkey'));
  const offersEmail = $derived(methods.includes('email'));
  const showSkip = $derived(stepUp ? sessionSkipOffered(stepUp) : false);
  const remaining = $derived(started ? secondsLeft(started.expiresAt, now) : 0);
  const qrLink = $derived(started?.method === 'qr_passkey' ? started.link : null);
  const qr = $derived(qrLink ? qrSvgPath(qrLink) : null);
  const qrLine = $derived(qrPhase === 'waiting' && qrLink ? qrStatusText(qrStatus, remaining) : null);
  const emailAddress = $derived(started?.method === 'email' ? started.email : null);
  /** The phone confirmed: the approval goes on, so nothing here may change or close the dialog. */
  const qrVerified = $derived(view === 'qr' && qrStatus === 'verified');

  const unsubscribe = approvalStepUpRequest.subscribe((next) => {
    if (next?.key === request?.key) return;
    reset();
    request = next;
    if (!next) return;
    view = initialStepUpView(next.stepUp.methods);
    void tick().then(() => dialog?.focus());
    if (view === 'qr') void startQr();
    else if (view === 'email') void startEmail();
  });

  onDestroy(() => {
    unsubscribe();
    reset();
  });

  function stopTimers() {
    if (pollTimer) clearTimeout(pollTimer);
    if (clockTimer) clearInterval(clockTimer);
    if (finishTimer) clearTimeout(finishTimer);
    pollTimer = null;
    clockTimer = null;
    finishTimer = null;
    failingSince = null;
  }

  function reset() {
    generation++;
    stopTimers();
    view = 'chooser';
    trust = false;
    started = null;
    busy = false;
    status = '';
    error = '';
    challengeExpired = false;
    code = '';
    verifying = false;
    qrPhase = 'waiting';
    qrStatus = 'pending';
    reconnecting = false;
    copyMessage = '';
  }

  /** Starts a step-up for `method`, replacing any earlier one (the API declines those). */
  async function start(method: ApprovalStepUpMethod): Promise<{ run: number; started: ApprovalStepUpStarted } | null> {
    const current = request;
    if (!current) return null;
    const run = ++generation;
    stopTimers();
    started = null;
    busy = true;
    error = '';
    try {
      const result = await api.approvalStepUp.start(current.challengeToken, method, showSkip && trust);
      if (run !== generation) return null;
      started = result;
      return { run, started: result };
    } catch (cause) {
      if (run !== generation) return null;
      if (isStepUpChallengeExpired(cause)) {
        challengeExpired = true;
        error = copy.requestExpired;
      } else {
        error = method === 'email' ? emailStepUpErrorMessage(cause, offersQr, true) : copy.startFailed;
      }
      return null;
    } finally {
      if (run === generation) busy = false;
    }
  }

  async function startEmail(sentMessage = '') {
    view = 'email';
    status = '';
    code = '';
    copyMessage = '';
    const result = await start('email');
    if (!result) return;
    status = sentMessage;
    await tick();
    codeInput?.focus();
  }

  async function startQr() {
    view = 'qr';
    status = '';
    copyMessage = '';
    qrPhase = 'waiting';
    qrStatus = 'pending';
    reconnecting = false;
    const result = await start('qr_passkey');
    if (!result) return;
    now = Date.now();
    clockTimer = setInterval(() => {
      now = Date.now();
      if (qrPhase === 'waiting' && qrStatus !== 'verified' && started && secondsLeft(started.expiresAt, now) === 0) endQr('expired');
    }, 1000);
    schedulePoll(result.run, result.started.stepUpId);
  }

  function endQr(phase: Exclude<QrPhase, 'waiting'>) {
    stopTimers();
    reconnecting = false;
    qrPhase = phase;
  }

  function schedulePoll(run: number, stepUpId: string) {
    pollTimer = setTimeout(() => void poll(run, stepUpId), POLL_MS);
  }

  async function poll(run: number, stepUpId: string) {
    if (run !== generation) return;
    try {
      const result = await api.approvalStepUp.status(stepUpId);
      if (run !== generation) return;
      failingSince = null;
      reconnecting = false;
      qrStatus = result.status;
      if (result.status === 'verified') {
        finish(run, stepUpId);
        return;
      }
      if (result.status === 'declined') return endQr('declined');
      if (result.status === 'expired' || result.status === 'consumed') return endQr('expired');
    } catch (cause) {
      if (run !== generation) return;
      if ((cause as { status?: unknown })?.status === 404) return endQr('expired');
      failingSince ??= Date.now();
      if (Date.now() - failingSince >= RECONNECT_GIVE_UP_MS) return endQr('lost');
      reconnecting = true;
    }
    schedulePoll(run, stepUpId);
  }

  function finish(run: number, stepUpId: string) {
    stopTimers();
    const current = request;
    finishTimer = setTimeout(() => {
      if (run === generation) current?.resolve(stepUpId);
    }, FINISH_DELAY_MS);
  }

  async function verifyCode(event: SubmitEvent) {
    event.preventDefault();
    const current = request;
    const step = started;
    if (!current || step?.method !== 'email' || code.length !== 6 || verifying) return;
    const run = generation;
    verifying = true;
    error = '';
    status = '';
    try {
      await api.approvalStepUp.verifyCode(step.stepUpId, code);
      if (run === generation) current.resolve(step.stepUpId);
    } catch (cause) {
      if (run !== generation) return;
      if (isStepUpChallengeExpired(cause)) challengeExpired = true;
      error = emailStepUpErrorMessage(cause, offersQr, false);
      code = '';
      await tick();
      codeInput?.focus();
    } finally {
      if (run === generation) verifying = false;
    }
  }

  function onCodeInput(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    code = sanitizeApprovalCode(input.value);
    input.value = code;
  }

  function onCodePaste(event: ClipboardEvent) {
    const pasted = event.clipboardData?.getData('text');
    if (pasted === undefined) return;
    event.preventDefault();
    code = sanitizeApprovalCode(pasted);
  }

  function onTrustChange(event: Event) {
    trust = (event.currentTarget as HTMLInputElement).checked;
    // A step-up carries the choice it was started with, so a change starts a new one.
    if (!started) return;
    if (view === 'email') void startEmail(copy.preferenceUpdatedCode);
    else if (view === 'qr' && qrPhase === 'waiting') void startQr();
  }

  async function copyLink() {
    if (!qrLink) return;
    try {
      await navigator.clipboard.writeText(qrLink);
      copyMessage = copy.linkCopied;
    } catch {
      copyMessage = copy.copyFailed;
    }
  }

  function cancel() {
    if (challengeExpired) request?.expire();
    else request?.cancel();
  }
</script>

{#if request && stepUp}
  <div class="fixed inset-0 z-[60] flex items-center justify-center bg-surface-900/40 p-4" role="presentation">
    <div
      bind:this={dialog}
      tabindex="-1"
      class="max-h-full w-full max-w-md overflow-y-auto rounded-2xl bg-white p-6 shadow-xl outline-none"
      role="dialog"
      aria-modal="true"
      aria-labelledby="approval-step-up-title"
      aria-describedby="approval-step-up-description"
      data-testid="approval-step-up-dialog"
      onkeydown={(event) => { if (event.key === 'Escape' && !verifying && !qrVerified) cancel(); }}
    >
      {#snippet skipChoice()}
        {#if showSkip && callerLabel}
          <label class="mt-5 flex items-start gap-3 rounded-xl border border-surface-200 p-3 text-sm">
            <input
              type="checkbox"
              class="mt-0.5 h-4 w-4"
              checked={trust}
              disabled={busy || verifying || qrVerified}
              onchange={onTrustChange}
              aria-describedby="approval-step-up-skip-help"
              data-testid="approval-step-up-skip"
            />
            <span>
              <span class="font-medium text-surface-900">{copy.skipLabel(callerLabel)}</span>
              <span id="approval-step-up-skip-help" class="mt-1 block text-surface-600">{copy.skipHelp(callerLabel)}</span>
            </span>
          </label>
        {/if}
      {/snippet}

      {#if challengeExpired}
        <h2 id="approval-step-up-title" class="text-xl font-semibold text-surface-900">{copy.chooserTitle}</h2>
        <p id="approval-step-up-description" class="mt-2 text-sm text-red-700" role="alert">{copy.requestExpired}</p>
        <div class="mt-5 flex flex-col gap-3">
          <Button onclick={cancel} data-testid="approval-step-up-close">{copy.close}</Button>
        </div>
      {:else if view === 'chooser'}
        <h2 id="approval-step-up-title" class="text-xl font-semibold text-surface-900">{copy.chooserTitle}</h2>
        <p id="approval-step-up-description" class="mt-2 text-sm text-surface-600">{copy.chooserSubtitle(callerLabel)}</p>
        {@render skipChoice()}
        <div class="mt-5 flex flex-col gap-3">
          <Button onclick={() => void startQr()} data-testid="approval-step-up-phone">{copy.usePhone}</Button>
          <Button variant="secondary" onclick={() => void startEmail()} data-testid="approval-step-up-email">{copy.useEmail}</Button>
          <Button variant="ghost" onclick={cancel}>{copy.cancel}</Button>
        </div>
      {:else if view === 'email'}
        <h2 id="approval-step-up-title" class="text-xl font-semibold text-surface-900">{copy.emailTitle}</h2>
        {#if started}
          <p id="approval-step-up-description" class="mt-2 text-sm text-surface-600">
            {copy.emailSubtitle(emailAddress, callerLabel)}
          </p>
        {:else if busy}
          <p id="approval-step-up-description" class="mt-2 text-sm text-surface-600" role="status">{copy.emailSending}</p>
        {/if}
        {@render skipChoice()}
        <form class="mt-5 flex flex-col gap-3" onsubmit={verifyCode}>
          <label for="approval-step-up-code" class="text-sm font-medium text-surface-700">{copy.codeLabel}</label>
          <input
            bind:this={codeInput}
            id="approval-step-up-code"
            class="w-full rounded-xl border border-surface-300 px-4 py-3 text-lg tracking-[0.3em]"
            type="text"
            inputmode="numeric"
            autocomplete="one-time-code"
            maxlength="6"
            value={code}
            oninput={onCodeInput}
            onpaste={onCodePaste}
            disabled={verifying || !started}
            data-testid="approval-step-up-code"
          />
          {#if status}<p class="text-sm text-surface-700" role="status">{status}</p>{/if}
          {#if error}<p class="text-sm text-red-700" role="alert">{error}</p>{/if}
          <Button type="submit" disabled={verifying || busy || !started || code.length !== 6}>
            {verifying ? copy.verifying : copy.verify}
          </Button>
          <Button variant="secondary" type="button" onclick={() => void startEmail(copy.codeResent)} disabled={busy || verifying}>
            {copy.resend}
          </Button>
          {#if offersQr}
            <Button variant="secondary" type="button" onclick={() => void startQr()} disabled={verifying}>{copy.phoneInstead}</Button>
          {/if}
          <Button variant="ghost" type="button" onclick={cancel} disabled={verifying}>{copy.cancel}</Button>
        </form>
      {:else}
        <h2 id="approval-step-up-title" class="text-xl font-semibold text-surface-900">{copy.qrTitle(managedSigning)}</h2>
        <p id="approval-step-up-description" class="mt-2 text-sm text-surface-600">{copy.qrSubtitle(managedSigning, callerLabel)}</p>
        {@render skipChoice()}

        {#if qrPhase === 'waiting'}
          <div class="mt-5 flex justify-center">
            {#if qr}
              <svg
                role="img"
                aria-label={copy.qrAriaLabel}
                viewBox={`0 0 ${qr.size} ${qr.size}`}
                class="h-56 w-56 rounded-xl border border-surface-200 bg-white"
                shape-rendering="crispEdges"
                data-testid="approval-step-up-qr"
              >
                <rect width={qr.size} height={qr.size} fill="#fff" />
                <path d={qr.path} fill="#000" />
              </svg>
            {:else}
              <div class="h-56 w-56 animate-pulse rounded-xl bg-surface-100" aria-hidden="true"></div>
            {/if}
          </div>
          {#if reconnecting}
            <p class="mt-4 text-center text-sm text-surface-700" role="status">{copy.reconnecting}</p>
          {:else if qrLine}
            <p class="mt-4 text-center text-sm text-surface-700" role="status">{qrLine}</p>
          {/if}
          {#if qrLink}
            <div class="mt-4 flex items-center justify-center gap-2 text-sm text-surface-600">
              <span>{copy.noPhone}</span>
              <Button variant="link" size="sm" onclick={() => void copyLink()}>{copy.copyLink}</Button>
            </div>
            {#if copyMessage}<p class="mt-2 text-center text-sm text-surface-700" role="status">{copyMessage}</p>{/if}
          {/if}
          {#if error}<p class="mt-4 text-sm text-red-700" role="alert">{error}</p>{/if}
          <div class="mt-5 flex flex-col gap-3">
            {#if error && !busy}
              <Button onclick={() => void startQr()}>{copy.tryAgain}</Button>
            {/if}
            {#if offersEmail && !managedSigning}
              <Button variant="secondary" onclick={() => void startEmail()} disabled={qrStatus === 'verified'}>{copy.emailInstead}</Button>
            {/if}
            <Button variant="ghost" onclick={cancel} disabled={qrStatus === 'verified'}>{copy.cancel}</Button>
          </div>
        {:else}
          {#if qrPhase === 'expired'}
            <p class="mt-5 text-sm text-surface-800" role="status">{copy.qrExpired}</p>
          {:else if qrPhase === 'declined'}
            <p class="mt-5 text-sm text-surface-800" role="status">{copy.declined}</p>
          {:else}
            <p class="mt-5 text-sm text-red-700" role="alert">{copy.connectionLost}</p>
          {/if}
          <div class="mt-5 flex flex-col gap-3">
            <Button onclick={() => void startQr()}>{qrPhase === 'declined' ? copy.tryAgain : copy.newQr}</Button>
            {#if qrPhase === 'expired' && offersEmail && !managedSigning}
              <Button variant="secondary" onclick={() => void startEmail()}>{copy.emailInstead}</Button>
            {/if}
            <Button variant="ghost" onclick={cancel}>{copy.cancel}</Button>
          </div>
        {/if}
      {/if}
    </div>
  </div>
{/if}
