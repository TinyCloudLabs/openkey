<script lang="ts">
  import { goto } from '$app/navigation';
  import { tick } from 'svelte';
  import { authClient, authErrorMessage } from '$lib/auth-client';
  import { api, type ConnectedIdentityApp, type ConnectedMcpApp, type EthereumKey, type TinyCloudManageKeyActivity, type TinyCloudManageKeyApp, type TinyCloudManageKeyPreference } from '$lib/api';
  import Button from '$lib/components/ui/button.svelte';
  import AppsAndAccess from './AppsAndAccess.svelte';
  import ApprovalSkips from './ApprovalSkips.svelte';
  import DeleteAccountEntry from './DeleteAccountEntry.svelte';
  import BiometricsSettingsEntry from './BiometricsSettingsEntry.svelte';
  import { tinyCloudDisconnectCopy } from '$lib/connected-tinycloud-apps';
  import { renewalLeaseCopy, type RenewalLease } from '$lib/renewal-leases';
  import Card from '$lib/components/ui/card.svelte';
  import Input from '$lib/components/ui/input.svelte';
  import LinkedAccounts from '$lib/components/auth/linked-accounts.svelte';
  import PasskeyStepUpDialog from '$lib/components/auth/passkey-step-up-dialog.svelte';
  import { passkeyStepUpMethods, type PasskeyStepUpMethod, type PasskeyStepUpPurpose } from '$lib/passkey-step-up';
  import {
    answerApprovalPasskey,
    approvalPasskeyOfferFresh,
    confirmApprovalPasskey,
    isPasskeyApprovalRefusal,
    lowersPasskeyApprovalMode,
    passkeyApprovalCopy,
    passkeyApprovalSettingError,
    passkeyPromptCopy,
    passkeyRoleCopy,
    passkeyRoleLabel,
    PasskeyPromptError,
    tapStillCounts,
    type ApprovalPasskeyAssertion,
    type ApprovalPasskeyNeed,
    type ApprovalPasskeyOffer,
    type PasskeyApprovalMode,
    type PasskeyApprovalSetting,
  } from '$lib/approval-passkey';

  const session = authClient.useSession();

  interface Passkey {
    id: string;
    name?: string | null;
    createdAt: Date;
    deviceType: string;
  }

  let passkeys = $state<Passkey[]>([]);
  // True once a passkey list has loaded; `passkeys` is replaced only on success.
  let passkeysLoaded = $state(false);
  let archivedKeys = $state<EthereumKey[]>([]);
  let loading = $state(true);
  let loadingArchivedKeys = $state(true);
  let settingsLoaded = $state(false);
  let error = $state('');
  let addingPasskey = $state(false);
  let restoringKeyId = $state<string | null>(null);
  let autoSignEnabled = $state(false);
  let autoSignKnown = $state(false);
  let loadingAutoSign = $state(true);
  let savingAutoSign = $state(false);
  let passkeyApproval = $state<PasskeyApprovalSetting | null>(null);
  // The checked choice; follows `passkeyApproval.mode`, and goes back to it when a change is refused.
  let passkeyApprovalChoice = $state<PasskeyApprovalMode | null>(null);
  let loadingPasskeyApproval = $state(false);
  let savingPasskeyApproval = $state(false);
  let passkeyApprovalError = $state('');
  let passkeyApprovalNotice = $state('');
  // Offers for the choices that ask for the passkey on fewer approvals, fetched ahead so the tap opens the prompt.
  type HeldOffer = { offer: ApprovalPasskeyOffer; fetchedAt: number };
  let passkeyApprovalOffers: Partial<Record<PasskeyApprovalMode, HeldOffer>> = {};
  let passkeyApprovalOffersRequest = 0;
  // Offers for turning on a TinyCloud app, kept when the tap no longer counted by the time one arrived.
  let tinyCloudAppOffers: Record<string, { need: ApprovalPasskeyNeed; fetchedAt: number }> = {};
  // Shown only while some passkey can approve: that is the passkey that confirms adding another one that can.
  const signsInOnlyPasskeys = $derived(passkeyApproval?.stepUpPasskeys
    ? passkeys.filter((passkey) => passkeyApproval?.passkeys?.some((entry) => entry.id === passkey.id && !entry.countsForStepUp)).length
    : 0);
  let tinyCloudManageKeyEnabled = $state(true);
  let tinyCloudManageKeyMode = $state<TinyCloudManageKeyPreference['mode']>('APP_MANAGED');
  let tinyCloudManageKeyPolicyEpoch = $state(0);
  let loadingTinyCloudManageKey = $state(true);
  let savingTinyCloudManageKey = $state(false);
  let tinyCloudManageKeyError = $state('');
  let tinyCloudApps = $state<TinyCloudManageKeyApp[]>([]);
  let mcpApps = $state<ConnectedMcpApp[]>([]);
  let identityApps = $state<ConnectedIdentityApp[]>([]);
  let renewalLeases = $state<RenewalLease[]>([]);
  let renewalLeasesError = $state('');
  let tinyCloudActivity = $state<TinyCloudManageKeyActivity[]>([]);
  let loadingTinyCloudApps = $state(true);
  let savingTinyCloudAppId = $state<string | null>(null);
  let tinyCloudAppsError = $state('');
  let tinyCloudAppSaveNotice = $state('');
  let tinyCloudAppSaveError = $state('');
  let tinyCloudConfirmation = $state<null | {
    kind: 'mode';
    mode: TinyCloudManageKeyPreference['mode'];
  }>(null);
  let tinyCloudConfirmationText = $state('');
  let tinyCloudConfirmationDialog = $state<HTMLDivElement | null>(null);
  let tinyCloudConfirmationInput = $state<HTMLInputElement | null>(null);
  let tinyCloudConfirmationReturnFocus = $state<HTMLElement | null>(null);
  // TC-3442: taking shared control may need the passkey. The confirm step holds the offer for its
  // change: null until it arrives or when the fetch failed (the API's refusal then says why).
  let tinyCloudPasskeyNeed = $state<{ need: ApprovalPasskeyNeed; fetchedAt: number } | null>(null);
  let tinyCloudPasskeyRequest = 0;
  let confirmingTinyCloud = $state(false);
  let tinyCloudConfirmationNotice = $state('');
  let tinyCloudConfirmationError = $state('');

  // Edit state
  let editingId = $state<string | null>(null);
  let editName = $state('');
  let saving = $state(false);

  // Delete state
  let deletingId = $state<string | null>(null);

  // Redirect if not logged in, load passkeys when session is ready
  $effect(() => {
    if (!$session.isPending) {
      if (!$session.data) {
        const redirect = `${window.location.pathname}${window.location.search}${window.location.hash}`;
        goto(`/auth/login?redirect=${encodeURIComponent(redirect)}`);
      } else if (!settingsLoaded) {
        settingsLoaded = true;
        loadPasskeys();
        loadArchivedKeys();
        loadAutoSignPreference();
        loadTinyCloudManageKeyPreference();
        loadRenewalLeases().then(scrollToAppsSectionFromLink);
      }
    }
  });

  // Scroll to Apps & Access when opened via a section hash link from the dashboard.
  async function scrollToAppsSectionFromLink() {
    const hash = window.location.hash;
    if (hash !== '#renewing-permissions' && hash !== '#connected-tinycloud-apps' && hash !== '#apps-and-access') return;
    await tick();
    const targetId = hash === '#renewing-permissions' ? 'renewing-permissions' : 'apps-and-access';
    document.getElementById(targetId)?.scrollIntoView();
  }

  async function loadRenewalLeases() {
    renewalLeasesError = '';
    try {
      const result = await api.listRenewalLeases();
      renewalLeases = Array.isArray(result?.leases) ? result.leases : [];
    } catch {
      renewalLeasesError = renewalLeaseCopy.loadFailed;
    }
  }

  async function loadPasskeys() {
    loading = true;
    error = '';
    try {
      const result = await authClient.passkey.listUserPasskeys();
      if (result.error) {
        error = authErrorMessage(result.error, 'Failed to load passkeys');
      } else {
        passkeys = result.data || [];
        passkeysLoaded = true;
        // Whether a passkey can confirm approvals follows the passkey list.
        loadPasskeyApprovalSetting();
      }
    } catch (e: any) {
      error = e.message || 'Failed to load passkeys';
    } finally {
      loading = false;
    }
  }

  async function loadArchivedKeys() {
    loadingArchivedKeys = true;
    error = '';
    try {
      const result = await api.listKeys({ includeArchived: true });
      archivedKeys = Array.isArray(result?.keys) ? result.keys.filter((key) => key.archivedAt) : [];
    } catch (e: any) {
      error = e.message || 'Failed to load archived keys';
    } finally {
      loadingArchivedKeys = false;
    }
  }

  async function loadAutoSignPreference() {
    loadingAutoSign = true;
    error = '';
    try {
      const result = await api.getAutoSignPreference();
      autoSignEnabled = result.autoSignEnabled;
      autoSignKnown = true;
    } catch (e: any) {
      error = e.message || 'Failed to load Auto-Sign preference';
    } finally {
      loadingAutoSign = false;
    }
  }

  async function setAutoSignPreference(enabled: boolean) {
    if (loadingAutoSign || savingAutoSign) return;

    const previous = autoSignEnabled;
    autoSignEnabled = enabled;
    savingAutoSign = true;
    error = '';

    try {
      const result = await api.updateAutoSignPreference(enabled);
      autoSignEnabled = result.autoSignEnabled;
    } catch (e: any) {
      autoSignEnabled = previous;
      error = e.message || 'Failed to update Auto-Sign preference';
    } finally {
      savingAutoSign = false;
    }
  }

  async function loadPasskeyApprovalSetting() {
    loadingPasskeyApproval = true;
    passkeyApprovalError = '';
    try {
      passkeyApproval = await api.getPasskeyApprovalSetting();
      passkeyApprovalChoice = passkeyApproval.mode;
      prefetchPasskeyApprovalOffers(passkeyApproval);
    } catch {
      passkeyApprovalError = passkeyApprovalCopy.loadFailed;
    } finally {
      loadingPasskeyApproval = false;
    }
  }

  /** Fetches an offer for each choice below the current one, so choosing it opens the passkey prompt from the tap. */
  function prefetchPasskeyApprovalOffers(setting: PasskeyApprovalSetting) {
    const request = ++passkeyApprovalOffersRequest;
    passkeyApprovalOffers = {};
    if (setting.stepUpPasskeys === 0) return;
    for (const { mode } of passkeyApprovalCopy.choices) {
      if (!lowersPasskeyApprovalMode(setting.mode, mode)) continue;
      api.passkeyApprovalSettingOffer(mode).then((offer) => {
        if (request === passkeyApprovalOffersRequest) passkeyApprovalOffers[mode] = { offer, fetchedAt: Date.now() };
      }, () => {});
    }
  }

  function takePasskeyApprovalOffer(mode: PasskeyApprovalMode): HeldOffer | null {
    const held = passkeyApprovalOffers[mode];
    delete passkeyApprovalOffers[mode];
    return held && approvalPasskeyOfferFresh(held.fetchedAt) ? held : null;
  }

  // Asking for the passkey on fewer approvals needs the passkey itself, bound to the new choice (TC-3442).
  async function setPasskeyApprovalMode(mode: PasskeyApprovalMode) {
    const current = passkeyApproval;
    if (!current || savingPasskeyApproval || mode === current.mode) return;
    savingPasskeyApproval = true;
    passkeyApprovalError = '';
    passkeyApprovalNotice = '';
    let held: HeldOffer | null = null;
    try {
      let assertion: ApprovalPasskeyAssertion | undefined;
      if (lowersPasskeyApprovalMode(current.mode, mode)) {
        held = takePasskeyApprovalOffer(mode);
        if (!held) {
          const offer = await api.passkeyApprovalSettingOffer(mode);
          held = { offer, fetchedAt: Date.now() };
          if (!tapStillCounts()) {
            // The fetch outlasted the tap: keep the offer and ask for one more tap.
            passkeyApprovalOffers[mode] = held;
            passkeyApprovalNotice = passkeyPromptCopy.tapAgain;
            return;
          }
        }
        assertion = await confirmApprovalPasskey(held.offer);
      }
      const updated = await api.updatePasskeyApprovalSetting(mode, assertion);
      passkeyApproval = { ...updated, passkeys: updated.passkeys ?? current.passkeys };
      prefetchPasskeyApprovalOffers(passkeyApproval);
    } catch (e) {
      if (e instanceof PasskeyPromptError && held && approvalPasskeyOfferFresh(held.fetchedAt)) {
        // Nothing reached the API, so the same offer answers the next tap while it stays fresh.
        passkeyApprovalOffers[mode] = held;
      } else if (isPasskeyApprovalRefusal(e) && passkeyApproval) {
        // The API spent the offer: fetch new ones.
        prefetchPasskeyApprovalOffers(passkeyApproval);
      }
      // A dismissed passkey prompt has no code; a refusal from the API has one.
      passkeyApprovalError = passkeyApprovalSettingError(e);
    } finally {
      passkeyApprovalChoice = passkeyApproval?.mode ?? null;
      savingPasskeyApproval = false;
    }
  }

  async function loadTinyCloudManageKeyPreference() {
    loadingTinyCloudManageKey = true;
    try {
      const result = await api.getTinyCloudManageKeyPreference();
      tinyCloudManageKeyEnabled = result.tinyCloudManageKeyEnabled;
      tinyCloudManageKeyMode = result.mode;
      tinyCloudManageKeyPolicyEpoch = result.policyEpoch;
      await loadTinyCloudManageKeyApps();
    } catch (e: any) {
      error = e.message || 'Failed to load TinyCloud signing preference';
    } finally {
      loadingTinyCloudManageKey = false;
    }
  }

  function requestTinyCloudManageKeyModeChange(mode: TinyCloudManageKeyPreference['mode']) {
    if (loadingTinyCloudManageKey || savingTinyCloudManageKey) return;
    tinyCloudManageKeyError = '';
    openTinyCloudConfirmation({ kind: 'mode', mode });
  }

  function openTinyCloudConfirmation(confirmation: NonNullable<typeof tinyCloudConfirmation>) {
    tinyCloudConfirmationReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    tinyCloudConfirmationText = '';
    tinyCloudConfirmationNotice = '';
    tinyCloudConfirmationError = '';
    confirmingTinyCloud = false;
    tinyCloudConfirmation = confirmation;
    loadTinyCloudPasskey(confirmation);
    void tick().then(() => tinyCloudConfirmationInput?.focus());
  }

  function loadTinyCloudPasskey(confirmation: NonNullable<typeof tinyCloudConfirmation>) {
    const request = ++tinyCloudPasskeyRequest;
    tinyCloudPasskeyNeed = null;
    api.tinyCloudManageKeyPasskey(confirmation.mode, tinyCloudManageKeyPolicyEpoch)
      .then((need) => { if (request === tinyCloudPasskeyRequest) tinyCloudPasskeyNeed = { need, fetchedAt: Date.now() }; }, () => {});
  }

  function dismissTinyCloudConfirmation() {
    const returnFocus = tinyCloudConfirmationReturnFocus;
    tinyCloudConfirmation = null;
    tinyCloudConfirmationText = '';
    tinyCloudConfirmationNotice = '';
    tinyCloudConfirmationError = '';
    confirmingTinyCloud = false;
    tinyCloudConfirmationReturnFocus = null;
    tinyCloudPasskeyRequest++;
    tinyCloudPasskeyNeed = null;
    void tick().then(() => returnFocus?.focus());
  }

  /** The API's passkey refusals speak of an Approve button; Settings has none, so it shows its own line for them. */
  function tinyCloudChangeError(e: any, fallback: string): string {
    return isPasskeyApprovalRefusal(e) ? passkeyApprovalSettingError(e) : e?.message || fallback;
  }

  function handleTinyCloudConfirmationKeydown(event: KeyboardEvent) {
    if (!tinyCloudConfirmation) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      dismissTinyCloudConfirmation();
      return;
    }
    if (event.key !== 'Tab' || !tinyCloudConfirmationDialog) return;
    const focusable = Array.from(tinyCloudConfirmationDialog.querySelectorAll<HTMLElement>(
      'button:not([disabled]), input:not([disabled])',
    ));
    if (focusable.length === 0) return;
    const currentIndex = focusable.indexOf(document.activeElement as HTMLElement);
    const nextIndex = event.shiftKey
      ? (currentIndex <= 0 ? focusable.length - 1 : currentIndex - 1)
      : (currentIndex === focusable.length - 1 ? 0 : currentIndex + 1);
    event.preventDefault();
    focusable[nextIndex].focus();
  }

  async function setTinyCloudManageKeyPreference(
    mode: TinyCloudManageKeyPreference['mode'], passkeyAssertion?: ApprovalPasskeyAssertion,
  ) {
    if (loadingTinyCloudManageKey || savingTinyCloudManageKey) return;
    const previous = tinyCloudManageKeyEnabled;
    const previousMode = tinyCloudManageKeyMode;
    tinyCloudManageKeyEnabled = mode !== 'USER_CONTROLLED_EXCLUSIVE';
    tinyCloudManageKeyMode = mode;
    savingTinyCloudManageKey = true;
    tinyCloudManageKeyError = '';
    try {
      const result = await api.updateTinyCloudManageKeyPreference(mode, tinyCloudManageKeyPolicyEpoch, 'TAKE CONTROL', passkeyAssertion);
      tinyCloudManageKeyEnabled = result.tinyCloudManageKeyEnabled;
      tinyCloudManageKeyMode = result.mode;
      tinyCloudManageKeyPolicyEpoch = result.policyEpoch;
    } catch (e: any) {
      tinyCloudManageKeyEnabled = previous;
      tinyCloudManageKeyMode = previousMode;
      tinyCloudManageKeyError = tinyCloudChangeError(e, 'Failed to update TinyCloud signing preference');
      if (e.status === 409) await loadTinyCloudManageKeyPreference();
    } finally {
      savingTinyCloudManageKey = false;
    }
  }

  async function loadTinyCloudManageKeyApps() {
    loadingTinyCloudApps = true;
    tinyCloudAppsError = '';
    try {
      const result = await api.listTinyCloudManageKeyApps();
      tinyCloudApps = Array.isArray(result?.apps) ? result.apps : [];
      mcpApps = Array.isArray(result?.mcpApps) ? result.mcpApps : [];
      identityApps = Array.isArray(result?.identityApps) ? result.identityApps : [];
      tinyCloudActivity = Array.isArray(result?.activity) ? result.activity : [];
      if (result?.mode) {
        tinyCloudManageKeyMode = result.mode;
        tinyCloudManageKeyEnabled = result.mode !== 'USER_CONTROLLED_EXCLUSIVE';
      }
      if (typeof result?.policyEpoch === 'number') {
        tinyCloudManageKeyPolicyEpoch = result.policyEpoch;
      }
    } catch (e: any) {
      tinyCloudAppsError = e.message || 'Failed to load TinyCloud app permissions';
    } finally {
      loadingTinyCloudApps = false;
    }
  }

  async function toggleTinyCloudManageKeyApp(app: TinyCloudManageKeyApp, enabled: boolean) {
    if (savingTinyCloudAppId || app.disabled) return;
    const previous = app.enabled;
    savingTinyCloudAppId = app.clientId;
    tinyCloudAppSaveNotice = '';
    tinyCloudAppSaveError = '';
    let offerKey: string | null = null;
    let heldOffer: { need: ApprovalPasskeyNeed; fetchedAt: number } | null = null;
    try {
      let passkeyAssertion: ApprovalPasskeyAssertion | undefined;
      if (enabled) {
        offerKey = `${app.clientId}\0${tinyCloudManageKeyPolicyEpoch}`;
        const held = tinyCloudAppOffers[offerKey];
        delete tinyCloudAppOffers[offerKey];
        heldOffer = held && approvalPasskeyOfferFresh(held.fetchedAt) ? held : null;
        if (!heldOffer) {
          const need = await api.tinyCloudManageKeyAppPasskey(app.clientId, true, tinyCloudManageKeyPolicyEpoch);
          heldOffer = { need, fetchedAt: Date.now() };
          if (need.required && !tapStillCounts()) {
            // The fetch outlasted the tap: keep the offer and ask for one more tap.
            tinyCloudAppOffers[offerKey] = heldOffer;
            tinyCloudAppSaveNotice = passkeyPromptCopy.tapAgain;
            return;
          }
        }
        passkeyAssertion = await answerApprovalPasskey(heldOffer.need);
      }
      tinyCloudApps = tinyCloudApps.map((candidate) => candidate.clientId === app.clientId
        ? { ...candidate, enabled }
        : candidate);
      const result = await api.updateTinyCloudManageKeyApp(
        app.clientId,
        enabled,
        tinyCloudManageKeyPolicyEpoch,
        passkeyAssertion,
      );
      tinyCloudApps = tinyCloudApps.map((candidate) => candidate.clientId === result.clientId
        ? { ...candidate, enabled: result.enabled }
        : candidate);
      tinyCloudManageKeyPolicyEpoch = result.policyEpoch;
      await loadTinyCloudManageKeyApps();
    } catch (e: any) {
      if (e instanceof PasskeyPromptError && offerKey && heldOffer && approvalPasskeyOfferFresh(heldOffer.fetchedAt)) {
        // Nothing reached the API, so the same offer answers the next tap while it stays fresh.
        tinyCloudAppOffers[offerKey] = heldOffer;
      }
      tinyCloudApps = tinyCloudApps.map((candidate) => candidate.clientId === app.clientId
        ? { ...candidate, enabled: previous }
        : candidate);
      tinyCloudAppSaveError = tinyCloudChangeError(e, 'Failed to update TinyCloud app permission');
      if (e.status === 409) await loadTinyCloudManageKeyApps();
    } finally {
      savingTinyCloudAppId = null;
    }
  }

  async function confirmTinyCloudChange() {
    if (!tinyCloudConfirmation || tinyCloudConfirmationText !== 'TAKE CONTROL' || confirmingTinyCloud) return;
    const action = tinyCloudConfirmation;
    tinyCloudConfirmationNotice = '';
    tinyCloudConfirmationError = '';
    let need = tinyCloudPasskeyNeed?.need ?? null;
    if (tinyCloudPasskeyNeed && tinyCloudPasskeyNeed.need.required && !approvalPasskeyOfferFresh(tinyCloudPasskeyNeed.fetchedAt)) {
      confirmingTinyCloud = true;
      const request = ++tinyCloudPasskeyRequest;
      tinyCloudPasskeyNeed = null;
      let refocus = false;
      try {
        const fresh = await api.tinyCloudManageKeyPasskey(action.mode, tinyCloudManageKeyPolicyEpoch);
        if (request !== tinyCloudPasskeyRequest) return;
        tinyCloudPasskeyNeed = { need: fresh, fetchedAt: Date.now() };
        need = fresh;
        if (need.required && !tapStillCounts()) {
          tinyCloudConfirmationNotice = passkeyPromptCopy.tapAgain;
          refocus = true;
        }
      } catch {
        if (request === tinyCloudPasskeyRequest) {
          tinyCloudConfirmationError = passkeyApprovalCopy.offerFailed;
        }
        return;
      } finally {
        confirmingTinyCloud = false;
      }
      if (refocus) {
        await tick();
        tinyCloudConfirmationDialog?.querySelector<HTMLButtonElement>('[data-testid="tinycloud-confirm-change"]')?.focus();
        return;
      }
    }
    let passkeyAssertion: ApprovalPasskeyAssertion | undefined;
    try {
      // First, before any other await: the passkey prompt needs the tap's user gesture.
      passkeyAssertion = await answerApprovalPasskey(need);
    } catch (e) {
      // Nothing reached the API: the confirm step stays, and the same offer can be tried again while still fresh.
      if (tinyCloudPasskeyNeed?.need.required && !approvalPasskeyOfferFresh(tinyCloudPasskeyNeed.fetchedAt)) {
        loadTinyCloudPasskey(action);
      }
      tinyCloudConfirmationError = (e as Error).message;
      return;
    }
    dismissTinyCloudConfirmation();
    await setTinyCloudManageKeyPreference(action.mode, passkeyAssertion);
  }

  // TC-1198: a session alone cannot add or remove a passkey. The API's typed
  // refusal opens the step-up dialog, which retries the change once verified.
  let passkeyStepUp = $state<{ purpose: PasskeyStepUpPurpose; methods: PasskeyStepUpMethod[]; retry: () => Promise<void> } | null>(null);

  async function addPasskey() {
    addingPasskey = true;
    error = '';
    try {
      const result = await authClient.passkey.addPasskey();
      const methods = passkeyStepUpMethods(result?.error);
      if (methods) {
        passkeyStepUp = { purpose: 'passkey_register', methods, retry: addPasskey };
      } else if (result?.error) {
        error = authErrorMessage(result.error, 'Failed to add passkey');
      } else {
        await loadPasskeys();
      }
    } catch (e: any) {
      error = e.message || 'Failed to add passkey';
    } finally {
      addingPasskey = false;
    }
  }

  function startEdit(passkey: Passkey) {
    editingId = passkey.id;
    editName = passkey.name || '';
  }

  function cancelEdit() {
    editingId = null;
    editName = '';
  }

  async function saveEdit() {
    if (!editingId) return;
    saving = true;
    error = '';
    try {
      const result = await authClient.passkey.updatePasskey({
        id: editingId,
        name: editName || 'Unnamed Passkey',
      });
      if (result.error) {
        error = authErrorMessage(result.error, 'Failed to update passkey');
      } else {
        await loadPasskeys();
        cancelEdit();
      }
    } catch (e: any) {
      error = e.message || 'Failed to update passkey';
    } finally {
      saving = false;
    }
  }

  async function deletePasskey(id: string) {
    if (passkeys.length === 1) {
      error = 'Cannot delete your only passkey. Add another one first.';
      deletingId = null;
      return;
    }

    deletingId = id;
    error = '';
    try {
      const result = await authClient.passkey.deletePasskey({ id });
      const methods = passkeyStepUpMethods(result.error);
      if (methods) {
        passkeyStepUp = { purpose: 'passkey_remove', methods, retry: () => deletePasskey(id) };
      } else if (result.error) {
        error = authErrorMessage(result.error, 'Failed to delete passkey');
      } else {
        await loadPasskeys();
      }
    } catch (e: any) {
      error = e.message || 'Failed to delete passkey';
    } finally {
      deletingId = null;
    }
  }

  async function restoreKey(key: EthereumKey) {
    restoringKeyId = key.id;
    error = '';
    try {
      await api.unarchiveKey(key.id);
      await loadArchivedKeys();
    } catch (e: any) {
      error = e.message || 'Failed to restore key';
    } finally {
      restoringKeyId = null;
    }
  }

  function formatDate(date: Date | string): string {
    return new Date(date).toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  }

  function getDeviceIcon(deviceType: string): string {
    return deviceType === 'multiDevice' ? '☁️' : '🔐';
  }

  function getDeviceLabel(deviceType: string): string {
    return deviceType === 'multiDevice' ? 'Synced' : 'Device-bound';
  }

  function formatAddress(address: string): string {
    return `${address.slice(0, 6)}...${address.slice(-4)}`;
  }
</script>

<svelte:window onkeydown={handleTinyCloudConfirmationKeydown} />

<div class="mx-auto max-w-3xl px-4 py-8">
  <div class="mb-6">
    <a href="/dashboard" class="text-sm text-surface-500 hover:text-surface-700 transition-colors">
      &larr; Back to Dashboard
    </a>
  </div>

  <header class="mb-8">
    <h1 class="text-3xl font-bold text-surface-900">Settings</h1>
    <p class="mt-1 text-surface-500">Manage your account and security</p>
  </header>

  {#if error}
    <div class="mb-6 rounded-xl border border-red-200 bg-red-50 p-4 text-red-600 text-sm">
      {error}
      <button onclick={() => error = ''} class="ml-2 text-red-400 hover:text-red-600">×</button>
    </div>
  {/if}

  <Card>
    <div class="mb-6 flex items-center justify-between">
      <div>
        <h2 class="text-xl font-semibold text-surface-900">Passkeys</h2>
        <p class="text-sm text-surface-500 mt-1">
          Passkeys let you sign in securely without a password
        </p>
      </div>
      <Button onclick={addPasskey} disabled={addingPasskey}>
        {addingPasskey ? 'Adding...' : '+ Add Passkey'}
      </Button>
    </div>

    {#if loading}
      <div class="py-12 text-center text-surface-400">
        <p>Loading passkeys...</p>
      </div>
    {:else if passkeys.length === 0}
      <div class="py-12 text-center text-surface-400">
        <p>No passkeys enrolled. Add one to secure your account.</p>
      </div>
    {:else}
      <div class="flex flex-col gap-3">
        {#each passkeys as passkey}
          <div class="flex items-center justify-between rounded-xl border border-surface-200 bg-surface-50 p-4">
            <div class="flex-1">
              {#if editingId === passkey.id}
                <div class="flex items-center gap-2">
                  <Input
                    bind:value={editName}
                    placeholder="Passkey name"
                    class="flex-1"
                  />
                  <Button onclick={saveEdit} disabled={saving}>
                    {saving ? 'Saving...' : 'Save'}
                  </Button>
                  <Button variant="secondary" onclick={cancelEdit}>
                    Cancel
                  </Button>
                </div>
              {:else}
                <div class="flex items-center gap-2">
                  <span class="text-lg" title={getDeviceLabel(passkey.deviceType)}>
                    {getDeviceIcon(passkey.deviceType)}
                  </span>
                  <div>
                    <div class="font-semibold text-surface-900">
                      {passkey.name || 'Unnamed Passkey'}
                    </div>
                    <div class="text-sm text-surface-500">
                      Added {formatDate(passkey.createdAt)} · {getDeviceLabel(passkey.deviceType)}
                    </div>
                    {#if passkeyRoleLabel(passkey.id, passkeyApproval?.passkeys)}
                      <div class="text-sm text-surface-500" data-testid="passkey-role">
                        {passkeyRoleLabel(passkey.id, passkeyApproval?.passkeys)}
                      </div>
                    {/if}
                  </div>
                </div>
              {/if}
            </div>

            {#if editingId !== passkey.id}
              <div class="flex items-center gap-2">
                <button
                  onclick={() => startEdit(passkey)}
                  class="rounded-lg border border-surface-200 bg-white px-3 py-1.5 text-sm text-surface-500 transition-colors hover:border-surface-300 hover:text-surface-700"
                >
                  Rename
                </button>
                <button
                  onclick={() => deletePasskey(passkey.id)}
                  disabled={deletingId === passkey.id}
                  class="rounded-lg border border-red-200 px-3 py-1.5 text-sm text-red-500 transition-colors hover:border-red-300 hover:bg-red-50 disabled:opacity-50"
                >
                  {deletingId === passkey.id ? 'Deleting...' : 'Delete'}
                </button>
              </div>
            {/if}
          </div>
        {/each}
      </div>

      {#if passkeyApproval && passkeyApproval.stepUpPasskeys === 0}
        <p class="mt-4 text-sm text-surface-500">{passkeyRoleCopy.signsInOnlyNoApproverHelp}</p>
      {:else if signsInOnlyPasskeys > 0}
        <p class="mt-4 text-sm text-surface-500">{passkeyRoleCopy.signsInOnlyHelp}</p>
      {/if}
      {#if passkeys.length === 1}
        <p class="mt-4 text-sm text-surface-500">
          Tip: Add multiple passkeys on different devices so you always have a backup way to sign in.
        </p>
      {/if}
    {/if}
  </Card>

  <!-- The live count, so adding or removing a passkey here updates whether an unlink is allowed. -->
  <LinkedAccounts passkeyCount={passkeysLoaded ? passkeys.length : null} />

  <Card id="passkey-approvals" class="mt-6">
    <fieldset disabled={!passkeyApproval || savingPasskeyApproval || passkeyApproval.stepUpPasskeys === 0}>
      <legend class="text-xl font-semibold text-surface-900">{passkeyApprovalCopy.title}</legend>
      <p class="text-sm text-surface-500 mt-1">{passkeyApprovalCopy.help}</p>
      <div class="mt-4 flex flex-col gap-2">
        {#each passkeyApprovalCopy.choices as choice}
          <label class="flex items-center gap-3 text-sm text-surface-900">
            <input
              type="radio"
              name="passkey-approval-mode"
              value={choice.mode}
              bind:group={passkeyApprovalChoice}
              onchange={() => setPasskeyApprovalMode(choice.mode)}
            />
            {choice.label}
          </label>
        {/each}
      </div>
    </fieldset>
    {#if loadingPasskeyApproval}
      <p class="mt-3 text-sm text-surface-400">Loading...</p>
    {:else if passkeyApproval && passkeyApproval.stepUpPasskeys === 0}
      <p class="mt-3 text-sm text-surface-500">
        {passkeys.length > 0 ? passkeyApprovalCopy.needsApprovingPasskey : passkeyApprovalCopy.needsPasskey}
      </p>
    {:else if passkeyApproval?.mode === 'NEVER'}
      <p class="mt-3 text-sm text-amber-700">{passkeyApprovalCopy.neverWarning}</p>
    {/if}
    {#if passkeyApprovalNotice}
      <p class="mt-3 text-sm text-surface-700" role="status">{passkeyApprovalNotice}</p>
    {/if}
    {#if passkeyApprovalError}
      <p class="mt-3 text-sm text-red-600" role="alert">{passkeyApprovalError}</p>
    {/if}
  </Card>

  <Card id="devices" class="mt-6">
    <ApprovalSkips />
  </Card>

  <Card id="apps-and-access" class="mt-6">
    <AppsAndAccess
      {tinyCloudApps}
      {mcpApps}
      {identityApps}
      {renewalLeases}
      loadingApps={loadingTinyCloudApps}
      appsError={tinyCloudAppsError}
      appSaveNotice={tinyCloudAppSaveNotice}
      appSaveError={tinyCloudAppSaveError}
      leasesError={renewalLeasesError}
      savingAppId={savingTinyCloudAppId}
      onToggleApp={toggleTinyCloudManageKeyApp}
      onRetryApps={loadTinyCloudManageKeyApps}
      onAppsChanged={loadTinyCloudManageKeyApps}
      onLeasesChanged={loadRenewalLeases}
    />
  </Card>

  <Card class="mt-6">
    <h2 class="text-xl font-semibold text-surface-900 mb-4">Account</h2>
    <div class="flex items-center justify-between">
      <div>
        <div class="text-surface-900">{$session.data?.user.email}</div>
        <div class="text-sm text-surface-500">Email address</div>
      </div>
    </div>
  </Card>

  <details id="advanced-settings" class="mt-6 rounded-2xl border border-surface-200 bg-white">
    <summary class="flex cursor-pointer items-center justify-between px-6 py-4 text-lg font-semibold text-surface-900 select-none">
      <span>Advanced</span>
      <span class="text-sm font-normal text-surface-500">Account setup, signing controls, and archived keys</span>
    </summary>
    <div class="flex flex-col gap-6 border-t border-surface-200 p-6">
      <Card>
        <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div class="max-w-xl">
            <h2 class="text-xl font-semibold text-surface-900">Account bootstrap auto-sign</h2>
            <p class="text-sm text-surface-500 mt-1">
              Sign routine account setup automatically
            </p>
          </div>
          <div class="flex shrink-0 items-center gap-3">
            <div class="min-w-16 text-right text-sm font-medium {autoSignEnabled ? 'text-surface-900' : 'text-surface-500'}">
              {loadingAutoSign ? 'Loading' : savingAutoSign ? 'Saving' : !autoSignKnown ? 'Unavailable' : autoSignEnabled ? 'Enabled' : 'Disabled'}
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={autoSignKnown && autoSignEnabled}
              aria-label="Toggle Auto-Sign"
              onclick={() => setAutoSignPreference(!autoSignEnabled)}
              disabled={!autoSignKnown || loadingAutoSign || savingAutoSign}
              class="relative h-7 w-12 shrink-0 rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-60 {autoSignKnown && autoSignEnabled ? 'bg-surface-900' : 'bg-surface-300'}"
            >
              <span
                class="absolute left-1 top-1 h-5 w-5 rounded-full bg-white shadow-sm transition-transform {autoSignKnown && autoSignEnabled ? 'translate-x-5' : 'translate-x-0'}"
              ></span>
            </button>
            {#if !loadingAutoSign && !autoSignKnown}
              <button type="button" class="text-sm underline" onclick={loadAutoSignPreference}>Try again</button>
            {/if}
          </div>
        </div>
      </Card>

      <Card id="tinycloud-signing">
        <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div class="max-w-xl">
            <h2 class="text-xl font-semibold text-surface-900">TinyCloud signing</h2>
            <p class="text-sm text-surface-500 mt-1">
              Stops connected apps from requesting new TinyCloud signatures. This does not revoke delegations already issued to an app.
            </p>
          </div>
          <div class="flex shrink-0 items-center gap-3">
            <div class="min-w-16 text-right text-sm font-medium {tinyCloudManageKeyEnabled ? 'text-surface-900' : 'text-surface-500'}" aria-live="polite">
              {loadingTinyCloudManageKey ? 'Loading' : savingTinyCloudManageKey ? 'Saving' : tinyCloudManageKeyMode === 'APP_MANAGED' ? 'App managed' : tinyCloudManageKeyMode === 'USER_CONTROLLED_SHARED' ? 'Shared' : 'Exclusive'}
            </div>
            {#if tinyCloudManageKeyMode === 'APP_MANAGED'}
              <button
                type="button"
                onclick={() => requestTinyCloudManageKeyModeChange('USER_CONTROLLED_SHARED')}
                disabled={loadingTinyCloudManageKey || savingTinyCloudManageKey}
                class="rounded-lg border border-surface-300 bg-white px-3 py-1.5 text-sm font-medium text-surface-700 transition-colors hover:border-surface-400 disabled:cursor-not-allowed disabled:opacity-60"
              >Take shared control</button>
            {/if}
            <button
              type="button"
              onclick={() => requestTinyCloudManageKeyModeChange(tinyCloudManageKeyMode === 'USER_CONTROLLED_EXCLUSIVE' ? 'USER_CONTROLLED_SHARED' : 'USER_CONTROLLED_EXCLUSIVE')}
              disabled={loadingTinyCloudManageKey || savingTinyCloudManageKey}
              class="rounded-lg border border-surface-300 bg-white px-3 py-1.5 text-sm font-medium text-surface-700 transition-colors hover:border-surface-400 disabled:cursor-not-allowed disabled:opacity-60"
            >{tinyCloudManageKeyMode === 'USER_CONTROLLED_EXCLUSIVE' ? 'Return to shared control' : 'Block all apps'}</button>
          </div>
        </div>
        {#if tinyCloudManageKeyError}
          <div class="mt-4 rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-600" role="alert">
            {tinyCloudManageKeyError}
          </div>
        {/if}
      </Card>

      <Card>
        <div class="mb-4">
          <h2 class="text-xl font-semibold text-surface-900">TinyCloud signing activity</h2>
          <p class="mt-1 text-sm text-surface-500">Recent allow and block decisions. Stopping an app does not revoke delegations it already received.</p>
        </div>
        {#if tinyCloudActivity.length === 0}
          <p class="text-sm text-surface-500">No TinyCloud signing requests yet.</p>
        {:else}
          <div class="flex flex-col gap-2">
            {#each tinyCloudActivity as event}
              <div class="flex items-center justify-between gap-4 rounded-lg bg-surface-50 px-3 py-2 text-sm">
                <span class="truncate text-surface-700">{event.clientName} {event.allowed ? 'was allowed' : 'was blocked'}: {event.reason}</span>
                <time class="shrink-0 text-surface-500" datetime={event.createdAt}>{formatDate(event.createdAt)}</time>
              </div>
            {/each}
          </div>
        {/if}
      </Card>

      <Card>
        <div class="mb-6">
          <h2 class="text-xl font-semibold text-surface-900">Archived Keys</h2>
          <p class="text-sm text-surface-500 mt-1">
            Archived keys are hidden during sign-in. Restore a key to make it available again.
          </p>
        </div>

        {#if loadingArchivedKeys}
          <div class="py-12 text-center text-surface-400">
            <p>Loading archived keys...</p>
          </div>
        {:else if archivedKeys.length === 0}
          <div class="py-12 text-center text-surface-400">
            <p>No archived keys.</p>
          </div>
        {:else}
          <div class="flex flex-col gap-3">
            {#each archivedKeys as key}
              <div class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-surface-200 bg-surface-50 p-4">
                <div class="min-w-0 flex-1">
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="font-semibold text-surface-900">
                      {key.label || `Key ${key.keyIndex}`}
                    </span>
                    <span class="rounded-full bg-white px-2 py-0.5 text-xs font-medium text-surface-500">
                      Archived
                    </span>
                  </div>
                  <div class="mt-1.5 flex flex-wrap items-center gap-2 text-sm">
                    <code class="font-mono text-surface-500">{formatAddress(key.address)}</code>
                    {#if key.archivedAt}
                      <span class="text-surface-400">Archived {formatDate(key.archivedAt)}</span>
                    {/if}
                  </div>
                </div>
                <div class="flex flex-wrap items-center gap-2">
                  <Button variant="secondary" size="sm" href="/dashboard/keys/{key.id}">
                    View
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onclick={() => restoreKey(key)}
                    disabled={restoringKeyId === key.id}
                  >
                    {restoringKeyId === key.id ? 'Restoring...' : 'Restore'}
                  </Button>
                </div>
              </div>
            {/each}
          </div>
        {/if}
      </Card>
    </div>
  </details>

  {#if passkeyStepUp}
    <PasskeyStepUpDialog
      purpose={passkeyStepUp.purpose}
      methods={passkeyStepUp.methods}
      onverified={() => { const { retry } = passkeyStepUp!; passkeyStepUp = null; void retry(); }}
      oncancel={() => { passkeyStepUp = null; }}
    />
  {/if}

  {#if tinyCloudConfirmation}
    <div class="fixed inset-0 z-50 flex items-center justify-center bg-surface-900/40 p-4" role="presentation">
      <div bind:this={tinyCloudConfirmationDialog} tabindex="-1" class="w-full max-w-md rounded-2xl bg-white p-6 shadow-xl" role="dialog" aria-modal="true" aria-labelledby="tinycloud-confirmation-title" aria-describedby="tinycloud-confirmation-description">
        <h2 id="tinycloud-confirmation-title" class="text-xl font-semibold text-surface-900">
          {tinyCloudConfirmation.mode === 'USER_CONTROLLED_SHARED'
            ? tinyCloudManageKeyMode === 'USER_CONTROLLED_EXCLUSIVE'
              ? 'Return to shared TinyCloud signing'
              : 'Take shared control of TinyCloud signing'
            : tinyCloudConfirmation.mode === 'USER_CONTROLLED_EXCLUSIVE'
              ? 'Block every connected app'
              : 'Return to shared TinyCloud signing'}
        </h2>
        <p id="tinycloud-confirmation-description" class="mt-3 text-sm leading-6 text-surface-600">
          {#if tinyCloudManageKeyMode === 'APP_MANAGED'}
            Taking control is permanent: you cannot return this signing key to app-managed mode. Connected apps will need your explicit approval before they can request new signatures.
          {:else if tinyCloudConfirmation.mode === 'USER_CONTROLLED_EXCLUSIVE'}
            This immediately blocks every connected app from requesting new TinyCloud signatures. It does not revoke delegations already issued to an app.
          {:else}
            This returns to shared control, but does not re-enable any app. Allow each app explicitly when you are ready.
          {/if}
        </p>
        <label class="mt-5 block text-sm font-medium text-surface-800" for="tinycloud-confirmation-input">Type TAKE CONTROL to confirm</label>
        <input
          bind:this={tinyCloudConfirmationInput}
          id="tinycloud-confirmation-input"
          bind:value={tinyCloudConfirmationText}
          autocomplete="off"
          spellcheck={false}
          class="flex h-10 w-full rounded-xl border border-surface-200 bg-white px-3 py-2 text-sm text-surface-900 placeholder:text-surface-400 focus-visible:outline-none focus-visible:border-primary-500 focus-visible:ring-2 focus-visible:ring-primary-200"
        />
        <p class="mt-2 text-xs text-surface-500">{tinyCloudDisconnectCopy.sessionNote}</p>
        {#if tinyCloudConfirmationNotice}
          <p class="mt-3 text-sm text-surface-700" role="status">{tinyCloudConfirmationNotice}</p>
        {/if}
        {#if tinyCloudConfirmationError}
          <p class="mt-3 text-sm text-red-600" role="alert">{tinyCloudConfirmationError}</p>
        {/if}
        <div class="mt-6 flex justify-end gap-3">
          <Button variant="secondary" onclick={dismissTinyCloudConfirmation}>Cancel</Button>
          <Button data-testid="tinycloud-confirm-change" onclick={confirmTinyCloudChange} disabled={tinyCloudConfirmationText !== 'TAKE CONTROL' || confirmingTinyCloud}>
            Confirm change
          </Button>
        </div>
      </div>
    </div>
  {/if}

  <BiometricsSettingsEntry />
  <DeleteAccountEntry />
</div>
