// Browser side of the biometric consent link: API calls, the in-memory 16 kHz WAV encoder for the enrollment
// sample, buffer zeroing, and callback handling.
//
// Enrollment audio lives only in memory (Float32Array / Int16 / Uint8Array buffers) for as long as it takes to
// encode and post it, and every buffer is zeroed in `finally` once the server answers. Nothing here touches
// localStorage, sessionStorage, IndexedDB or the Cache API.
// Details: TC-4610

import type { ApprovalPasskeyAssertion, ApprovalPasskeyNeed } from './approval-passkey';

const API_URL = import.meta.env?.VITE_API_URL || '';

export const ENROLLMENT_SAMPLE_RATE = 16_000;
export const ENROLLMENT_MIN_SECONDS = 10;
export const ENROLLMENT_MAX_SECONDS = 15;
export const MAX_DISPLAY_NAME = 100;
export const POLICY_URL = 'https://tinycloud.xyz/biometrics';

/** Read aloud during enrollment: about 12 seconds of ordinary speech. */
export const ENROLLMENT_PASSPHRASE =
  'My voice is my own, and I choose when it is used. Today I am setting up voice recognition so the people ' +
  'I meet with can label what I say. I can change my mind at any time in my OpenKey settings.';

/** Largest audio file the guest may pick for enrollment (it is decoded in memory and never kept). */
export const ENROLLMENT_MAX_FILE_BYTES = 25 * 1024 * 1024;

export type ConsentLinkPurpose = 'voiceprint_peer_match' | 'voiceprint_app_match';
export type ConsentLinkSurface = 'attested_tee' | 'on_device';

export type ConsentLinkInvite = {
  linkId: string;
  requesterDid: string;
  requesterName: string;
  requesterLegalEntity: string;
  purpose: ConsentLinkPurpose;
  processingSurface: ConsentLinkSurface;
  scopePreset: 'this_meeting' | 'recurring_calls' | 'annual_max' | 'custom';
  durationSeconds: number;
  meetingId: string | null;
  groupName: string | null;
  hasCallback: boolean;
  status: 'pending' | 'approved' | 'declined';
  expiresAt: string;
  /** Always false: the requester name and legal entity are what the requester typed; OpenKey has not checked them. */
  requesterVerified: false;
  /** Registered name of the OpenKey OAuth app that created the link, when one did. */
  appName: string | null;
  /** Origins the app proved by registering them as redirect URIs; empty when a signed-in OpenKey session created the link. */
  appOrigins: string[];
  /** Host the guest returns to after answering. */
  callbackHost: string | null;
};

export type EnrolledMetadata = {
  modelId: string;
  modelVersion?: string;
  channelType: string;
  processingSurface: ConsentLinkSurface;
  enrolledSpeechSecs: number;
  consentRecordId: string;
  enrolledAt?: string;
};

export type ConsentLinkView = {
  invite: ConsentLinkInvite;
  signedIn: boolean;
  hasActiveRelease?: boolean;
  hasEnrolledVoiceprint?: boolean;
  enrolledMetadata?: EnrolledMetadata;
  /** Whether OpenKey can turn a clip into a voiceprint itself (absent counts as true). */
  enrollment?: { serverExtraction: boolean };
};

const nonEmptyString = (value: unknown): string | null =>
  typeof value === 'string' && value.trim() ? value.trim() : null;

/** An exact web origin (`https://app.example`, no path), or null. */
function exactOrigin(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    return url.origin === value ? value : null;
  } catch {
    return null;
  }
}

/** Fills the newer invite fields for an older API answer: never verified, no app, no origins, no callback host. */
export function normalizeInvite(raw: ConsentLinkInvite): ConsentLinkInvite {
  const value = raw as Partial<ConsentLinkInvite> & Record<string, unknown>;
  const origins = Array.isArray(value.appOrigins) ? value.appOrigins.map(exactOrigin).filter((o): o is string => o !== null) : [];
  return {
    ...raw,
    requesterVerified: false,
    appName: nonEmptyString(value.appName),
    appOrigins: [...new Set(origins)],
    callbackHost: nonEmptyString(value.callbackHost),
  };
}

export function normalizeView(raw: ConsentLinkView): ConsentLinkView {
  return { ...raw, invite: normalizeInvite(raw.invite) };
}

/** OpenKey makes the voiceprint from a clip unless the API says it cannot. */
export function serverExtractionEnabled(view: Pick<ConsentLinkView, 'enrollment'> | null | undefined): boolean {
  return view?.enrollment?.serverExtraction !== false;
}

export type BiometricCopy = { enabled: boolean; policyVersion: string; copySha256: string; policyUrl: string; text: string };

export type BiometricConsentLinkCallback = {
  delegationCid: string;
  delegation: string;
  ownerDid: string;
  optionalDisplayName: string | null;
  purpose: ConsentLinkPurpose;
  expiresAt: string;
  biometricOnly: true;
  linkId: string;
};

export const CALLBACK_FIELDS = [
  'delegationCid', 'delegation', 'ownerDid', 'optionalDisplayName', 'purpose', 'expiresAt', 'biometricOnly', 'linkId',
] as const;

export class ConsentLinkApiError extends Error {
  constructor(readonly status: number, readonly code: string, readonly body: Record<string, unknown>) {
    super(code);
    this.name = 'ConsentLinkApiError';
  }
}

type Fetcher = typeof fetch;

async function call<T>(path: string, init: RequestInit = {}, fetcher: Fetcher = fetch): Promise<T> {
  const response = await fetcher(`${API_URL}${path}`, {
    ...init,
    credentials: 'include',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json', ...(init.headers as Record<string, string> | undefined) },
  });
  const body = await response.json().catch(() => ({})) as Record<string, unknown>;
  if (!response.ok) {
    const code = typeof body.code === 'string' ? body.code : typeof body.error === 'string' ? body.error : `http_${response.status}`;
    throw new ConsentLinkApiError(response.status, code, body);
  }
  return body as T;
}

const linkPath = (linkId: string) => `/api/biometrics/consent-links/${encodeURIComponent(linkId)}`;

export type StorageOption = { host: string; hostname: string; tinycloud: boolean };
/** `choose`: the owner has a node besides TinyCloud's. `fixed`: a template is stored; `hosts` holds its node alone. */
export type StorageChoices = { defaultHost: string | null; hosts: StorageOption[]; choose: boolean; fixed: boolean };

/** The host to preselect: TinyCloud's node when the owner chooses, nothing (the server's default) otherwise. */
export function initialStorageHost(choices: StorageChoices | null | undefined): string | null {
  if (!choices?.choose || choices.fixed) return null;
  return choices.hosts.find((option) => option.tinycloud)?.host ?? choices.defaultHost;
}

/** Adds `storageHost` to an enrollment body only when one was chosen. */
function withStorageHost(body: Record<string, unknown>, storageHost: string | null | undefined): string {
  return JSON.stringify(storageHost ? { ...body, storageHost } : body);
}

export const consentLinkApi = {
  read: async (linkId: string, fetcher?: Fetcher) => normalizeView(await call<ConsentLinkView>(linkPath(linkId), {}, fetcher)),
  copy: (fetcher?: Fetcher) => call<BiometricCopy>('/api/biometrics/copy', {}, fetcher),
  release: (input: { copy: BiometricCopy; invite: ConsentLinkInvite }, fetcher?: Fetcher) => call<{ record: { id: string } }>(
    '/api/biometrics/release',
    {
      method: 'POST',
      body: JSON.stringify({
        ageVerified18Plus: true,
        policyVersion: input.copy.policyVersion,
        copySha256: input.copy.copySha256,
        signatureMethod: 'openkey_esign_checkbox',
        purpose: input.invite.purpose,
        processingSurface: input.invite.processingSurface,
        requesterDid: input.invite.requesterDid,
        requesterName: input.invite.requesterName,
        requesterLegalEntity: input.invite.requesterLegalEntity,
      }),
    },
    fetcher,
  ),
  /** Whether Approve needs the passkey, with its challenge when it does. */
  passkey: (linkId: string, fetcher?: Fetcher) =>
    call<ApprovalPasskeyNeed>(`${linkPath(linkId)}/passkey`, { method: 'POST', body: '{}' }, fetcher),
  approve: (
    linkId: string,
    input: { expiresInSeconds: number; optionalDisplayName: string | null; passkeyAssertion?: ApprovalPasskeyAssertion },
    fetcher?: Fetcher,
  ) =>
    call<{ callback: BiometricConsentLinkCallback; redirectUrl: string | null }>(`${linkPath(linkId)}/approve`, {
      method: 'POST',
      body: JSON.stringify({ consentConfirmed: true, ageAndExplicitConfirmed: true, ...input }),
    }, fetcher),
  /** Where the template is (or would be) stored, and whether the owner picks it. */
  storage: (linkId: string, fetcher?: Fetcher) => call<StorageChoices>(`${linkPath(linkId)}/storage`, {}, fetcher),
  decline: (linkId: string, fetcher?: Fetcher) =>
    call<{ declined: true; redirectUrl: string | null }>(`${linkPath(linkId)}/decline`, { method: 'POST', body: '{}' }, fetcher),
};

// ---------------------------------------------------------------------------------------------------------------
// Audio: encoding and zeroing
// ---------------------------------------------------------------------------------------------------------------

type AudioBuffer = Float32Array | Int16Array | Uint8Array;

/** Overwrites every sample/byte with zero. Safe on null and detached buffers. */
export function zeroAudioBuffer(buffer: AudioBuffer | null | undefined): void {
  if (!buffer) return;
  try {
    buffer.fill(0);
  } catch {
    // A detached buffer holds nothing to clear.
  }
}

/** Resamples PCM to 16 kHz (box-averaged anti-aliasing when downsampling, linear when upsampling). */
export function resampleTo16k(input: Float32Array, inputRate: number): Float32Array {
  if (inputRate === ENROLLMENT_SAMPLE_RATE) return input;
  const ratio = inputRate / ENROLLMENT_SAMPLE_RATE;
  const length = Math.floor(input.length / ratio);
  const out = new Float32Array(length);
  if (ratio > 1) {
    for (let i = 0; i < length; i++) {
      const start = Math.floor(i * ratio);
      const end = Math.min(input.length, Math.max(start + 1, Math.floor((i + 1) * ratio)));
      let sum = 0;
      for (let j = start; j < end; j++) sum += input[j] ?? 0;
      out[i] = sum / (end - start);
    }
    return out;
  }
  for (let i = 0; i < length; i++) {
    const position = i * ratio;
    const index = Math.floor(position);
    const fraction = position - index;
    const a = input[index] ?? 0;
    const b = input[index + 1] ?? a;
    out[i] = a + (b - a) * fraction;
  }
  return out;
}

/** 16 kHz mono 16-bit PCM WAV of `samples` (already at 16 kHz). The caller zeroes the result. */
export function encodeWav16k(samples: Float32Array): Uint8Array {
  const bytes = new Uint8Array(44 + samples.length * 2);
  const view = new DataView(bytes.buffer);
  const ascii = (offset: number, text: string) => { for (let i = 0; i < text.length; i++) bytes[offset + i] = text.charCodeAt(i); };
  ascii(0, 'RIFF'); view.setUint32(4, 36 + samples.length * 2, true); ascii(8, 'WAVE');
  ascii(12, 'fmt '); view.setUint32(16, 16, true); view.setUint16(20, 1, true); view.setUint16(22, 1, true);
  view.setUint32(24, ENROLLMENT_SAMPLE_RATE, true); view.setUint32(28, ENROLLMENT_SAMPLE_RATE * 2, true);
  view.setUint16(32, 2, true); view.setUint16(34, 16, true);
  ascii(36, 'data'); view.setUint32(40, samples.length * 2, true);
  for (let i = 0; i < samples.length; i++) {
    const s = Math.max(-1, Math.min(1, samples[i]!));
    view.setInt16(44 + i * 2, s < 0 ? s * 0x8000 : s * 0x7fff, true);
  }
  return bytes;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

/** Joins recorded chunks into one buffer and zeroes the chunks. */
export function concatAndZero(chunks: Float32Array[]): Float32Array {
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const out = new Float32Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
    zeroAudioBuffer(chunk);
  }
  chunks.length = 0;
  return out;
}

export type EnrollResult = {
  enrolled: true;
  metadata: { modelId: string; processingSurface: ConsentLinkSurface; channelType: string; enrolledSpeechSecs: number; consentRecordId: string };
};

/**
 * Encodes the recorded samples as a 16 kHz WAV, posts it to `/enroll`, and zeroes the samples, the resampled
 * copy and the WAV bytes in `finally`, whatever the answer.
 */
export async function submitEnrollmentClip(
  linkId: string,
  samples: Float32Array,
  sampleRate: number,
  fetcher: Fetcher = fetch,
  storageHost: string | null = null,
): Promise<EnrollResult> {
  let resampled: Float32Array | null = null;
  let wav: Uint8Array | null = null;
  try {
    resampled = resampleTo16k(samples, sampleRate);
    wav = encodeWav16k(resampled);
    const body = withStorageHost({
      clip: { encoding: 'wav', sample_rate: ENROLLMENT_SAMPLE_RATE, channel_type: 'close_talk', audio_b64: bytesToBase64(wav) },
    }, storageHost);
    return await call<EnrollResult>(`${linkPath(linkId)}/enroll`, { method: 'POST', body }, fetcher);
  } finally {
    zeroAudioBuffer(wav);
    zeroAudioBuffer(resampled);
    zeroAudioBuffer(samples);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Client-computed voiceprint hand-off (the app that sent the link computes the template in its own page)
// ---------------------------------------------------------------------------------------------------------------
//
// Protocol, all with an exact targetOrigin taken from `invite.appOrigins` (never '*'):
//   OpenKey -> opener   { type: 'openkey:biometrics:ready', linkId }      once per app origin, on entering enrollment
//   opener  -> OpenKey  { type: 'openkey:biometrics:template', linkId, template }
//   OpenKey -> opener   { type: 'openkey:biometrics:enrolled', linkId }   to the sender's origin, after /enroll succeeds

export const HANDOFF_READY = 'openkey:biometrics:ready';
export const HANDOFF_TEMPLATE = 'openkey:biometrics:template';
export const HANDOFF_ENROLLED = 'openkey:biometrics:enrolled';

export const TEMPLATE_FIELDS = [
  'schema', 'embedding_fp32_b64', 'dim', 'model_id', 'model_version', 'channel_type', 'enrolled_speech_secs', 'calibration_version',
] as const;

export type ClientTemplate = Partial<Record<(typeof TEMPLATE_FIELDS)[number], unknown>>;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** Only the template fields; null when the value is not a plain object or carries no embedding string. */
export function sanitizeTemplate(value: unknown): ClientTemplate | null {
  if (!isPlainObject(value)) return null;
  const out: ClientTemplate = {};
  for (const field of TEMPLATE_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(value, field)) out[field] = value[field];
  }
  if (typeof out.embedding_fp32_b64 !== 'string' || !out.embedding_fp32_b64) return null;
  return out;
}

export type HandoffMessage = { source: unknown; origin: string; data: unknown };
export type HandoffContext = { opener: unknown; appOrigins: readonly string[]; linkId: string };

/**
 * The template from a `message` event, or null unless all hold: it came from our opener window, from one of the
 * app's proven origins, typed `openkey:biometrics:template`, for this link, with a plain-object template.
 */
export function acceptTemplateMessage(event: HandoffMessage, context: HandoffContext): ClientTemplate | null {
  if (!context.opener || event.source !== context.opener) return null;
  if (!context.appOrigins.includes(event.origin)) return null;
  const data = event.data;
  if (!isPlainObject(data)) return null;
  if (data.type !== HANDOFF_TEMPLATE || data.linkId !== context.linkId) return null;
  return sanitizeTemplate(data.template);
}

/** Can this page take a template from the app that opened it? */
export function handoffAvailable(opener: unknown, appOrigins: readonly string[] | null | undefined): boolean {
  return Boolean(opener) && Array.isArray(appOrigins) && appOrigins.length > 0;
}

type PostTarget = { postMessage(message: unknown, targetOrigin: string): void };

/** Tells the opener this page is ready for a template: one message per app origin, each with that exact origin. */
export function postHandoffReady(opener: PostTarget, appOrigins: readonly string[], linkId: string): void {
  for (const origin of appOrigins) {
    if (origin === '*' || !exactOrigin(origin)) continue;
    try {
      opener.postMessage({ type: HANDOFF_READY, linkId }, origin);
    } catch {
      // The opener navigated away or closed: nothing to tell.
    }
  }
}

export function postHandoffEnrolled(opener: PostTarget, origin: string, linkId: string): void {
  if (origin === '*' || !exactOrigin(origin)) return;
  try {
    opener.postMessage({ type: HANDOFF_ENROLLED, linkId }, origin);
  } catch {
    // The opener closed after sending the template; the enrollment stands either way.
  }
}

/** Posts a client-computed template (only the template fields) to `/enroll`. */
export function submitEnrollmentTemplate(
  linkId: string,
  template: ClientTemplate,
  fetcher: Fetcher = fetch,
  storageHost: string | null = null,
): Promise<EnrollResult> {
  const clean = sanitizeTemplate(template);
  if (!clean) return Promise.reject(new ConsentLinkApiError(400, 'invalid_template', {}));
  return call<EnrollResult>(`${linkPath(linkId)}/enroll`, { method: 'POST', body: withStorageHost({ template: clean }, storageHost) }, fetcher);
}

/** Host of an origin for display (`app.example`), or the origin itself when it does not parse. */
export function originHost(origin: string): string {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Recorder (WebAudio, in memory only)
// ---------------------------------------------------------------------------------------------------------------

export type Recorder = {
  sampleRate: number;
  /** Stops capture and returns the joined samples; the internal chunks are zeroed. */
  stop(): Float32Array;
  /** Stops capture and zeroes everything without returning it. */
  discard(): void;
};

export async function startRecorder(): Promise<Recorder> {
  // Disable WebRTC AEC/NS/AGC so speaker-embedding formants are preserved (PTX normalizes quiet-mic gain server-side).
  const stream = await navigator.mediaDevices.getUserMedia({
    audio: { channelCount: 1, echoCancellation: false, noiseSuppression: false, autoGainControl: false },
  });
  const AudioContextClass = window.AudioContext ?? (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
  let context: AudioContext;
  try {
    context = new AudioContextClass({ sampleRate: ENROLLMENT_SAMPLE_RATE });
  } catch {
    context = new AudioContextClass();
  }
  const source = context.createMediaStreamSource(stream);
  // ScriptProcessor keeps the capture on the main thread with no module to load; samples stay in this closure.
  const processor = context.createScriptProcessor(4096, 1, 1);
  const mute = context.createGain();
  mute.gain.value = 0;
  const chunks: Float32Array[] = [];
  processor.onaudioprocess = (event) => {
    chunks.push(new Float32Array(event.inputBuffer.getChannelData(0)));
  };
  source.connect(processor);
  processor.connect(mute);
  mute.connect(context.destination);
  const close = () => {
    processor.onaudioprocess = null;
    try { source.disconnect(); processor.disconnect(); mute.disconnect(); } catch { /* already disconnected */ }
    for (const track of stream.getTracks()) track.stop();
    void context.close().catch(() => undefined);
  };
  return {
    sampleRate: context.sampleRate,
    stop() {
      close();
      return concatAndZero(chunks);
    },
    discard() {
      close();
      for (const chunk of chunks) zeroAudioBuffer(chunk);
      chunks.length = 0;
    },
  };
}

export type DecodedClip = { samples: Float32Array; sampleRate: number; seconds: number };

/**
 * Decodes an uploaded audio file in memory into mono samples, keeping at most ENROLLMENT_MAX_SECONDS of it.
 * Throws when the file is too large, cannot be decoded, or holds less than ENROLLMENT_MIN_SECONDS of audio.
 * The file bytes and the decoded copies are zeroed before returning; the caller zeroes the returned samples.
 */
export async function decodeEnrollmentFile(file: Blob): Promise<DecodedClip> {
  if (file.size > ENROLLMENT_MAX_FILE_BYTES) throw new Error('That file is too large. Pick a clip under 25 MB.');
  const bytes = new Uint8Array(await file.arrayBuffer());
  const AudioContextClass = window.AudioContext ?? (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
  const context = new AudioContextClass();
  try {
    // decodeAudioData takes (and detaches) its own copy, so the original bytes can be zeroed afterwards.
    const decoded = await context.decodeAudioData(bytes.slice().buffer).catch(() => {
      throw new Error('We could not read that file. Try a WAV, MP3 or M4A recording.');
    });
    const seconds = decoded.duration;
    if (seconds < ENROLLMENT_MIN_SECONDS) {
      throw new Error(`That recording is too short. Use at least ${ENROLLMENT_MIN_SECONDS} seconds of speech.`);
    }
    const length = Math.min(decoded.length, Math.floor(ENROLLMENT_MAX_SECONDS * decoded.sampleRate));
    const samples = new Float32Array(length);
    for (let channel = 0; channel < decoded.numberOfChannels; channel++) {
      const data = decoded.getChannelData(channel);
      for (let i = 0; i < length; i++) samples[i] = (samples[i] ?? 0) + (data[i] ?? 0) / decoded.numberOfChannels;
      zeroAudioBuffer(data);
    }
    return { samples, sampleRate: decoded.sampleRate, seconds: Math.min(seconds, ENROLLMENT_MAX_SECONDS) };
  } finally {
    zeroAudioBuffer(bytes);
    void context.close().catch(() => undefined);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Durations, labels and the callback
// ---------------------------------------------------------------------------------------------------------------

const DAY = 86_400;
export const DURATION_PRESETS = [
  { seconds: DAY, label: '24 hours' },
  { seconds: 90 * DAY, label: '90 days' },
  { seconds: 365 * DAY, label: '1 year (maximum)' },
] as const;

/** The duration choices for an invite: presets up to the invite's own duration, plus that duration when custom. */
export function durationChoices(inviteSeconds: number): Array<{ seconds: number; label: string }> {
  const cap = Math.min(inviteSeconds, 365 * DAY);
  const choices: Array<{ seconds: number; label: string }> = DURATION_PRESETS.filter((preset) => preset.seconds <= cap)
    .map((preset) => ({ ...preset }));
  if (!choices.some((choice) => choice.seconds === cap)) choices.push({ seconds: cap, label: durationLabel(cap) });
  return choices.sort((a, b) => a.seconds - b.seconds);
}

export function durationLabel(seconds: number): string {
  if (seconds % DAY === 0) {
    const days = seconds / DAY;
    return days === 1 ? '24 hours' : `${days} days`;
  }
  if (seconds % 3600 === 0) return seconds === 3600 ? '1 hour' : `${seconds / 3600} hours`;
  return `${Math.ceil(seconds / 60)} minutes`;
}

export function purposeLabel(purpose: ConsentLinkPurpose): string {
  return purpose === 'voiceprint_peer_match'
    ? 'Label your voice in meetings you share with this requester (match only)'
    : 'Let this app check whether a speaker is you (match only)';
}

export function surfaceLabel(surface: ConsentLinkSurface): string {
  return surface === 'attested_tee' ? 'Processed in an attested secure enclave' : 'Processed on your device';
}

/** `00:07 / 00:15` */
export function formatClock(seconds: number, max = ENROLLMENT_MAX_SECONDS): string {
  const two = (n: number) => String(Math.max(0, Math.floor(n))).padStart(2, '0');
  return `00:${two(seconds)} / 00:${two(max)}`;
}

/** Trims and bounds the display name; null when empty. Throws when too long. */
export function normalizeDisplayName(value: string): string | null {
  const trimmed = value.trim();
  if (trimmed.length > MAX_DISPLAY_NAME) throw new Error(`Display name must be at most ${MAX_DISPLAY_NAME} characters`);
  return trimmed || null;
}

/** Only the callback fields, in order: anything else the server might have added is dropped. */
export function sanitizeCallback(value: unknown): BiometricConsentLinkCallback {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('callback is not an object');
  const source = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const field of CALLBACK_FIELDS) out[field] = source[field];
  if (out.biometricOnly !== true) throw new Error('callback is not biometric-only');
  if (typeof out.delegationCid !== 'string' || typeof out.ownerDid !== 'string') throw new Error('callback is incomplete');
  if (out.optionalDisplayName === undefined) out.optionalDisplayName = null;
  return out as BiometricConsentLinkCallback;
}

/** The requester redirect, only when it is an https URL (or a loopback URL in development). */
export function safeRedirectUrl(value: string | null | undefined, allowLoopback = false): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    if (url.protocol === 'https:') return url.toString();
    if (allowLoopback && url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) return url.toString();
    return null;
  } catch {
    return null;
  }
}

/** Plain words for an API refusal. */
export function consentLinkErrorMessage(error: unknown): string {
  const code = error instanceof ConsentLinkApiError ? error.code : '';
  switch (code) {
    case 'biometrics_disabled': return 'Voice recognition is not available right now.';
    case 'not_found': return 'This link does not exist. Ask the requester for a new one.';
    case 'consent_link_expired': return 'This link has expired. Ask the requester for a new one.';
    case 'consent_link_already_answered': return 'This link has already been answered.';
    case 'biometric_release_required': return 'Please agree to the biometric release first.';
    case 'enrollment_required': return 'Please record or upload your voice sample first.';
    case 'terms_required': return 'Please accept the OpenKey Terms in your account first, then come back to this link.';
    case 'voiceprint_extract_unavailable':
    case 'template_storage_unavailable': return 'Voice enrollment is not available right now. Nothing was kept. Please try again later.';
    case 'voiceprint_extract_failed': return 'We could not read that sample. Nothing was kept. Please try again with a clearer recording.';
    case 'managed_key_required': return 'Your account needs an OpenKey key first. Finish setting up your account, then open this link again.';
    case 'biometric_expiry_exceeds_limit': return 'That duration is longer than this request allows.';
    case 'storage_host_not_offered': return 'That storage choice is not available. Pick one of the options shown.';
    case 'storage_host_fixed': return 'Your voiceprint is already stored on another node. Withdraw it first to move it.';
    case 'invalid_template': return 'That voice sample could not be used. Nothing was kept. Please try again.';
    case 'passkey_approval_required': return 'This approval needs your passkey. Tap Allow Biometric Access to try again.';
    case 'passkey_approval_invalid':
    case 'passkey_not_step_up_capable': return "Your passkey didn't confirm this. Tap Allow Biometric Access to try again.";
    case 'user_exclusive': return 'Your OpenKey key is in exclusive mode, so OpenKey cannot sign this for you. Change it in Settings to continue.';
    default: return error instanceof Error && error.message && !/^[a-z_]+$/.test(error.message)
      ? error.message
      : 'Something went wrong. Please try again.';
  }
}
