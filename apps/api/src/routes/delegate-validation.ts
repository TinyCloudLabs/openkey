export type DelegateErrorCode =
  | 'invalid_permissions'
  | 'invalid_expiry'
  | 'expiry_exceeds_link'
  | 'delegation_prepare_failed'
  | 'invalid_preset'
  | 'invalid_preset_request';

export interface DelegateErrorDetail {
  path: string;
  message: string;
  value?: string;
  expected?: string;
  expectedPrefix?: string;
  suggestion?: string;
}

export interface DelegateErrorResponse {
  error: string;
  code: DelegateErrorCode;
  message: string;
  details?: DelegateErrorDetail[];
  /**
   * Wallet address that owns the requested space, as written in the request.
   * Present only when a requested space belongs to a different wallet than the
   * signing key.
   */
  requestedSpaceOwner?: string;
}

export class DelegateRequestError extends Error {
  constructor(
    public code: DelegateErrorCode,
    message: string,
    public details?: DelegateErrorDetail[],
    public requestedSpaceOwner?: string,
  ) {
    super(message);
    this.name = 'DelegateRequestError';
  }
}

export function delegateErrorResponse(
  err: unknown,
  fallbackMessage: string,
  fallbackCode: DelegateErrorCode,
): DelegateErrorResponse {
  const message = err instanceof Error ? err.message : fallbackMessage;
  const response: DelegateErrorResponse = {
    error: message,
    code: err instanceof DelegateRequestError ? err.code : fallbackCode,
    message,
  };

  if (err instanceof DelegateRequestError && err.details?.length) {
    response.details = err.details;
  }
  if (err instanceof DelegateRequestError && err.requestedSpaceOwner) {
    response.requestedSpaceOwner = err.requestedSpaceOwner;
  }

  return response;
}

export function shortServiceName(service: string): string {
  return service.startsWith('tinycloud.')
    ? service.slice('tinycloud.'.length)
    : service;
}

export function normalizeDelegateReason(reason: unknown): string | undefined {
  if (typeof reason !== 'string') return undefined;

  const normalized = reason.replace(/\s+/g, ' ').trim();
  if (!normalized) return undefined;

  return normalized.slice(0, 500);
}
