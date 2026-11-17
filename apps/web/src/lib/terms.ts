// MOCKUP constants for the required Terms screen. In the real build these come
// from the API (`GET /api/account/terms`), never from the web bundle.

export const TERMS_URL = 'https://tinycloud.xyz/terms';
export const PRIVACY_URL = 'https://tinycloud.xyz/privacy';

export interface TermsRelease {
  /** Id of the terms document the user is being asked to accept. */
  id: string;
  /** Human date the terms take effect. */
  effective: string;
  /** True when the Privacy Policy changed in the same release (title then names both). */
  privacyChanged?: boolean;
  /** One plain line on what changed. Shown only when a user is re-accepting. */
  whatChanged?: string;
}

export const MOCK_TERMS: TermsRelease = {
  id: '2026-12-01',
  effective: 'Dec 1, 2026',
  whatChanged: 'We added rules for the Exo meeting notetaker.',
};
