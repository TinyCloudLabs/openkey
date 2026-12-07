import type { CapabilityGrant, CapabilityReviewModel } from '@openkey/capability-review';
import { reviewActionId, selectedServerActionIds } from './delegate-review-selection';
import { validatePreviewSelection } from './preview-review';

// The two translations every signing page (popup and embedded) makes between
// its review selection and the server's action ids. Both pages call these, so
// the spelling of a request and the reading of its preview stay in one place.

/** The ids to send to `/authorize-sign-preview` and `/authorize-sign` for the selected actions. */
export function requestedActionIds(
  model: CapabilityReviewModel | null,
  selection: ReadonlySet<string>,
  includeRenewalOnly = true,
): string[] {
  if (!model) return [];
  const review = includeRenewalOnly ? model : {
    ...model,
    permissions: model.permissions.filter((grant) => !grant.renewalOnly),
  };
  return selectedServerActionIds(review, selection);
}

/** The review selection a preview describes, after the preview has been checked against the request. */
export function selectionFromPreview(
  preview: Record<string, unknown>,
  requested: readonly string[],
): Set<string> {
  return new Set([...validatePreviewSelection(preview, requested)].map(reviewActionId));
}

/**
 * The grants the selection keeps, each with only its selected actions (renewal-only grants included), as the approval
 * screen reads them for the renewal caps (TC-4627). Empty when there is no model.
 */
export function selectedGrantsOf(model: CapabilityReviewModel | null, selection: ReadonlySet<string>): CapabilityGrant[] {
  if (!model) return [];
  return model.permissions.flatMap((grant) => {
    const actions = grant.actions.filter((action) => selection.has(action.id));
    return actions.length > 0 ? [{ ...grant, actions }] : [];
  });
}
