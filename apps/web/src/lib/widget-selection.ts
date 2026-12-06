import { elevatedKindOf, type CapabilityReviewModel } from '@openkey/capability-review';
import { reviewActionId, selectedServerActionIds, serverActionId } from './delegate-review-selection';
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

/**
 * The server action ids of the selected actions that need an explicit allow (TC-2927): decrypt, key creation, or
 * blocking and unblocking keys on the encryption network or on keys outside the app's own area. The review screen's
 * Approve is that allow, so the page sends these with every preview and the sign. `elevatedKindOf` is the function
 * the server decides with, so both see the same set.
 */
export function elevatedAllowedIds(model: CapabilityReviewModel | null, selection: ReadonlySet<string>): string[] {
  if (!model) return [];
  return model.permissions
    .flatMap((grant) =>
      grant.actions
        .filter((action) => selection.has(action.id) && elevatedKindOf(grant, action.ability) !== null)
        .map((action) => serverActionId(action.id)),
    )
    .sort();
}

/** The review selection a preview describes, after the preview has been checked against the request. */
export function selectionFromPreview(
  preview: Record<string, unknown>,
  requested: readonly string[],
): Set<string> {
  return new Set([...validatePreviewSelection(preview, requested)].map(reviewActionId));
}
