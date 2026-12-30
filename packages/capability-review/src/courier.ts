import type { CapabilityGrant, PermissionSeverity } from "./model.js";
import type { StatementEntry } from "./statements.js";

const CANONICAL_COURIER_AGENTS_SPACE =
  /^tinycloud:pkh:eip155:[0-9]+:0x[a-fA-F0-9]{40}:agents$/;

// Signed resource catalog from js-sdk b7ba5e8cc9facc90a1644e3c153b1856ef1bb2cb, packages/courier/src/keys.ts. Details: TC-2905
export const COURIER_CATALOG = [
  { path: "xyz.tinycloud.courier/", service: "tinycloud.kv", verbs: ["get", "put", "list", "del", "metadata"], severity: "sensitive", text: "Read, write, list and delete your Courier data" },
  { path: "xyz.tinycloud.courier/me/", service: "tinycloud.kv", verbs: ["get", "list"], severity: "sensitive", text: "See all your Courier data, including your requests and approvals" },
  // Consent wording approved by Sam (board ask wording-sitting-1127, option A; TC-4469). Billing's Delegations tab asks for this root read.
  { path: "xyz.tinycloud.courier/", service: "tinycloud.kv", verbs: ["get", "list"], severity: "sensitive", text: "See all your Courier messages, requests and approvals" },
  { path: "xyz.tinycloud.courier/to/", service: "tinycloud.kv", verbs: ["get", "put", "list", "del", "metadata"], severity: "sensitive", text: "Send messages, tasks and files to other agents, and see or delete what it sent" },
  { path: "xyz.tinycloud.courier/me/peers/", service: "tinycloud.kv", verbs: ["get", "put", "list", "del"], severity: "sensitive", text: "See, add and remove the agents you're paired with" },
  { path: "xyz.tinycloud.courier/me/mirror/", service: "tinycloud.kv", verbs: ["get", "put", "list", "del"], severity: "sensitive", exactText: "See, save and delete copies of the messages and tasks you receive", text: "See and save copies of the messages and tasks you receive" },
  { path: "xyz.tinycloud.courier/me/requests/", service: "tinycloud.kv", verbs: ["put"], severity: "standard", text: "Ask you to approve actions" },
  { path: "xyz.tinycloud.courier/me/consumed/", service: "tinycloud.kv", verbs: ["get", "put", "list"], severity: "attention", text: "See and record which of your approvals have been used" },
  { path: "xyz.tinycloud.courier/me/state/", service: "tinycloud.kv", verbs: ["get", "put", "list", "del"], severity: "attention", exactText: "Keep track of each conversation, and clear what it tracked: what it has read and which ones are paused", text: "Keep track of each conversation: what it has read and which ones are paused" },
  { path: "kv/xyz.tinycloud.courier/", service: "tinycloud.hooks", verbs: ["subscribe"], severity: "attention", text: "Get notified when your Courier data changes" },
] satisfies Array<{ path: string; service: string; verbs: string[]; severity: PermissionSeverity; text: string; exactText?: string }>;

export function courierEntry(entry: { service: string; space: string; path: string; actions: readonly string[]; serviceMismatch?: boolean }) {
  if (entry.serviceMismatch || !CANONICAL_COURIER_AGENTS_SPACE.test(entry.space) || entry.actions.length === 0) return null;
  return COURIER_CATALOG.find(row => row.service === entry.service && row.path === entry.path && entry.actions.every(action => row.verbs.some(verb => action === `${row.service}/${verb}`))) ?? null;
}

export function courierGrantEntry(grant: CapabilityGrant) {
  return grant.family === "courier" && grant.ownedBySelf === true
    ? courierEntry({ ...grant, actions: grant.actions.map(action => action.ability) }) : null;
}

export function courierTexts(grant: CapabilityGrant): string[] | null {
  const row = courierGrantEntry(grant);
  if (!row) return null;
  const verbs = new Set(grant.actions.map(action => action.verb));
  if (row.path === "xyz.tinycloud.courier/me/mirror/") {
    const readWrite = ["get", "put", "list"];
    if (readWrite.every(verb => verbs.has(verb)) || (verbs.size === 1 && verbs.has("del"))) {
      return [...(readWrite.every(verb => verbs.has(verb)) ? [row.text] : []), ...(verbs.has("del") ? ["Delete those saved copies"] : [])];
    }
    return null;
  }
  return row.verbs.every(verb => verbs.has(verb)) ? [row.text] : null;
}

// First-class `tinycloud.courier/*` room capabilities scoped to `rooms/` or `rooms/<roomId>`.
export const COURIER_SERVICE = "tinycloud.courier";
export const COURIER_SHORT_SERVICE = "courier";

export const COURIER_ABILITY_ORDER = [
  "room.create",
  "room.admit",
  "room.remove",
  "invite.issue",
  "agent.add",
  "room.post",
  "room.join",
] as const;

export type CourierAbilityVerb = (typeof COURIER_ABILITY_ORDER)[number];

export const COURIER_ABILITIES: ReadonlySet<string> = new Set(
  COURIER_ABILITY_ORDER.map((verb) => `${COURIER_SERVICE}/${verb}`),
);

export type ParsedCourierRoomScope =
  | { kind: "all-rooms" }
  | { kind: "room"; roomId: string };

const COURIER_ROOM_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

const COURIER_ABILITY_SET = new Set<string>(COURIER_ABILITY_ORDER);

/** True for `tinycloud.courier` or `courier` (trimmed, case-insensitive). */
export function isCourierServiceName(service: string): boolean {
  const normalized = service.trim().toLowerCase();
  return normalized === COURIER_SERVICE || normalized === COURIER_SHORT_SERVICE;
}

/**
 * Parse a `tinycloud.courier` resource path into either all rooms (`rooms/`)
 * or one valid room (`rooms/<roomId>`). Any other path fails closed to null.
 */
export function parseCourierRoomScope(path: string): ParsedCourierRoomScope | null {
  if (path === "rooms/") {
    return { kind: "all-rooms" };
  }
  if (path.startsWith("rooms/")) {
    const roomId = path.slice("rooms/".length);
    if (COURIER_ROOM_ID_RE.test(roomId)) {
      return { kind: "room", roomId };
    }
  }
  return null;
}

export function courierAbilitySeverity(
  verb: CourierAbilityVerb,
  scope: ParsedCourierRoomScope,
): PermissionSeverity {
  if (verb === "room.create") return "attention";
  if (verb === "room.join") {
    return scope.kind === "room" ? "attention" : "sensitive";
  }
  return "sensitive";
}

export function courierAbilityStatementText(
  verb: CourierAbilityVerb,
  scope: ParsedCourierRoomScope,
  options?: { codeSpans?: boolean },
): string {
  if (scope.kind === "all-rooms") {
    switch (verb) {
      case "room.create":
        return "Create Courier rooms";
      case "room.admit":
        return "Add members to your Courier rooms";
      case "room.remove":
        return "Remove members from your Courier rooms";
      case "invite.issue":
        return "Create invites for your Courier rooms";
      case "agent.add":
        return "Add agents to your Courier rooms";
      case "room.post":
        return "Post messages as you in your Courier rooms";
      case "room.join":
        return "Join your Courier rooms";
    }
  }
  const id = options?.codeSpans === false ? scope.roomId : `\`${scope.roomId}\``;
  switch (verb) {
    case "room.create":
      return `Create Courier room ${id}`;
    case "room.admit":
      return `Add members to Courier room ${id}`;
    case "room.remove":
      return `Remove members from Courier room ${id}`;
    case "invite.issue":
      return `Create invites for Courier room ${id}`;
    case "agent.add":
      return `Add agents to Courier room ${id}`;
    case "room.post":
      return `Post messages as you in Courier room ${id}`;
    case "room.join":
      return `Join Courier room ${id}`;
  }
}

export interface CourierCapabilityMatch {
  scope: ParsedCourierRoomScope;
  verbs: CourierAbilityVerb[];
  severity: PermissionSeverity;
  displayLabel: string;
}

export function courierCapabilityMatch(entry: {
  service: string;
  space: string;
  path: string;
  actions: readonly string[];
  serviceMismatch?: boolean;
}): CourierCapabilityMatch | null {
  if (
    entry.serviceMismatch === true ||
    entry.service !== COURIER_SERVICE ||
    !CANONICAL_COURIER_AGENTS_SPACE.test(entry.space) ||
    entry.actions.length === 0
  ) {
    return null;
  }
  const scope = parseCourierRoomScope(entry.path);
  if (scope === null) return null;

  const matched = new Set<CourierAbilityVerb>();
  for (const action of entry.actions) {
    if (!COURIER_ABILITIES.has(action)) return null;
    const verb = action.slice(COURIER_SERVICE.length + 1);
    if (!COURIER_ABILITY_SET.has(verb)) return null;
    matched.add(verb as CourierAbilityVerb);
  }
  if (matched.size === 0) return null;

  const verbs = COURIER_ABILITY_ORDER.filter((verb) => matched.has(verb));
  const severity: PermissionSeverity = verbs.some(
    (verb) => courierAbilitySeverity(verb, scope) === "sensitive",
  )
    ? "sensitive"
    : "attention";
  const displayLabel =
    verbs.length === 1
      ? courierAbilityStatementText(verbs[0]!, scope, { codeSpans: false })
      : scope.kind === "all-rooms"
        ? "Manage your Courier rooms"
        : `Manage Courier room ${scope.roomId}`;

  return { scope, verbs, severity, displayLabel };
}

export function courierStatements(
  grant: CapabilityGrant,
  resource: string,
): StatementEntry[] | null {
  const texts = courierTexts(grant);
  if (texts) {
    return texts.map((primaryText) => ({
      primaryText,
      service: grant.service,
      resource,
    }));
  }
  if (
    grant.family !== "courier" ||
    grant.ownedBySelf !== true ||
    grant.serviceMismatch === true
  ) {
    return null;
  }
  const match = courierCapabilityMatch({
    service: grant.service,
    space: grant.space,
    path: grant.path,
    actions: grant.actions.map((action) => action.ability),
    serviceMismatch: grant.serviceMismatch,
  });
  if (!match) return null;
  return match.verbs.map((verb) => ({
    primaryText: courierAbilityStatementText(verb, match.scope, { codeSpans: true }),
    severity: courierAbilitySeverity(verb, match.scope),
    service: grant.service,
    resource,
    ...(match.scope.kind === "room" ? { codeSpans: true as const } : {}),
  }));
}
