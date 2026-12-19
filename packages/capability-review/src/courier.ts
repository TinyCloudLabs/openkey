import type { CapabilityGrant, PermissionSeverity } from "./model.js";

const COURIER_SPACE_RE = /^tinycloud:pkh:eip155:[0-9]+:0x[a-fA-F0-9]{40}:agents$/;
const COURIER_ROOM_PATH_RE = /^rooms\/([A-Za-z0-9_-]{1,128})$/;
const SEVERITY_RANK: Record<PermissionSeverity, number> = { standard: 0, attention: 1, sensitive: 2 };

export const COURIER_CAPABILITY_SERVICES = new Set(["tinycloud.courier", "courier"]);

export function isCourierCapabilityService(service: string): boolean {
  return COURIER_CAPABILITY_SERVICES.has(service);
}

export type CourierCapabilityScope = "all-rooms" | "room";

export interface CourierCapabilityCatalogEntry {
  verb: string;
  severity: PermissionSeverity;
  allowedScopes: readonly CourierCapabilityScope[];
  allRoomsText?: string;
  roomText?: (roomId: string) => string;
}

export const COURIER_CAPABILITY_CATALOG: readonly CourierCapabilityCatalogEntry[] = [
  { verb: "room.create", severity: "attention", allowedScopes: ["all-rooms"], allRoomsText: "Create new encrypted Courier rooms" },
  { verb: "room.admit", severity: "sensitive", allowedScopes: ["all-rooms", "room"], allRoomsText: "Add members to your Courier rooms", roomText: roomId => `Add members to Courier room ${roomId}` },
  { verb: "room.remove", severity: "sensitive", allowedScopes: ["all-rooms", "room"], allRoomsText: "Remove members from your Courier rooms", roomText: roomId => `Remove members from Courier room ${roomId}` },
  { verb: "invite.issue", severity: "attention", allowedScopes: ["all-rooms", "room"], allRoomsText: "Create invite links for your Courier rooms", roomText: roomId => `Create invite links for Courier room ${roomId}` },
  { verb: "agent.add", severity: "sensitive", allowedScopes: ["all-rooms", "room"], allRoomsText: "Add agents to your Courier rooms", roomText: roomId => `Add agents to Courier room ${roomId}` },
  { verb: "room.post", severity: "attention", allowedScopes: ["all-rooms", "room"], allRoomsText: "Post messages in your Courier rooms as you", roomText: roomId => `Post messages in Courier room ${roomId} as you` },
  { verb: "room.join", severity: "standard", allowedScopes: ["room"], roomText: roomId => `Join Courier room ${roomId}` },
];

// Signed resource catalog from js-sdk b7ba5e8cc9facc90a1644e3c153b1856ef1bb2cb, packages/courier/src/keys.ts. Details: TC-2905
export const COURIER_CATALOG = [
  { path: "xyz.tinycloud.courier/me/", service: "tinycloud.kv", verbs: ["get", "list"], severity: "sensitive", text: "See all your Courier data, including your requests and approvals" },
  { path: "xyz.tinycloud.courier/to/", service: "tinycloud.kv", verbs: ["get", "put", "list", "del", "metadata"], severity: "sensitive", text: "Send messages, tasks and files to other agents, and see or delete what it sent" },
  { path: "xyz.tinycloud.courier/me/peers/", service: "tinycloud.kv", verbs: ["get", "put", "list", "del"], severity: "sensitive", text: "See, add and remove the agents you're paired with" },
  { path: "xyz.tinycloud.courier/me/mirror/", service: "tinycloud.kv", verbs: ["get", "put", "list", "del"], severity: "sensitive", exactText: "See, save and delete copies of the messages and tasks you receive", text: "See and save copies of the messages and tasks you receive" },
  { path: "xyz.tinycloud.courier/me/requests/", service: "tinycloud.kv", verbs: ["put"], severity: "standard", text: "Ask you to approve actions" },
  { path: "xyz.tinycloud.courier/me/consumed/", service: "tinycloud.kv", verbs: ["get", "put", "list"], severity: "attention", text: "See and record which of your approvals have been used" },
  { path: "xyz.tinycloud.courier/me/state/", service: "tinycloud.kv", verbs: ["get", "put", "list", "del"], severity: "attention", exactText: "Keep track of each conversation, and clear what it tracked: what it has read and which ones are paused", text: "Keep track of each conversation: what it has read and which ones are paused" },
  { path: "xyz.tinycloud.courier/rooms/", service: "tinycloud.kv", verbs: ["get", "list", "put"], severity: "attention", text: "Read and create encrypted Courier room metadata" },
  { path: "xyz.tinycloud.courier/revocations/", service: "tinycloud.kv", verbs: ["get", "list", "put"], severity: "attention", text: "Read and record revoked Courier access" },
  { path: "kv/xyz.tinycloud.courier/", service: "tinycloud.hooks", verbs: ["subscribe"], severity: "attention", text: "Get notified when your Courier data changes" },
] satisfies Array<{ path: string; service: string; verbs: string[]; severity: PermissionSeverity; text: string; exactText?: string }>;

function isValidCourierEntry(entry: { space: string; actions: readonly string[]; serviceMismatch?: boolean }): boolean {
  return !entry.serviceMismatch && COURIER_SPACE_RE.test(entry.space) && entry.actions.length > 0;
}

function parseCourierRoomPath(path: string): { scope: "all-rooms" } | { scope: "room"; roomId: string } | null {
  if (path === "rooms/") return { scope: "all-rooms" };
  const match = COURIER_ROOM_PATH_RE.exec(path);
  return match && match[1] ? { scope: "room", roomId: match[1] } : null;
}

export interface ResolvedCourierCapability {
  scope: CourierCapabilityScope;
  roomId: string | null;
  severity: PermissionSeverity;
  abilities: Array<{ verb: string; severity: PermissionSeverity; text: string }>;
}

export function courierEntry(entry: { service: string; space: string; path: string; actions: readonly string[]; serviceMismatch?: boolean }) {
  if (!isValidCourierEntry(entry)) return null;
  return COURIER_CATALOG.find(row => row.service === entry.service && row.path === entry.path && entry.actions.every(action => row.verbs.some(verb => action === `${row.service}/${verb}`))) ?? null;
}

export function courierCapabilityEntry(entry: { service: string; space: string; path: string; actions: readonly string[]; serviceMismatch?: boolean }): ResolvedCourierCapability | null {
  if (!isValidCourierEntry(entry) || !isCourierCapabilityService(entry.service)) return null;
  const target = parseCourierRoomPath(entry.path);
  if (!target) return null;
  const prefix = `${entry.service}/`;
  const matchedVerbs = new Set<string>();
  for (const action of entry.actions) {
    if (!action.startsWith(prefix)) return null;
    const verb = action.slice(prefix.length);
    const row = COURIER_CAPABILITY_CATALOG.find(item => item.verb === verb);
    if (!row || !row.allowedScopes.includes(target.scope)) return null;
    matchedVerbs.add(verb);
  }
  const abilities: Array<{ verb: string; severity: PermissionSeverity; text: string }> = [];
  let severity: PermissionSeverity = "standard";
  for (const row of COURIER_CAPABILITY_CATALOG) {
    if (!matchedVerbs.has(row.verb)) continue;
    const text = target.scope === "all-rooms" ? row.allRoomsText : row.roomText?.(target.roomId);
    if (!text) return null;
    abilities.push({ verb: row.verb, severity: row.severity, text });
    if (SEVERITY_RANK[row.severity] > SEVERITY_RANK[severity]) severity = row.severity;
  }
  return abilities.length > 0 ? { scope: target.scope, roomId: target.scope === "room" ? target.roomId : null, severity, abilities } : null;
}

export function courierGrantEntry(grant: CapabilityGrant) {
  return grant.family === "courier" && grant.ownedBySelf === true
    ? courierEntry({ ...grant, actions: grant.actions.map(action => action.ability) }) : null;
}

export function courierStatements(grant: CapabilityGrant): Array<{ primaryText: string; severity?: PermissionSeverity }> | null {
  if (grant.family !== "courier" || grant.ownedBySelf !== true || grant.serviceMismatch) return null;
  const actions = grant.actions.map(action => action.ability);
  const capability = courierCapabilityEntry({ ...grant, actions });
  if (capability) {
    return capability.abilities.map(ability => ({ primaryText: ability.text, severity: ability.severity }));
  }
  const row = courierEntry({ ...grant, actions });
  if (!row) return null;
  const verbs = new Set(grant.actions.map(action => action.verb));
  if (row.path === "xyz.tinycloud.courier/me/mirror/") {
    const readWrite = ["get", "put", "list"];
    if (readWrite.every(verb => verbs.has(verb)) || (verbs.size === 1 && verbs.has("del"))) {
      return [...(readWrite.every(verb => verbs.has(verb)) ? [row.text] : []), ...(verbs.has("del") ? ["Delete those saved copies"] : [])]
        .map(primaryText => ({ primaryText }));
    }
    return null;
  }
  return row.verbs.every(verb => verbs.has(verb)) ? [{ primaryText: row.text }] : null;
}

export function courierTexts(grant: CapabilityGrant): string[] | null {
  return courierStatements(grant)?.map(row => row.primaryText) ?? null;
}
