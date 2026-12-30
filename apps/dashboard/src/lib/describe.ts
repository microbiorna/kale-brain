// Turns device states and actions into words and marks. Shared by the plan, the lists and the sheets.
import type {
  ActionKind,
  ActionRecord,
  Block,
  Device,
  DeviceState,
  Incident,
  Severity,
  Snapshot,
} from "../api/types.ts";
import type { Key, Language } from "../i18n.ts";

export const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];

export function rank(severity: Severity): number {
  return SEVERITIES.indexOf(severity);
}

export function isActive(incident: Incident): boolean {
  return incident.status === "open" || incident.status === "contained";
}

/** Active incidents, the most severe first and among equals the newest: that is what needs attention. */
export function activeIncidents(incidents: Incident[]): Incident[] {
  return incidents.filter(isActive).sort((a, b) => rank(b.severity) - rank(a.severity) || b.opened_at - a.opened_at);
}

/** The state worth showing for a device, or null when there is nothing to say. */
export function stateKey(device: Device, state: DeviceState | undefined): Key | null {
  const s = state ?? device.state;
  if (s.lock) return `state.${s.lock}`;
  if (s.open !== undefined) return s.open ? "state.open" : "state.closed";
  if (s.online === false) return "state.offline";
  if (s.motion !== undefined) return s.motion ? "state.motion" : "state.still";
  if (s.on !== undefined) return s.on ? "state.on" : "state.off";
  if (s.online) return "state.online";
  return null;
}

/** The strongest block on a device. */
/** A block that was only recorded. The device is as free as before. */
export const isRehearsal = (block: Block): boolean => block.driver === "dry-run";

export function blockOf(house: Snapshot, device: string): Block | undefined {
  const blocks = house.blocks.filter((b) => b.devices.includes(device) && !isRehearsal(b));
  return blocks.find((b) => b.kind.type !== "block_internet") ?? blocks[0];
}

/** Quarantine cuts a device off everything, the other blocks only off the internet. */
export function blockKey(block: Block): Key {
  return block.kind.type === "quarantine" || block.kind.type === "isolate_unknown"
    ? "plan.quarantined"
    : "plan.offline";
}

/** Also finds a device by the identifier it had as a stranger, before it got a name. */
export function findDevice(house: Snapshot, id: string): Device | undefined {
  return (
    house.devices.find((d) => d.id === id) ??
    house.devices.find((d) => d.mac !== null && `mac-${d.mac.replaceAll(":", "")}` === id)
  );
}

export function deviceName(house: Snapshot, id: string | null, { pick }: Language): string | null {
  if (!id) return null;
  const device = findDevice(house, id);
  return device ? pick(device.name) : id;
}

export function zoneName(house: Snapshot, id: string | null | undefined, { pick }: Language): string | null {
  if (!id) return null;
  const zone = house.zones.find((z) => z.id === id);
  return zone ? pick(zone.name) : id;
}

export function actionText(kind: ActionKind, { t }: Language): string {
  const text = t(`action.${kind.type}`);
  return kind.type === "dns_sinkhole" ? `${text}: ${kind.domain}` : text;
}

/** Why an action ended the way it did, in one short phrase. */
export function actionReason(record: ActionRecord, { t, pick }: Language): string | null {
  const status = record.status;
  switch (status.state) {
    case "denied":
    case "skipped":
      return pick(status.reason);
    case "failed":
      return status.error;
    case "rolled_back":
      return t(`rollback.${status.cause}`);
    default:
      return null;
  }
}
