// Time axis arithmetic, kept apart from drawing so it can be tested.
import type { Domain, KaleEvent } from "../api/types.ts";

export const RANGES = { "15m": 15, "1h": 60, "6h": 360, "24h": 1440 } as const;
export type RangeId = keyof typeof RANGES;

export const LANES = ["rf", "physical", "cyber"] as const satisfies Domain[];
export type Lane = (typeof LANES)[number];

const STEPS: Record<RangeId, number> = { "15m": 5, "1h": 15, "6h": 60, "24h": 240 };

/** Minutes between local time and UTC at a moment. */
export function offsetMinutes(ts: number, timeZone: string): number {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone,
    hourCycle: "h23",
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "numeric",
  }).formatToParts(ts);
  const get = (type: string) => Number(parts.find((p) => p.type === type)?.value ?? 0);
  const local = Date.UTC(get("year"), get("month") - 1, get("day"), get("hour"), get("minute"));
  return Math.floor(local / 60_000) - Math.floor(ts / 60_000);
}

/** Round moments for the axis, aligned to the clock on the wall of the house. */
export function ticks(range: RangeId, now: number, timeZone: string): number[] {
  const step = STEPS[range] * 60_000;
  const shift = offsetMinutes(now, timeZone) * 60_000;
  const start = now - RANGES[range] * 60_000;
  const out: number[] = [];
  for (let at = Math.ceil((start + shift) / step) * step - shift; at <= now; at += step) out.push(at);
  return out;
}

export function inRange(events: KaleEvent[], range: RangeId, now: number): KaleEvent[] {
  const start = now - RANGES[range] * 60_000;
  return events.filter((e) => e.ts >= start && e.ts <= now + 1000 && e.domain !== "system");
}
