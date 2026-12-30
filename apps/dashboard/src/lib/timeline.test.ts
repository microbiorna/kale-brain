import { describe, expect, test } from "bun:test";
import { breakIn } from "../fixtures.ts";
import { inRange, offsetMinutes, ticks } from "./timeline.ts";

const NOW = Date.UTC(2026, 11, 28, 20, 40, 43, 250);

describe("time axis", () => {
  test("offsets of whole and broken hours", () => {
    expect(offsetMinutes(NOW, "Europe/Istanbul")).toBe(180);
    expect(offsetMinutes(NOW, "Asia/Kathmandu")).toBe(345);
    expect(offsetMinutes(NOW, "America/New_York")).toBe(-300);
    expect(offsetMinutes(NOW, "UTC")).toBe(0);
  });

  test("ticks fall on round local times", () => {
    const local = (zone: string, at: number) => {
      const minutes = Math.floor(at / 60_000) + offsetMinutes(at, zone);
      return ((minutes % 1440) + 1440) % 1440;
    };
    for (const zone of ["Europe/Istanbul", "Asia/Kathmandu", "America/New_York"]) {
      for (const [range, step, count] of [
        ["15m", 5, 3],
        ["1h", 15, 4],
        ["6h", 60, 6],
        ["24h", 240, 6],
      ] as const) {
        const found = ticks(range, NOW, zone);
        expect(found.length).toBe(count);
        for (const at of found) {
          expect(local(zone, at) % step).toBe(0);
          expect(at % 60_000).toBe(0);
        }
      }
    }
  });

  test("only events of the three domains inside the range are drawn", () => {
    const shown = inRange(breakIn.events, "15m", breakIn.now);
    expect(shown.length).toBeGreaterThan(10);
    expect(shown.every((e) => e.domain !== "system" && e.ts >= breakIn.now - 15 * 60_000)).toBe(true);
    expect(inRange(breakIn.events, "15m", breakIn.now + 86_400_000)).toEqual([]);
  });
});
