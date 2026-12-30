import { describe, expect, test } from "bun:test";
import { makeFormat } from "./format.ts";

const tr = makeFormat("tr", "Europe/Istanbul");
const en = makeFormat("en", "Europe/Istanbul");
/** 28 December 2026, 23:40:05 in Istanbul. */
const NIGHT = Date.UTC(2026, 11, 28, 20, 40, 5);

describe("format", () => {
  test("clocks show the time at the house, not at the viewer", () => {
    expect(tr.clock(NIGHT)).toBe("23:40");
    expect(tr.seconds(NIGHT)).toBe("23:40:05");
    expect(makeFormat("en", "America/New_York").clock(NIGHT)).toBe("15:40");
    expect(tr.full(NIGHT)).toBe("28 Aralık 2026 23:40:05");
    // Midnight is 00, never 24.
    expect(tr.clock(Date.UTC(2026, 11, 28, 21, 0, 0))).toBe("00:00");
  });

  test.each([
    [0, "0 sn", "0 s"],
    [59_400, "59 sn", "59 s"],
    [60_000, "1 dk", "1 min"],
    [14.6 * 60_000, "15 dk", "15 min"],
    [59.7 * 60_000, "1 sa", "1 h"],
    [65 * 60_000, "1 sa 5 dk", "1 h 5 min"],
    [24 * 3_600_000, "1 g", "1 d"],
    [50 * 3_600_000, "2 g 2 sa", "2 d 2 h"],
    [-5000, "0 sn", "0 s"],
  ])("%d ms is %s", (ms, turkish, english) => {
    expect(tr.duration(ms)).toBe(turkish);
    expect(en.duration(ms)).toBe(english);
  });

  test("amounts use the separators and units of the language", () => {
    expect(tr.bytes(999)).toBe("999 B");
    expect(tr.bytes(1_900_000)).toBe("1,9 MB");
    expect(en.bytes(1_900_000)).toBe("1.9 MB");
    expect(en.bytes(19_400_000)).toBe("19 MB");
    expect(en.rate(7_400_000)).toBe("7.4 Mbit/s");
    expect(tr.percent(0.999, 1)).toBe("%99,9");
    expect(en.percent(0.5)).toBe("50%");
    expect(tr.signed(-40)).toBe("−40,0");
    expect(en.signed(12.34)).toBe("+12.3");
    expect(tr.list(["Ada", "Deniz"])).toBe("Ada ve Deniz");
    expect(en.list(["Ada", "Deniz"])).toBe("Ada and Deniz");
  });
});
