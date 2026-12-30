import { describe, expect, test } from "bun:test";
import { breakIn, ledgerEntries } from "../fixtures.ts";
import { dotCount } from "../plan/Dots.tsx";
import { fold } from "../views/Devices.tsx";
import { gauge } from "./Chains.tsx";
import { DEVICE_CLASSES } from "./icons.tsx";
import { sealPaths } from "./Seal.tsx";

describe("small parts", () => {
  test("a seal belongs to one hash only", () => {
    const seals = ledgerEntries.map((e) => sealPaths(e.hash).join());
    expect(new Set(seals).size).toBe(seals.length);
    expect(sealPaths("0".repeat(64))).toEqual([]);
    expect(sealPaths("f".repeat(64))).toHaveLength(3);
  });

  test("the threshold sits at four fifths of the gauge", () => {
    expect(gauge(10, 10)).toBeCloseTo(80, 9);
    expect(gauge(-200, 10)).toBe(1.5);
    expect(gauge(90, 10)).toBe(100);
  });

  test("more traffic, more dots, but never a crowd", () => {
    expect(dotCount(0)).toBe(0);
    expect(dotCount(80)).toBe(1);
    expect(dotCount(7_400_000)).toBeGreaterThan(dotCount(50_000));
    expect(dotCount(1e12)).toBe(6);
  });

  test("people find devices without typing accents", () => {
    expect(fold("Işık")).toBe("isik");
    expect(fold("Salon Kamerası")).toContain(fold("kamerasi"));
    expect(fold("GİRİŞ")).toBe("giris");
  });

  test("every device class of the house has a mark", () => {
    expect(breakIn.devices.filter((d) => !DEVICE_CLASSES.includes(d.class))).toEqual([]);
  });
});
