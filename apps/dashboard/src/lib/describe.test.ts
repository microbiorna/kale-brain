import { describe, expect, test } from "bun:test";
import type { Block, Device, DeviceState, Snapshot } from "../api/types.ts";
import { breakIn, incidentOf } from "../fixtures.ts";
import { activeIncidents, blockKey, blockOf, findDevice, stateKey } from "./describe.ts";

const device = (id: string) => breakIn.devices.find((d) => d.id === id) as Device;
const block = (id: string, type: Block["kind"]["type"], devices: string[]): Block => ({
  ...(breakIn.blocks[0] as Block),
  id,
  kind: { type } as Block["kind"],
  devices,
});

describe("descriptions", () => {
  test.each<[DeviceState, ReturnType<typeof stateKey>]>([
    [{ lock: "forced", on: true }, "state.forced"],
    [{ open: false }, "state.closed"],
    [{ motion: true }, "state.motion"],
    [{ online: false, on: true }, "state.offline"],
    [{ on: false, online: true }, "state.off"],
    [{ online: true }, "state.online"],
    [{ last_event: 1 }, null],
  ])("%j", (state, key) => {
    expect(stateKey(device("tv"), state)).toBe(key);
  });

  test("the strongest block on a device is the one shown", () => {
    const house: Snapshot = {
      ...breakIn,
      blocks: [block("a", "block_internet", ["tv"]), block("b", "quarantine", ["tv", "nas"])],
    };
    expect(blockOf(house, "tv")?.id).toBe("b");
    expect(blockOf(house, "printer")).toBeUndefined();
    const trial = { ...breakIn, blocks: [{ ...block("c", "quarantine", ["tv"]), driver: "dry-run" }] };
    expect(blockOf(trial, "tv"), "a dry-run cuts nobody off").toBeUndefined();
    expect(blockKey(block("a", "lockdown", []))).toBe("plan.offline");
    expect(blockKey(block("a", "isolate_unknown", []))).toBe("plan.quarantined");
  });

  test("old records find a device that got its name later", () => {
    const nas = device("nas");
    expect(nas.mac).not.toBeNull();
    expect(findDevice(breakIn, `mac-${nas.mac?.replaceAll(":", "")}`)?.id).toBe("nas");
    expect(findDevice(breakIn, "mac-020000000099")).toBeUndefined();
    expect(findDevice(breakIn, "nas")?.id).toBe("nas");
  });

  test("merged and closed incidents no longer call for attention", () => {
    const decisive = incidentOf("KC-001");
    const early = { ...incidentOf("KC-004"), status: "open" as const };
    expect(activeIncidents(breakIn.incidents).map((i) => i.id)).toEqual([decisive.id]);
    expect(activeIncidents([early, decisive]).map((i) => i.id)).toEqual([decisive.id, early.id]);
    expect(activeIncidents([{ ...decisive, status: "resolved" }])).toEqual([]);
    const newer = { ...decisive, id: "KB-000009", opened_at: decisive.opened_at + 1, score_db: 11 };
    expect(activeIncidents([decisive, newer])[0]?.id).toBe("KB-000009");
  });
});
