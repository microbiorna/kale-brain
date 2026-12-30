import { describe, expect, test } from "bun:test";
import { breakIn, incidentOf } from "../fixtures.ts";
import { initialState, type LiveMessage, reduce, type State } from "./store.ts";
import type { KaleEvent, Snapshot } from "./types.ts";

const live = reduce(initialState, { type: "snapshot", data: breakIn });
const house = (state: State): Snapshot => {
  if (!state.house) throw new Error("no house");
  return state.house;
};
const event = (kind: KaleEvent["kind"], over: Partial<KaleEvent> = {}): LiveMessage => ({
  type: "event",
  data: {
    id: 90_000,
    ts: breakIn.now + 1,
    source: "zigbee2mqtt",
    domain: "physical",
    severity: "info",
    device: "door-front",
    kind,
    summary: { tr: "Açıldı", en: "Opened" },
    ...over,
  },
});

describe("live state", () => {
  test("nothing is shown before the first snapshot", () => {
    expect(reduce(initialState, event({ type: "contact", open: true }))).toBe(initialState);
    expect(live.connection).toBe("live");
  });

  test("pulses and household updates replace only their own part", () => {
    const pulsed = reduce(live, { type: "pulse", data: { ...breakIn, now: 42, flows: [] } });
    expect(house(pulsed).now).toBe(42);
    expect(house(pulsed).zones).toBe(breakIn.zones);
    const moved = reduce(live, { type: "household", data: { ...breakIn, mode: "away", residents_home: [] } });
    expect(house(moved).mode).toBe("away");
  });

  test("a door opens on the plan at once, without waiting for the next pulse", () => {
    const opened = house(reduce(live, event({ type: "contact", open: true })));
    expect(opened.states["door-front"]?.open).toBe(true);
    expect(opened.events.at(-1)?.id).toBe(90_000);
    const forced = house(
      reduce(live, event({ type: "lock", state: "forced" }, { device: "lock-front", severity: "high" })),
    );
    expect(forced.states["lock-front"]).toMatchObject({ lock: "forced", last_alert: breakIn.now + 1 });
    // Site-wide events belong to no device.
    const { device: _, ...siteWide } = (event({ type: "rf_jamming" }) as { data: KaleEvent }).data;
    expect(house(reduce(live, { type: "event", data: siteWide })).states).toBe(breakIn.states);
  });

  test("the timeline does not grow without bound", () => {
    let state = live;
    for (let id = 0; id < 3200; id += 1) state = reduce(state, event({ type: "doorbell" }, { id }));
    expect(house(state).events).toHaveLength(3000);
    expect(house(state).events.at(-1)?.id).toBe(3199);
  });

  test("incidents are updated in place and stay in order", () => {
    const early = incidentOf("KC-004");
    const changed = house(reduce(live, { type: "incident", data: { ...early, status: "resolved" } }));
    expect(changed.incidents.map((i) => i.id)).toEqual(breakIn.incidents.map((i) => i.id));
    expect(changed.incidents.find((i) => i.id === early.id)?.status).toBe("resolved");
  });

  test("clips and faults are noticed", () => {
    expect(reduce(live, { type: "clip", data: {} }).clipsVersion).toBe(1);
    expect(reduce(live, { type: "fault", data: "disk full" }).ledgerFault).toBe("disk full");
  });
});
