import { describe, expect, test } from "bun:test";
import type { Device, Flow, Point, Zone } from "../api/types.ts";
import { breakIn, incidentOf } from "../fixtures.ts";
import { reasoning } from "../lib/waterfall.ts";
import {
  attacksOf,
  buildHouse,
  center,
  chainPath,
  chainStops,
  freeSpot,
  Horizon,
  inside,
  labelSpot,
  numberRanges,
  peerName,
  placeDevices,
  sample,
  shortHost,
  strike,
  stump,
  threadCurves,
  threadWidth,
  viewCone,
} from "./geometry.ts";

const room = (id: string, x0: number, y0: number, x1: number, y1: number, passages: Point[] = []): Zone => ({
  id,
  name: { tr: id, en: id },
  kind: "indoor",
  polygon: [
    { x: x0, y: y0 },
    { x: x1, y: y0 },
    { x: x1, y: y1 },
    { x: x0, y: y1 },
  ],
  passages,
});
const sensor = (id: string, x: number, y: number): Device => ({
  ...(breakIn.devices.find((d) => d.class === "contact_sensor") as Device),
  id,
  name: { tr: id, en: id },
  position: { x, y },
});
const far = (a: Point, b: Point) => Math.hypot(a.x - b.x, a.y - b.y);
const size = (walls: { a: Point; b: Point }[]) => walls.reduce((sum, w) => sum + far(w.a, w.b), 0);

describe("walls", () => {
  test("a wall between two rooms is drawn once and thinner", () => {
    const { walls } = buildHouse([room("a", 0, 0, 100, 100), room("b", 100, 0, 200, 100)], []);
    expect(walls.filter((w) => !w.outer)).toHaveLength(1);
    expect(walls.filter((w) => w.outer)).toHaveLength(6);
  });

  test("rooms of different size share only what they share", () => {
    const { walls } = buildHouse([room("hall", 0, 0, 200, 50), room("bath", 0, 50, 80, 120)], []);
    const inner = walls.filter((w) => !w.outer);
    expect(inner).toHaveLength(1);
    expect(size(inner)).toBeCloseTo(80 + 6, 6);
  });

  test("doors, windows and doorways are gaps of the right size", () => {
    const solid = size(buildHouse([room("a", 0, 0, 400, 300)], []).walls);
    const { walls, openings } = buildHouse(
      [room("a", 0, 0, 400, 300, [{ x: 200, y: 300 }])],
      [sensor("door-front", 0, 150), sensor("window-kitchen", 200, 2)],
    );
    expect(openings.map((o) => o.kind).sort()).toEqual(["door", "passage", "window"]);
    expect(solid - size(walls)).toBeCloseTo(56 + 78 + 48, 6);
    // Snapped to the wall even when the sensor is a little off.
    expect(openings.find((o) => o.kind === "window")?.at.y).toBe(0);
  });

  test("a gap in one wall does not damage others on the same line", () => {
    const row = [room("a", 0, 0, 200, 100), room("b", 200, 0, 400, 100), room("c", 400, 0, 600, 100)];
    const { walls } = buildHouse(row, [sensor("window-c", 500, 0)]);
    const top = walls.filter((w) => w.outer && w.a.y === 0 && w.b.y === 0);
    expect(size(top)).toBeCloseTo(600 - 78 + 3 * 11, 6);
  });

  test("the twin's house is closed: every sensor found its wall", () => {
    const { openings } = buildHouse(breakIn.zones, breakIn.devices);
    const sensors = breakIn.devices.filter((d) => d.class === "contact_sensor");
    expect(openings.filter((o) => o.device)).toHaveLength(sensors.length);
    expect(
      openings
        .filter((o) => o.kind === "door")
        .map((o) => o.device)
        .sort(),
    ).toEqual(["door-front", "door-patio"]);
  });
});

describe("placing things", () => {
  test("a camera looks into its zone", () => {
    const zone = room("a", 0, 0, 200, 200);
    const cone = viewCone({ x: 0, y: 0 }, zone);
    expect(cone?.axis.x).toBeCloseTo(Math.SQRT1_2, 6);
    expect(cone?.axis.y).toBeCloseTo(Math.SQRT1_2, 6);
    expect(viewCone({ x: 0, y: 0 }, undefined)).toBeNull();
  });

  test("the middle of a room, also of one with a corner cut out", () => {
    expect(center(room("a", 10, 10, 30, 50).polygon)).toEqual({ x: 20, y: 30 });
    const ell = [
      { x: 0, y: 0 },
      { x: 100, y: 0 },
      { x: 100, y: 50 },
      { x: 50, y: 50 },
      { x: 50, y: 100 },
      { x: 0, y: 100 },
    ];
    expect(inside(center(ell), ell)).toBe(true);
    expect(inside({ x: 75, y: 75 }, ell)).toBe(false);
  });

  test("a new device finds a free place in its room", () => {
    const hall = breakIn.zones.find((z) => z.id === "hall") as Zone;
    const taken = breakIn.devices.flatMap((d) => (d.position ? [d.position] : []));
    const spot = freeSpot(hall, taken);
    expect(inside(spot, hall.polygon)).toBe(true);
    expect(Math.min(...taken.map((p) => far(p, spot)))).toBeGreaterThan(30);
  });

  test("room names keep clear of devices", () => {
    const zone = room("a", 0, 0, 300, 300);
    const corner = { x: 60, y: 276 };
    expect(far(labelSpot(zone, [corner]).at, corner)).toBeGreaterThan(80);
  });

  test("devices without a place queue up instead of vanishing", () => {
    const lost = breakIn.devices.map((d) => (d.id === "tv" || d.id === "nas" ? { ...d, position: null } : d));
    const { at, waiting } = placeDevices(lost);
    expect(waiting.length).toBeGreaterThanOrEqual(2);
    expect(at.size).toBe(lost.length);
    expect(at.get("tv")).not.toEqual(at.get("nas"));
  });

  test("a house full of devices without a place stays on the plan", () => {
    const spots = (count: number) => {
      const devices = Array.from({ length: count }, (_, i) => ({
        ...(breakIn.devices[0] as Device),
        id: `d${i}`,
        position: null,
      }));
      const { at, crowded, top } = placeDevices(devices);
      const all = [...at.values()];
      expect(Math.min(...all.map((p) => p.y))).toBe(top);
      expect(new Set(all.map((p) => `${p.x} ${p.y}`)).size).toBe(count);
      return { crowded, highest: top, widest: Math.max(...all.map((p) => p.x)) };
    };
    expect(spots(12)).toEqual({ crowded: false, highest: 140, widest: 50 });
    const { crowded, highest, widest } = spots(45);
    expect(crowded).toBe(true);
    expect(highest).toBeGreaterThan(40);
    expect(widest).toBeLessThan(300);
  });
});

describe("threads", () => {
  const curves = threadCurves({ x: 100, y: 500 }, { x: 790, y: 112 }, { x: 300, y: -60 });

  test("run through the gateway to the horizon, evenly sampled", () => {
    const points = sample(curves, 6);
    expect(points[0]).toEqual({ x: 100, y: 500 });
    expect(Math.min(...points.map((p) => far(p, { x: 790, y: 112 })))).toBeLessThan(6);
    expect(far(points.at(-1) as Point, { x: 300, y: -60 })).toBeLessThan(6);
    for (let i = 1; i < points.length; i += 1) {
      expect(far(points[i - 1] as Point, points[i] as Point)).toBeWithin(5, 6.01);
    }
  });

  test("get wider with the logarithm of the rate, within limits", () => {
    expect(threadWidth(0)).toBe(0.9);
    expect(threadWidth(8_000_000)).toBeGreaterThan(threadWidth(80_000));
    expect(threadWidth(1e12)).toBe(5);
  });

  test("a strike stops at the edge of its victim, a stump close to its device", () => {
    const end = strike({ x: 0, y: 0 }, { x: 200, y: 0 }).at(-1)?.[3] as Point;
    expect(end.x).toBeCloseTo(173, 6);
    const { cable } = stump({ x: 330, y: 362 }, { x: 790, y: 112 });
    const last = cable.split("L").at(-1)?.split(" ").map(Number) as [number, number];
    expect(far({ x: last[0], y: last[1] }, { x: 330, y: 362 })).toBeWithin(40, 60);
  });

  test("nameless servers are shown by address", () => {
    const flow = (name: string) => ({ ip: "203.0.113.66", peer: { type: "external", name } }) as Flow;
    expect(peerName(flow("203.0.113.0/24"))).toBe("203.0.113.66");
    expect(peerName(flow("cdn.example.org"))).toBe("cdn.example.org");
    expect(peerName({ ...flow(""), peer: { type: "device", id: "nas" } })).toBeNull();
  });

  test("long names keep the part that tells who it is", () => {
    expect(shortHost("www.example.org")).toBe("example.org");
    const short = shortHost("a1b2c3d4e5f6.eu-central-1.cdn.example.org");
    expect(short.endsWith("cdn.example.org")).toBe(true);
    expect(short.length).toBe(27);
  });
});

describe("horizon", () => {
  const gateway = { x: 600, y: 100 };

  test("servers keep their place while others come and go", () => {
    const horizon = new Horizon(4);
    const first = horizon.assign(["a", "b"], 0, gateway);
    const second = horizon.assign(["c", "b"], 1000, gateway);
    expect(second.get("b")).toBe(first.get("b") as number);
    expect(new Set(second.values()).size).toBe(2);
    // Back within the grace period, "a" finds its old place.
    expect(horizon.assign(["a", "b", "c"], 2000, gateway).get("a")).toBe(first.get("a") as number);
  });

  test("the important ones win when space runs out", () => {
    const horizon = new Horizon(2);
    horizon.assign(["a", "b"], 0, gateway);
    const slots = horizon.assign(["attacker", "a", "b"], 1000, gateway);
    expect(slots.has("attacker")).toBe(true);
    expect(slots.size).toBe(2);
  });

  test("the first servers stand above the gateway", () => {
    const horizon = new Horizon(10);
    const slot = horizon.assign(["a"], 0, { x: 60, y: 100 }).get("a") as number;
    expect(horizon.position(slot).x).toBeLessThan(200);
  });
});

describe("the chain on the plan", () => {
  const { at } = placeDevices(breakIn.devices);
  const { steps } = reasoning(incidentOf("KC-001"));
  const { stops, line } = chainStops(breakIn, at, steps);

  test("the line has one point per link", () => {
    expect(line).toHaveLength(3);
    expect(line[1]).toEqual(at.get("cam-garden") as Point);
    expect(chainPath(line).match(/C/g)).toHaveLength(2);
    expect(chainPath([])).toBe("");
  });

  test("every piece of evidence has a place, and leads are marked once", () => {
    expect(stops.flatMap((s) => s.leads).sort()).toEqual([1, 2, 3]);
    const named = new Set(steps.flatMap((s) => s.evidence.flatMap((e) => (e.device ? [e.device] : []))));
    expect(new Set(stops.flatMap((s) => s.devices))).toEqual(named);
  });

  test("attacks lead to the neighbour or the server on the other end", () => {
    const [step] = steps;
    if (!step) throw new Error("no step");
    const [evidence] = step.evidence;
    if (!evidence) throw new Error("no evidence");
    const nas = breakIn.devices.find((d) => d.id === "nas") as Device;
    const evil = [
      { ...evidence, device: "plug-coffee", counterpart: nas.ip as string },
      { ...evidence, device: "plug-coffee", counterpart: "203.0.113.66" },
      { ...evidence, device: "plug-coffee", counterpart: "203.0.113.66" },
      { ...evidence, device: null, counterpart: "203.0.113.67" },
    ];
    const found = attacksOf(breakIn.devices, at, [{ ...step, evidence: evil }]);
    expect(found.map((a) => [a.victim?.device ?? null, a.server])).toEqual([
      ["nas", null],
      [null, "203.0.113.66"],
    ]);
  });

  test("numbers are written the way people do", () => {
    expect(numberRanges([1])).toBe("1");
    expect(numberRanges([1, 2])).toBe("1, 2");
    expect(numberRanges([1, 2, 3, 6])).toBe("1–3, 6");
  });
});
