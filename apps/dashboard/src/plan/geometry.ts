// Turns zones, devices and flows into shapes. Everything here is pure and tested.
import type { Device, Evidence, Flow, Point, Snapshot, Zone } from "../api/types.ts";
import type { Step } from "../lib/waterfall.ts";

/** The drawing area: the house on a plan of 1200 by 760, with the internet above it. */
export const VIEW = { x: 0, y: -132, width: 1200, height: 892 } as const;
export const HORIZON_Y = -58;

export interface Wall {
  a: Point;
  b: Point;
  outer: boolean;
}

export interface Opening {
  /** The middle of the gap, on the wall. */
  at: Point;
  /** Direction of the wall in degrees. */
  angle: number;
  width: number;
  kind: "passage" | "door" | "window";
  device: string | null;
}

const OUTER = 11;
const INNER = 6;
export const wallWidth = (outer: boolean) => (outer ? OUTER : INNER);

const minus = (a: Point, b: Point): Point => ({ x: a.x - b.x, y: a.y - b.y });
const along = (a: Point, b: Point, t: number): Point => ({ x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t });
const length = (v: Point) => Math.hypot(v.x, v.y);

/** Where the perpendicular from p meets the line ab: position along ab and distance from it. */
function project(p: Point, a: Point, b: Point): { t: number; distance: number } {
  const [d, v] = [minus(b, a), minus(p, a)];
  const t = (d.x * v.x + d.y * v.y) / (d.x * d.x + d.y * d.y || 1);
  return { t, distance: length(minus(p, along(a, b, t))) };
}

export function center(polygon: Point[]): Point {
  let [area, x, y] = [0, 0, 0];
  polygon.forEach((p, i) => {
    const q = polygon[(i + 1) % polygon.length] as Point;
    const cross = p.x * q.y - q.x * p.y;
    area += cross;
    x += (p.x + q.x) * cross;
    y += (p.y + q.y) * cross;
  });
  return area ? { x: x / (3 * area), y: y / (3 * area) } : (polygon[0] ?? { x: 0, y: 0 });
}

export function inside(p: Point, polygon: Point[]): boolean {
  let within = false;
  polygon.forEach((a, i) => {
    const b = polygon[(i + 1) % polygon.length] as Point;
    if (a.y > p.y !== b.y > p.y && p.x < ((b.x - a.x) * (p.y - a.y)) / (b.y - a.y) + a.x) within = !within;
  });
  return within;
}

/** A place in a room that is clear of walls and of other devices, as close to the middle as possible. */
export function freeSpot(zone: Zone, taken: Point[]): Point {
  const middle = center(zone.polygon);
  const xs = zone.polygon.map((p) => p.x);
  const ys = zone.polygon.map((p) => p.y);
  const spots: { at: Point; clear: number }[] = [];
  for (let y = Math.min(...ys) + 30; y <= Math.max(...ys) - 30; y += 15) {
    for (let x = Math.min(...xs) + 30; x <= Math.max(...xs) - 30; x += 15) {
      const at = { x, y };
      if (inside(at, zone.polygon)) spots.push({ at, clear: Math.min(56, ...taken.map((p) => length(minus(p, at)))) });
    }
  }
  spots.sort((a, b) => b.clear - a.clear || length(minus(a.at, middle)) - length(minus(b.at, middle)));
  return spots[0]?.at ?? middle;
}

const isWindow = (device: Device) => /window|pencere/i.test(`${device.id} ${device.name.tr} ${device.name.en}`);

/** Outlines of indoor rooms, cut where rooms meet, each piece once. A piece of one room only faces outside. */
function edges(zones: Zone[]): Wall[] {
  const rooms = zones.filter((z) => z.kind === "indoor" && z.polygon.length > 2);
  const corners = rooms.flatMap((z) => z.polygon);
  const seen = new Map<string, Wall>();
  for (const { polygon } of rooms) {
    polygon.forEach((a, i) => {
      const b = polygon[(i + 1) % polygon.length] as Point;
      const cuts = corners
        .map((c) => project(c, a, b))
        .filter((c) => c.distance < 0.5 && c.t > 0.001 && c.t < 0.999)
        .map((c) => c.t);
      const stops = [0, ...cuts.sort((m, n) => m - n), 1];
      for (let k = 1; k < stops.length; k += 1) {
        const [from, to] = [stops[k - 1] as number, stops[k] as number];
        if (to - from < 0.001) continue;
        const piece = [along(a, b, from), along(a, b, to)].sort((m, n) => m.x - n.x || m.y - n.y) as [Point, Point];
        const key = piece.map((p) => `${Math.round(p.x)},${Math.round(p.y)}`).join(" ");
        const known = seen.get(key);
        if (known) known.outer = false;
        else seen.set(key, { a: piece[0], b: piece[1], outer: true });
      }
    });
  }
  return [...seen.values()];
}

function openingAt(walls: Wall[], at: Point, width: number, kind: Opening["kind"], device: string | null) {
  let best: { wall: Wall; t: number; distance: number } | null = null;
  for (const wall of walls) {
    const { t, distance } = project(at, wall.a, wall.b);
    if (t < 0 || t > 1 || distance > 16 || (best && best.distance <= distance)) continue;
    best = { wall, t, distance };
  }
  if (!best) return null;
  const { a, b } = best.wall;
  const angle = (Math.atan2(b.y - a.y, b.x - a.x) * 180) / Math.PI;
  return { at: along(a, b, best.t), angle, width, kind, device } satisfies Opening;
}

/** Walls with gaps for doorways, and for the doors and windows that have a sensor. */
export function buildHouse(zones: Zone[], devices: Device[]): { walls: Wall[]; openings: Opening[] } {
  const all = edges(zones);
  const openings = [
    ...zones.flatMap((z) => z.passages.map((p) => openingAt(all, p, 48, "passage", null))),
    ...devices
      .filter((d) => d.class === "contact_sensor" && d.position)
      .map((d) => openingAt(all, d.position as Point, isWindow(d) ? 78 : 56, isWindow(d) ? "window" : "door", d.id)),
  ].filter((o) => o !== null);

  const walls = all.flatMap((wall) => {
    const size = length(minus(wall.b, wall.a));
    const gaps = openings
      .map((o) => ({ ...project(o.at, wall.a, wall.b), half: o.width / 2 / size }))
      .filter((o) => o.distance < 1)
      .map((o) => [o.t - o.half, o.t + o.half] as const)
      .filter(([start, end]) => end > 0 && start < 1)
      .sort((m, n) => m[0] - n[0]);
    // Corners need half a wall of overlap to close; the edges of a gap must stay sharp.
    const overlap = wallWidth(wall.outer) / 2 / size;
    const pieces: [number, number][] = [];
    let from = -overlap;
    for (const [start, end] of gaps) {
      if (start > from) pieces.push([from, start]);
      from = Math.max(from, end);
    }
    if (from < 1) pieces.push([from, 1 + overlap]);
    return pieces.map(([m, n]) => ({ a: along(wall.a, wall.b, m), b: along(wall.a, wall.b, n), outer: wall.outer }));
  });
  return { walls, openings };
}

/** What a camera sees: a sector from the camera towards the middle of its zone. */
export function viewCone(at: Point, zone: Zone | undefined): { path: string; axis: Point } | null {
  if (!zone || zone.polygon.length < 3) return null;
  const middle = center(zone.polygon);
  const toMiddle = minus(middle, at);
  const reach = Math.min(230, Math.max(120, length(toMiddle) * 1.35));
  const heading = Math.atan2(toMiddle.y, toMiddle.x);
  const spread = (34 * Math.PI) / 180;
  const edge = (angle: number, r: number) =>
    `${(at.x + Math.cos(angle) * r).toFixed(1)} ${(at.y + Math.sin(angle) * r).toFixed(1)}`;
  return {
    path: `M${at.x} ${at.y}L${edge(heading - spread, reach)}A${reach} ${reach} 0 0 1 ${edge(heading + spread, reach)}Z`,
    axis: { x: Math.cos(heading), y: Math.sin(heading) },
  };
}

export type Cubic = [Point, Point, Point, Point];

/** The way of a flow: to the gateway like a cable, then up and over the horizon. */
export function threadCurves(from: Point, gateway: Point, to: Point | null): Cubic[] {
  const curves: Cubic[] = [];
  const reach = length(minus(gateway, from));
  if (reach > 1) {
    const sag = Math.min(110, reach * 0.45);
    const side = from.y > gateway.y ? -1 : 1;
    curves.push([
      from,
      { x: from.x, y: from.y + side * sag },
      { x: gateway.x + (from.x - gateway.x) * 0.12, y: gateway.y + sag * 0.7 },
      gateway,
    ]);
  }
  if (to) curves.push([gateway, { x: gateway.x, y: gateway.y - 78 }, { x: to.x, y: to.y + 84 }, to]);
  return curves;
}

/** A short arc between two devices that talk to each other directly. */
export function localCurve(from: Point, to: Point): Cubic[] {
  const v = minus(to, from);
  const bow = { x: -v.y * 0.14, y: v.x * 0.14 };
  const at = (t: number): Point => ({ x: from.x + v.x * t + bow.x, y: from.y + v.y * t + bow.y });
  return [[from, at(0.3), at(0.7), to]];
}

export function curvePath(curves: Cubic[]): string {
  return curves.map(([p, c1, c2, q], i) => `${i === 0 ? `M${f(p)}` : ""}C${f(c1)} ${f(c2)} ${f(q)}`).join("");
}

const f = (p: Point) => `${p.x.toFixed(1)} ${p.y.toFixed(1)}`;

function cubicAt([p, c1, c2, q]: Cubic, t: number): Point {
  const u = 1 - t;
  const [a, b, c, d] = [u * u * u, 3 * u * u * t, 3 * u * t * t, t * t * t];
  return { x: a * p.x + b * c1.x + c * c2.x + d * q.x, y: a * p.y + b * c1.y + c * c2.y + d * q.y };
}

/** Evenly spaced points, so that dots move at constant speed. */
export function sample(curves: Cubic[], spacing = 6): Point[] {
  const raw = curves.flatMap((c, i) => Array.from({ length: 33 }, (_, k) => cubicAt(c, k / 32)).slice(i ? 1 : 0));
  const first = raw[0];
  if (!first) return [];
  const out = [first];
  let carried = 0;
  for (let i = 1; i < raw.length; i += 1) {
    const [a, b] = [raw[i - 1] as Point, raw[i] as Point];
    const size = length(minus(b, a));
    let next = spacing - carried;
    while (next <= size) {
      out.push(along(a, b, next / size));
      next += spacing;
    }
    carried = size - (next - spacing);
  }
  return out;
}

/** Line weight for a data rate. Grows with the logarithm: a leak is wide, a heartbeat is a hair. */
export function threadWidth(bitsPerSecond: number): number {
  return Math.min(5, Math.max(0.9, 0.9 + Math.log10(Math.max(1, bitsPerSecond / 1000)) * 1.05));
}

export function shortHost(name: string): string {
  const clean = name.replace(/^www\./, "");
  return clean.length > 27 ? `…${clean.slice(-26)}` : clean;
}

/** Remembers which place on the horizon belongs to which server, so that labels do not jump around. */
export class Horizon {
  readonly #places = new Map<string, { slot: number; seen: number }>();
  readonly capacity: number;

  constructor(capacity: number) {
    this.capacity = capacity;
  }

  /** Places above the gateway fill first, so that few servers mean short, tidy threads. */
  #slots(gateway: Point): number[] {
    const far = (slot: number) => Math.abs(this.position(slot).x - gateway.x);
    return Array.from({ length: this.capacity }, (_, i) => i).sort((a, b) => far(a) - far(b) || a - b);
  }

  /** `names` in order of importance. Servers without a place are not in the result. */
  assign(names: string[], now: number, gateway: Point): Map<string, number> {
    for (const [name, place] of this.#places) {
      if (names.includes(name)) place.seen = now;
      else if (now - place.seen > 90_000 || now < place.seen) this.#places.delete(name);
    }
    const wanted = names.slice(0, this.capacity);
    for (const name of wanted) {
      if (this.#places.has(name)) continue;
      const taken = new Set([...this.#places.values()].map((p) => p.slot));
      let slot = this.#slots(gateway).find((i) => !taken.has(i));
      if (slot === undefined) {
        const idle = [...this.#places].filter(([n]) => !wanted.includes(n)).sort((a, b) => a[1].seen - b[1].seen)[0];
        if (!idle) continue;
        slot = idle[1].slot;
        this.#places.delete(idle[0]);
      }
      this.#places.set(name, { slot, seen: now });
    }
    return new Map([...this.#places].filter(([n]) => names.includes(n)).map(([n, p]) => [n, p.slot]));
  }

  position(slot: number): Point {
    const x = VIEW.x + (VIEW.width * (slot + 0.5)) / this.capacity;
    return { x, y: horizonAt(x) };
  }
}

/** The horizon is slightly curved, like one. */
export function horizonAt(x: number): number {
  const t = (x - VIEW.x) / VIEW.width - 0.5;
  return HORIZON_Y + 68 * t * t;
}

export function horizonPath(): string {
  const [left, right] = [VIEW.x, VIEW.x + VIEW.width];
  const apex = horizonAt((left + right) / 2) * 2 - horizonAt(left);
  return `M${left} ${horizonAt(left)}Q${(left + right) / 2} ${apex} ${right} ${horizonAt(right)}`;
}

export function gatewayOf(devices: Device[]): Point {
  const router =
    devices.find((d) => d.class === "router" && d.position) ??
    devices.find((d) => d.class === "access_point" && d.position);
  return router?.position ?? { x: VIEW.x + VIEW.width / 2, y: 20 };
}

export interface ChainStop {
  at: Point;
  /** Numbers of the links whose evidence lies here. */
  numbers: number[];
  /** Those among them whose strongest evidence lies here. The line runs through these stops. */
  leads: number[];
  devices: string[];
}

/** Where the links of a chain lie on the plan. */
export function chainStops(
  house: Pick<Snapshot, "devices" | "zones">,
  places: Map<string, Point>,
  steps: Step[],
): { stops: ChainStop[]; line: Point[] } {
  const scout = house.devices.find((d) => d.class === "rf_scanner" && d.position)?.position;
  const locate = (evidence: Evidence): Point => {
    const device = house.devices.find((d) => d.id === evidence.device);
    const zone = house.zones.find((z) => z.id === (evidence.zone ?? device?.zone));
    return (
      (device && places.get(device.id)) ??
      (evidence.domain === "rf" ? scout : undefined) ??
      (zone?.polygon.length ? center(zone.polygon) : undefined) ??
      gatewayOf(house.devices)
    );
  };
  const stops: ChainStop[] = [];
  for (const step of steps) {
    for (const evidence of step.evidence) {
      const at = locate(evidence);
      const known = stops.find((s) => length(minus(s.at, at)) < 12);
      const stop = known ?? { at, numbers: [], leads: [], devices: [] };
      if (!stop.numbers.includes(step.number)) stop.numbers.push(step.number);
      if (evidence.device && !stop.devices.includes(evidence.device)) stop.devices.push(evidence.device);
      if (evidence === step.lead) stop.leads.push(step.number);
      if (!known) stops.push(stop);
    }
  }
  return { stops, line: steps.map((step) => locate(step.lead)) };
}

export interface Attack {
  id: string;
  device: string;
  from: Point;
  /** The neighbour under attack, or null when the other end is a server on the internet. */
  victim: { device: string; at: Point } | null;
  server: string | null;
}

/** Whom the devices of a chain were dealing with: neighbours they attacked or servers they fed. */
export function attacksOf(devices: Device[], places: Map<string, Point>, steps: Step[]): Attack[] {
  const found = new Map<string, Attack>();
  for (const { device, counterpart } of steps.flatMap((s) => s.evidence)) {
    const from = device && places.get(device);
    if (!from || !counterpart) continue;
    const neighbour = devices.find((d) => d.ip === counterpart);
    const at = neighbour && places.get(neighbour.id);
    if (neighbour?.id === device) continue;
    found.set(`${device} ${counterpart}`, {
      id: `${device} ${counterpart}`,
      device,
      from,
      victim: neighbour && at ? { device: neighbour.id, at } : null,
      server: neighbour ? null : counterpart,
    });
  }
  return [...found.values()];
}

/** An arc that stops short of the mark of the device it hits. */
export function strike(from: Point, to: Point): Cubic[] {
  const size = length(minus(to, from)) || 1;
  return localCurve(from, along(from, to, Math.max(0.2, 1 - 27 / size)));
}

/** What is left of a cut cable: a short piece on the device, and the cut across it. */
export function stump(from: Point, gateway: Point): { cable: string; cut: string } {
  const points = sample(threadCurves(from, gateway, null), 6).slice(0, 10);
  const [last, before] = [points.at(-1) ?? from, points.at(-3) ?? from];
  const v = minus(last, before);
  const size = length(v) || 1;
  const [ux, uy] = [(v.x / size) * 12, (v.y / size) * 12];
  return {
    cable: `M${points.map(f).join("L")}`,
    cut: `M${f({ x: last.x - uy, y: last.y + ux })}L${f({ x: last.x + uy, y: last.y - ux })}`,
  };
}

/** Smooth line from link to link. */
export function chainPath(points: Point[]): string {
  const first = points[0];
  if (!first) return "";
  let path = `M${f(first)}`;
  for (let i = 1; i < points.length; i += 1) {
    const [a, b] = [points[i - 1] as Point, points[i] as Point];
    const [before, after] = [points[i - 2] ?? a, points[i + 1] ?? b];
    const k = 0.18;
    const c1 = { x: a.x + (b.x - before.x) * k, y: a.y + (b.y - before.y) * k };
    const c2 = { x: b.x - (after.x - a.x) * k, y: b.y - (after.y - a.y) * k };
    path += `C${f(c1)} ${f(c2)} ${f(b)}`;
  }
  return path;
}

/** The name of a server, or its address when nobody ever asked for it by name. */
export function peerName(flow: Flow): string | null {
  if (flow.peer.type !== "external") return null;
  // KALE learns nameless servers by network, "203.0.113.0/24". People want the address.
  return flow.peer.name.includes("/") || !flow.peer.name ? flow.ip : flow.peer.name;
}

/** The corner of a room with the most space for its name. */
export function labelSpot(zone: Zone, taken: Point[]): { at: Point; anchor: "start" | "end" } {
  const xs = zone.polygon.map((p) => p.x);
  const ys = zone.polygon.map((p) => p.y);
  const [left, right, top, bottom] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)];
  const spots = [bottom - 18, top + 32, (top + bottom) / 2 + 40].flatMap((y) => [
    { at: { x: left + 18, y }, anchor: "start" as const },
    { at: { x: right - 18, y }, anchor: "end" as const },
  ]);
  const room = (spot: (typeof spots)[number]) => {
    // The name covers a strip, not a point.
    const toward = spot.anchor === "start" ? 1 : -1;
    const strip = [0, 35, 70, 105].map((d) => ({ x: spot.at.x + toward * d, y: spot.at.y - 6 }));
    return Math.min(80, ...taken.flatMap((p) => strip.map((s) => length(minus(p, s)))));
  };
  return spots.reduce((best, spot) => (room(spot) > room(best) + 1 ? spot : best));
}

/** Where devices without a place start to queue, at the lower left corner of the plan. */
const QUEUE = { x: 50, y: 712, step: 52, pitch: 58, most: 12 } as const;

interface Placed {
  at: Map<string, Point>;
  waiting: Device[];
  /** Too many for one row with names. They stand in a block of marks instead. */
  crowded: boolean;
  /** Height of the topmost waiting device. */
  top: number;
}

/** Devices nobody placed yet wait at the lower left corner of the plan. */
export function placeDevices(devices: Device[]): Placed {
  const waiting = devices.filter((d) => !d.position);
  const crowded = waiting.length > QUEUE.most;
  const step = crowded ? QUEUE.pitch : QUEUE.step;
  const at = new Map<string, Point>();
  for (const device of devices) if (device.position) at.set(device.id, device.position);
  waiting.forEach((device, i) => {
    const column = Math.floor(i / QUEUE.most);
    at.set(device.id, { x: QUEUE.x + column * QUEUE.pitch, y: QUEUE.y - (i % QUEUE.most) * step });
  });
  return { at, waiting, crowded, top: QUEUE.y - (Math.min(waiting.length, QUEUE.most) - 1) * step };
}

/** "1–3, 6" */
export function numberRanges(numbers: number[]): string {
  const ranges: [number, number][] = [];
  for (const n of numbers) {
    const last = ranges.at(-1);
    if (last && n === last[1] + 1) last[1] = n;
    else ranges.push([n, n]);
  }
  return ranges.map(([a, b]) => (a === b ? `${a}` : b === a + 1 ? `${a}, ${b}` : `${a}–${b}`)).join(", ");
}
