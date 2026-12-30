// The house as an architect draws it, with everything that happens in it and on its network.
import { type MouseEvent, memo, useMemo, useRef } from "react";
import { useHouse } from "../api/store.ts";
import type { Device, Flow, Incident, Point, RadioNode, Snapshot, Zone } from "../api/types.ts";
import { useLang } from "../i18n.ts";
import { blockKey, blockOf, rank, stateKey } from "../lib/describe.ts";
import { useFormat } from "../lib/format.ts";
import { reasoning } from "../lib/waterfall.ts";
import { DeviceIcon, Glyph, SeverityMark } from "../parts/icons.tsx";
import { type DotLine, Dots } from "./Dots.tsx";
import {
  type Attack,
  attacksOf,
  buildHouse,
  chainPath,
  chainStops,
  curvePath,
  gatewayOf,
  Horizon,
  horizonPath,
  inside,
  labelSpot,
  localCurve,
  numberRanges,
  type Opening,
  peerName,
  placeDevices,
  sample,
  shortHost,
  strike,
  stump,
  threadCurves,
  threadWidth,
  VIEW,
  viewCone,
  type Wall,
  wallWidth,
} from "./geometry.ts";

export interface Layers {
  network: boolean;
  radio: boolean;
  sight: boolean;
}

interface Thread {
  id: string;
  device: string;
  path: string;
  points: Point[];
  out: number;
  in: number;
  flagged: boolean;
  local: boolean;
}

const VIEW_BOX = `${VIEW.x} ${VIEW.y} ${VIEW.width} ${VIEW.height}`;
const place = (p: Point) => ({
  left: `${((p.x - VIEW.x) / VIEW.width) * 100}%`,
  top: `${((p.y - VIEW.y) / VIEW.height) * 100}%`,
});

/** Local chatter below this rate is not worth a line. */
const LOCAL_FLOOR_BPS = 20_000;
const HORIZON_PLACES = 10;

function groupThreads(
  flows: Flow[],
  attacks: Attack[],
  at: Map<string, Point>,
  gateway: Point,
  horizon: Horizon,
  now: number,
) {
  const external = new Map<string, { device: string; server: string; out: number; in: number; flagged: boolean }>();
  const servers = new Map<string, { rate: number; flagged: boolean }>();
  const threads: Thread[] = [];
  for (const flow of flows) {
    const server = peerName(flow);
    const from = at.get(flow.device);
    if (!from) continue;
    if (server) {
      const key = `${flow.device} ${server}`;
      const known = external.get(key) ?? { device: flow.device, server, out: 0, in: 0, flagged: false };
      known.out += flow.bps_out;
      known.in += flow.bps_in;
      known.flagged ||= flow.flagged;
      external.set(key, known);
      const total = servers.get(server) ?? { rate: 0, flagged: false };
      total.rate += flow.bps_out + flow.bps_in;
      total.flagged ||= flow.flagged;
      servers.set(server, total);
    } else if (flow.peer.type === "device" && (flow.flagged || flow.bps_out + flow.bps_in > LOCAL_FLOOR_BPS)) {
      const to = at.get(flow.peer.id);
      if (!to) continue;
      const curves = localCurve(from, to);
      threads.push({
        id: `${flow.device} ${flow.peer.id} ${flow.port}`,
        device: flow.device,
        path: curvePath(curves),
        points: sample(curves),
        out: flow.bps_out,
        in: flow.bps_in,
        flagged: flow.flagged,
        local: true,
      });
    }
  }
  for (const { server } of attacks) {
    if (server) servers.set(server, { rate: servers.get(server)?.rate ?? 0, flagged: true });
  }
  const byWeight = [...servers].sort(
    ([a, x], [b, y]) => Number(y.flagged) - Number(x.flagged) || y.rate - x.rate || a.localeCompare(b),
  );
  const slots = horizon.assign(
    byWeight.map(([name]) => name),
    now,
    gateway,
  );
  for (const [key, flow] of external) {
    const slot = slots.get(flow.server);
    const from = at.get(flow.device) as Point;
    const curves = threadCurves(from, gateway, slot === undefined ? { x: gateway.x, y: -40 } : horizon.position(slot));
    threads.push({
      id: key,
      device: flow.device,
      path: curvePath(curves),
      points: sample(curves),
      out: flow.out,
      in: flow.in,
      flagged: flow.flagged,
      local: false,
    });
  }
  // The line of an attack stays after the traffic was stopped: this is where it was going.
  const trails = attacks.flatMap(({ id, from, victim, server }) => {
    if (victim) return [{ id, path: curvePath(strike(from, victim.at)), local: true }];
    const slot = server ? slots.get(server) : undefined;
    if (slot === undefined || external.get(id)?.flagged) return [];
    return [{ id, path: curvePath(threadCurves(from, gateway, horizon.position(slot))), local: false }];
  });
  const labels = byWeight
    .filter(([name]) => slots.has(name))
    .map(([name, total]) => ({ name, slot: slots.get(name) as number, flagged: total.flagged }));
  return { threads, trails, labels, hidden: byWeight.length - labels.length };
}

const Building = memo(function Building({ zones, walls, names }: { zones: Zone[]; walls: Wall[]; names: Named[] }) {
  return (
    <>
      <defs>
        <pattern id="ground" width="14" height="14" patternUnits="userSpaceOnUse">
          <circle cx="2" cy="2" r="1.1" className="ground-dot" />
          <circle cx="9" cy="9" r="1.1" className="ground-dot" />
        </pattern>
        <pattern id="mask" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <path d="M0 0V7" className="mask-line" />
        </pattern>
        <marker id="hit" viewBox="0 0 10 10" refX="6" refY="5" markerWidth="5" markerHeight="5" orient="auto">
          <path d="M0 0L10 5L0 10Z" className="trail-tip" />
        </marker>
        {zones.map((zone) => (
          <clipPath key={zone.id} id={`zone-${zone.id}`}>
            <polygon points={zone.polygon.map((p) => `${p.x},${p.y}`).join(" ")} />
          </clipPath>
        ))}
      </defs>
      {walls.map((wall) => (
        <line
          key={`${wall.a.x} ${wall.a.y} ${wall.b.x} ${wall.b.y}`}
          x1={wall.a.x}
          y1={wall.a.y}
          x2={wall.b.x}
          y2={wall.b.y}
          className="wall"
          strokeWidth={wallWidth(wall.outer)}
        />
      ))}
      {names.map((name) => (
        <text key={name.id} x={name.at.x} y={name.at.y} textAnchor={name.anchor} className="room-name">
          {name.text}
        </text>
      ))}
    </>
  );
});

interface Named {
  id: string;
  text: string;
  at: Point;
  anchor: "start" | "end";
}

/** A door or window with a sensor. Its leaf is where the real one is. */
function Leaf({ opening, open }: { opening: Opening; open: boolean }) {
  const { at, angle, width, kind } = opening;
  const half = width / 2;
  return (
    <g transform={`translate(${at.x} ${at.y}) rotate(${angle})`} className={`leaf leaf-${kind}`} data-open={open}>
      {kind === "window" ? (
        <>
          <path d={`M${-half} -4H${half}M${-half} 4H${half}`} className="pane-frame" />
          <g transform={`translate(${-half} 0)`}>
            <line x1="0" y1="0" x2={half} y2="0" className="swing" />
          </g>
          <g transform={`translate(${half} 0) rotate(180)`}>
            <line x1="0" y1="0" x2={half} y2="0" className="swing swing-back" />
          </g>
        </>
      ) : (
        <g transform={`translate(${-half} 0)`}>
          <path d={`M${width} 0A${width} ${width} 0 0 0 ${width * 0.26} ${-width * 0.966}`} className="swing-arc" />
          <line x1="0" y1="0" x2={width} y2="0" className="swing" />
        </g>
      )}
    </g>
  );
}

function Cone({ house, device }: { house: Snapshot; device: Device }) {
  const camera = house.cameras.find((c) => c.device === device.id);
  const cone =
    device.position &&
    viewCone(
      device.position,
      house.zones.find((z) => z.id === device.zone),
    );
  if (!camera || !cone || !device.position) return null;
  const look = camera.online ? camera.disposition : "offline";
  const { x, y } = device.position;
  const { axis } = cone;
  if (look === "blackout") {
    // A closed shutter in front of the lens.
    const [cx, cy] = [x + axis.x * 30, y + axis.y * 30];
    return (
      <path
        className="shutter"
        d={`M${cx - axis.y * 17} ${cy + axis.x * 17}L${cx + axis.y * 17} ${cy - axis.x * 17}`}
      />
    );
  }
  return (
    <g clipPath={device.zone ? `url(#zone-${device.zone})` : undefined} className={`cone cone-${look}`}>
      <path d={cone.path} className="cone-light" />
      {look === "mask_people" && <path d={cone.path} fill="url(#mask)" />}
    </g>
  );
}

function RadioRing(props: { node: RadioNode; at: Point; hub: Point | undefined; small: boolean }) {
  const { node, at, hub } = props;
  const r = props.small ? 10 : 25;
  const share = Math.max(0.02, Math.min(1, node.lqi / 255));
  const state = node.lost ? "lost" : node.degraded ? "weak" : "good";
  return (
    <g className={`radio radio-${state}`} data-small={props.small || undefined}>
      {hub && <line x1={hub.x} y1={hub.y} x2={at.x} y2={at.y} className="radio-link" />}
      <circle cx={at.x} cy={at.y} r={r} className="radio-track" />
      <circle
        cx={at.x}
        cy={at.y}
        r={r}
        className="radio-level"
        pathLength={1}
        strokeDasharray={`${share} 1`}
        transform={`rotate(-90 ${at.x} ${at.y})`}
      />
    </g>
  );
}

interface NodeProps {
  house: Snapshot;
  device: Device;
  at: Point;
  radio: RadioNode | undefined;
  selected: boolean;
  involved: boolean | null;
  /** Says its name although nobody asked, because its place says nothing. */
  named: boolean;
  onSelect: (id: string | null) => void;
}

/** Alerts stay visible on a device for a quarter of an hour. */
const ALERT_MS = 15 * 60_000;

function Node({ house, device, at, radio, selected, involved, named, onSelect }: NodeProps) {
  const language = useLang();
  const { t, pick } = language;
  const state = house.states[device.id] ?? device.state;
  const block = blockOf(house, device.id);
  const sounding = device.class === "siren" && house.siren_until !== null;
  const said = sounding ? "siren.on" : stateKey(device, state);
  const alerted = state.last_alert !== undefined && house.now - state.last_alert < ALERT_MS;
  const inWall = device.class === "contact_sensor" && device.position !== null;
  const waiting = device.position === null;
  const blockText = block && t(blockKey(block));
  const side = at.x < 220 ? "right" : at.x > 980 ? "left" : "middle";
  const spoken = [pick(device.name), blockText, said && t(said)].filter(Boolean).join(", ");
  return (
    <button
      type="button"
      className="node"
      style={place(at)}
      data-device={device.id}
      data-blocked={block?.kind.type}
      data-trust={device.trust}
      data-alert={alerted || undefined}
      data-involved={involved ?? undefined}
      data-in-wall={inWall || undefined}
      data-waiting={waiting || undefined}
      data-active={state.motion || sounding || undefined}
      aria-label={spoken}
      aria-pressed={selected}
      onClick={() => onSelect(selected ? null : device.id)}
    >
      {!inWall && <DeviceIcon kind={device.class} />}
      {block && (
        <span className="node-cut">
          <Glyph name="cut" size={16} />
        </span>
      )}
      <span className={`node-tip node-tip-${side} ${at.y < 150 ? "node-tip-below" : ""}`}>
        <strong>{pick(device.name)}</strong>
        {blockText && <span className="node-blocked">{blockText}</span>}
        {said && <span>{t(said)}</span>}
        {radio && <span>{t("plan.lqi", { lqi: Math.round(radio.lqi), base: Math.round(radio.baseline) })}</span>}
        {device.ip && <span>{device.ip}</span>}
      </span>
      {/* A lockdown cuts everybody. Naming them all would bury the plan. */}
      {((block && block.kind.type !== "lockdown") || named) && <span className="node-label">{pick(device.name)}</span>}
    </button>
  );
}

interface PlanProps {
  layers: Layers;
  incident: Incident | null;
  selected: string | null;
  highlight: number | null;
  onSelect: (id: string | null) => void;
  /** Name of the device that waits for a place, while the operator chooses one. */
  placing: string | null;
  onPlace: (spot: { position: Point; zone?: string } | null) => void;
}

export function Plan({ layers, incident, selected, highlight, onSelect, placing, onPlace }: PlanProps) {
  const house = useHouse();
  const { t, lang } = useLang();
  const { number } = useFormat();
  const horizon = useRef<Horizon>(null);
  horizon.current ??= new Horizon(HORIZON_PLACES);

  const { zones, devices, flows, now } = house;
  const { walls, openings } = useMemo(() => buildHouse(zones, devices), [zones, devices]);
  const { at, waiting, crowded, top } = useMemo(() => placeDevices(devices), [devices]);
  const names = useMemo(() => {
    // The names of waiting devices stretch to the right of their marks.
    const queued = (crowded ? [] : waiting).flatMap((device) => {
      const { x, y } = at.get(device.id) as Point;
      return [60, 120, 180].map((dx) => ({ x: x + dx, y }));
    });
    const taken = [...at.values(), ...queued];
    return zones
      .filter((z) => z.polygon.length > 2)
      .map((zone) => ({ id: zone.id, text: zone.name[lang], ...labelSpot(zone, taken) }));
  }, [zones, at, waiting, crowded, lang]);
  const gateway = useMemo(() => gatewayOf(devices), [devices]);
  const steps = useMemo(() => (incident ? reasoning(incident).steps : []), [incident]);
  const attacks = useMemo(() => attacksOf(devices, at, steps), [devices, at, steps]);
  const { threads, trails, labels, hidden } = useMemo(
    () => groupThreads(flows, attacks, at, gateway, horizon.current as Horizon, now),
    [flows, attacks, at, gateway, now],
  );
  const dots = useMemo<DotLine[]>(
    () =>
      layers.network
        ? threads.map(({ id, points, out, in: down, flagged }) => ({ id, points, out, in: down, flagged }))
        : [],
    [threads, layers.network],
  );
  const { stops, line } = useMemo(() => chainStops({ zones, devices }, at, steps), [zones, devices, at, steps]);
  const involved = new Set([
    ...stops.flatMap((s) => s.devices),
    ...attacks.flatMap((a) => (a.victim ? [a.victim.device] : [])),
  ]);
  const hub = devices.find((d) => d.class === "hub")?.position ?? undefined;
  const blocked = devices.filter((d) => blockOf(house, d.id));
  const inWalls = new Set(openings.map((o) => o.device));
  const moving = new Set(devices.filter((d) => house.states[d.id]?.motion).map((d) => d.zone));

  const pointAt = (event: MouseEvent<HTMLButtonElement>) => {
    // Without a pointer there is no place. Keyboard users choose a room in the editor instead.
    if (event.detail === 0) return onPlace(null);
    const box = event.currentTarget.getBoundingClientRect();
    const x = VIEW.x + ((event.clientX - box.left) / box.width) * VIEW.width;
    const y = VIEW.y + ((event.clientY - box.top) / box.height) * VIEW.height;
    const position = { x: Math.round(Math.min(1200, Math.max(0, x))), y: Math.round(Math.min(760, Math.max(0, y))) };
    const zone = zones.find((z) => inside(position, z.polygon));
    onPlace(zone ? { position, zone: zone.id } : { position });
  };

  return (
    <div className="plan" data-focus={incident ? rank(incident.severity) : undefined}>
      <svg viewBox={VIEW_BOX} className="plan-base" role="img" aria-label={t("plan.label")}>
        {zones.map((zone) => (
          <polygon
            key={zone.id}
            points={zone.polygon.map((p) => `${p.x},${p.y}`).join(" ")}
            className={`floor floor-${zone.kind}`}
            data-motion={moving.has(zone.id) || undefined}
          />
        ))}
        {layers.sight && devices.map((d) => <Cone key={d.id} house={house} device={d} />)}
        <Building zones={zones} walls={walls} names={names} />
        {openings.map((o) =>
          o.device ? (
            <Leaf key={o.device} opening={o} open={house.states[o.device]?.open === true} />
          ) : (
            <line
              key={`${o.at.x} ${o.at.y}`}
              x1={-o.width / 2}
              x2={o.width / 2}
              transform={`translate(${o.at.x} ${o.at.y}) rotate(${o.angle})`}
              className="sill"
            />
          ),
        )}
        <path d={horizonPath()} className="horizon" />
        {layers.radio &&
          house.radio.map((node) => {
            const spot = at.get(node.device);
            const small = inWalls.has(node.device);
            return spot && <RadioRing key={node.device} node={node} at={spot} hub={hub} small={small} />;
          })}
        {layers.network &&
          threads.map((thread) => (
            <path
              key={thread.id}
              d={thread.path}
              className="thread"
              data-flagged={thread.flagged || undefined}
              data-local={thread.local || undefined}
              data-chosen={thread.device === selected || undefined}
              strokeWidth={threadWidth(thread.out + thread.in) + (thread.flagged ? 1.4 : 0)}
            />
          ))}
        {trails.map((trail) => (
          <path
            key={trail.id}
            d={trail.path}
            className="trail"
            markerEnd={trail.local ? "url(#hit)" : undefined}
            data-trail={trail.id}
          />
        ))}
        {blocked.map((device) => {
          if (!device.position) return null;
          const { cable, cut } = stump(device.position, gateway);
          return (
            <g key={device.id} className="stump">
              <path d={cable} />
              <path d={cut} />
            </g>
          );
        })}
      </svg>
      <Dots lines={dots} />
      {incident && line.length > 1 && (
        <svg viewBox={VIEW_BOX} className="plan-chain" aria-hidden="true" key={incident.id}>
          <path d={chainPath(line)} pathLength={1} className="chain-line" />
        </svg>
      )}
      {labels.map(({ name, slot, flagged }) => {
        const spot = (horizon.current as Horizon).position(slot);
        return (
          <span
            key={name}
            className={`server ${slot % 2 ? "server-high" : ""}`}
            data-edge={slot === 0 ? "left" : slot === HORIZON_PLACES - 1 ? "right" : undefined}
            data-flagged={flagged || undefined}
            style={place(spot)}
            title={name}
          >
            {flagged && <SeverityMark severity="critical" size={12} />}
            {shortHost(name)}
          </span>
        );
      })}
      <span className="internet">
        {t("plan.internet")}
        {hidden > 0 && ` +${number(hidden)}`}
      </span>
      {zones.length === 0 && (
        <div className="plan-empty wide-only">
          <p>
            <strong>{t("plan.empty")}</strong>
          </p>
          <p>{t("plan.empty_hint")}</p>
        </div>
      )}
      {waiting.length > 0 && (
        <span className="dock-name" style={place({ x: 28, y: top - 70 })}>
          {t("plan.unplaced")}
        </span>
      )}
      {devices.map((device) => (
        <Node
          key={device.id}
          house={house}
          device={device}
          at={at.get(device.id) as Point}
          radio={layers.radio ? house.radio.find((r) => r.device === device.id) : undefined}
          selected={selected === device.id}
          involved={incident ? involved.has(device.id) : null}
          named={device.position === null && !crowded}
          onSelect={onSelect}
        />
      ))}
      {stops.map((stop) => (
        <span
          key={`${incident?.id} ${stop.at.x} ${stop.at.y}`}
          className="stop"
          data-lead={stop.leads.length > 0 || undefined}
          data-side={stop.at.x < gateway.x ? "left" : undefined}
          data-lit={(highlight !== null && stop.numbers.includes(highlight)) || undefined}
          style={{ ...place(stop.at), animationDelay: `${0.2 + (stop.numbers[0] ?? 1) * 0.45}s` }}
        >
          {numberRanges(stop.leads.length ? stop.leads : stop.numbers)}
        </span>
      ))}
      {placing && (
        <button
          type="button"
          className="placing"
          onClick={pointAt}
          onKeyDown={(event) => event.key === "Escape" && onPlace(null)}
        >
          <span>{t("device.placing", { name: placing })}</span>
        </button>
      )}
    </div>
  );
}
