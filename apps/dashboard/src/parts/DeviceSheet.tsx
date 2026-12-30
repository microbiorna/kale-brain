// Everything about one device: what it sees, whom it talks to, how it usually behaves, and its controls.
import { useEffect, useState } from "react";
import { ApiError, api } from "../api/client.ts";
import { useHouse } from "../api/store.ts";
import type { Device, Dna } from "../api/types.ts";
import { useLang } from "../i18n.ts";
import { actionText, blockOf, deviceName, findDevice, stateKey, zoneName } from "../lib/describe.ts";
import { useFormat } from "../lib/format.ts";
import { useCommand } from "../lib/notices.ts";
import { Link } from "../lib/router.tsx";
import { peerName } from "../plan/geometry.ts";
import { DeviceEditor } from "./DeviceEditor.tsx";
import { DeviceIcon, Glyph } from "./icons.tsx";

const CAMERAS = new Set(["ip_camera", "doorbell"]);

function LivePicture({ device }: { device: Device }) {
  const house = useHouse();
  const { t, pick } = useLang();
  const [source, setSource] = useState<string | null>(null);
  const [dark, setDark] = useState(false);
  const camera = house.cameras.find((c) => c.device === device.id);
  const online = camera?.online === true;
  const id = device.id;

  useEffect(() => {
    if (!online) return;
    let [alive, current]: [boolean, string | null] = [true, null];
    let timer: ReturnType<typeof setTimeout> | undefined;
    const load = async () => {
      const image = await api.cameraImage(id).catch(() => null);
      if (!alive) return;
      const next = image && URL.createObjectURL(image);
      setSource(next);
      setDark(!image);
      if (current) URL.revokeObjectURL(current);
      current = next;
      timer = setTimeout(load, 1000);
    };
    load();
    return () => {
      alive = false;
      clearTimeout(timer);
      if (current) URL.revokeObjectURL(current);
      setSource(null);
    };
  }, [id, online]);

  if (!camera) return null;
  const shown = online && !dark && source;
  return (
    <figure className="picture" data-dark={!shown || undefined}>
      {shown ? (
        <img src={source} alt={`${t("camera.live")}: ${pick(device.name)}`} />
      ) : (
        <div className="picture-dark">
          <Glyph name="shield" size={28} />
        </div>
      )}
      <figcaption>
        {!online
          ? t("camera.offline")
          : camera.disposition === "blackout"
            ? t("camera.dark")
            : camera.disposition === "mask_people"
              ? t("camera.masked")
              : t("camera.live")}
      </figcaption>
    </figure>
  );
}

/** A day of behaviour: the taller an hour, the more usual it is for this device to be busy. */
function Strand({ dna }: { dna: Dna }) {
  const { t } = useLang();
  const format = useFormat();
  const [hour, setHour] = useState<number | null>(null);
  const peak = Math.max(...dna.hours, 0.001);
  return (
    <figure className="strand">
      <figcaption>{t("dna.hours")}</figcaption>
      <div className="strand-bars">
        {dna.hours.map((share, h) => {
          const text = t("dna.hour", { h: String(h).padStart(2, "0"), p: format.percent(share) });
          return (
            <button
              // biome-ignore lint/suspicious/noArrayIndexKey: the index is the hour of the day
              key={h}
              type="button"
              className="strand-hour"
              aria-label={text}
              onPointerEnter={() => setHour(h)}
              onPointerLeave={() => setHour(null)}
              onFocus={() => setHour(h)}
              onBlur={() => setHour(null)}
            >
              <span style={{ height: `${Math.max(3, (share / peak) * 100)}%` }} />
              {hour === h && <em className="tip strand-tip">{text}</em>}
            </button>
          );
        })}
      </div>
      <div className="strand-axis" aria-hidden="true">
        {[0, 6, 12, 18].map((h) => (
          <span key={h}>{String(h).padStart(2, "0")}</span>
        ))}
        <span>24</span>
      </div>
    </figure>
  );
}

function Character({ device }: { device: Device }) {
  const { t } = useLang();
  const format = useFormat();
  const run = useCommand();
  const [dna, setDna] = useState<Dna | "none" | null>(null);
  const id = device.id;
  useEffect(() => {
    let alive = true;
    const load = () =>
      api.dna(id).then(
        (found) => alive && setDna(found),
        (error) => alive && error instanceof ApiError && error.status === 404 && setDna("none"),
      );
    load();
    const timer = setInterval(load, 10_000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [id]);
  if (dna === null) return null;
  if (dna === "none") return device.mac ? <p className="quiet">{t("dna.none")}</p> : null;
  return (
    <section className="character">
      <header className="section-head">
        <h2 className="minor">{t("devices.dna")}</h2>
        <span className="quiet">
          {dna.phase === "learning" ? t("dna.learning", { p: format.percent(dna.progress) }) : t("dna.active")}
        </span>
      </header>
      <Strand dna={dna} />
      <dl className="facts">
        <dt>{t("dna.destinations")}</dt>
        <dd>
          {dna.destinations.slice(0, 5).map(([name]) => (
            <span key={name}>{name}</span>
          ))}
        </dd>
        <dt>{t("dna.typical")}</dt>
        <dd>{format.bytes(dna.typical_bytes_out)}</dd>
        <dt>{t("dna.novelty")}</dt>
        <dd>{format.percent(dna.novelty, 1)}</dd>
        {dna.withheld > 0 && (
          <>
            <dt>{t("dna.withheld")}</dt>
            <dd>{format.number(dna.withheld)}</dd>
          </>
        )}
        {dna.ja4.length > 0 && (
          <>
            <dt>{t("dna.fingerprints")}</dt>
            <dd>
              {dna.ja4.slice(0, 2).map(([print]) => (
                <span key={print}>{print}</span>
              ))}
            </dd>
          </>
        )}
      </dl>
      <button type="button" className="button button-quiet" onClick={() => run({ type: "forget_dna", device: id })}>
        {t("dna.forget")}
      </button>
    </section>
  );
}

function Traffic({ device }: { device: Device }) {
  const house = useHouse();
  const language = useLang();
  const { t } = language;
  const format = useFormat();
  const run = useCommand();
  const flows = house.flows.filter((f) => f.device === device.id).slice(0, 6);
  const approve = (destination: string) => () => run({ type: "approve_destination", device: device.id, destination });
  return (
    <section>
      <h2 className="minor">{t("device.traffic")}</h2>
      {flows.length === 0 ? (
        <p className="quiet">{t("device.no_traffic")}</p>
      ) : (
        <ul className="flows">
          {flows.map((flow) => {
            const server = peerName(flow);
            const name = server ?? (flow.peer.type === "device" ? deviceName(house, flow.peer.id, language) : flow.ip);
            return (
              <li key={`${flow.ip} ${flow.port}`} data-flagged={flow.flagged || undefined}>
                <span className="flow-name">{name}</span>
                <span className="quiet numeric">
                  {format.rate(flow.bps_out)} {t("device.up")}, {format.rate(flow.bps_in)} {t("device.down")}
                </span>
                {flow.flagged && flow.peer.type === "external" && (
                  <button type="button" className="button button-quiet" onClick={approve(flow.peer.name)}>
                    {t("dna.approve")}
                  </button>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

interface SheetProps {
  id: string;
  onClose: () => void;
  /** Lets the operator point at the plan. Only where the plan is on screen. */
  onPlace?: () => void;
}

export function DeviceSheet({ id: wanted, onClose, onPlace }: SheetProps) {
  const house = useHouse();
  const language = useLang();
  const { t, pick } = language;
  const format = useFormat();
  const run = useCommand();
  const [editing, setEditing] = useState(false);
  const device = findDevice(house, wanted);
  if (!device) return null;
  const { id } = device;
  const block = blockOf(house, id);
  const said = stateKey(device, house.states[id]);
  const reachable = device.mac !== null || device.ip !== null;
  const facts: [string, string | null][] = [
    [t("devices.address"), [device.ip, device.mac].filter(Boolean).join(", ") || t("device.no_address")],
    [t("device.vendor"), device.vendor],
    [t("device.first_seen"), device.first_seen ? format.full(device.first_seen) : null],
  ];
  return (
    <article className="sheet" data-device-sheet={id}>
      <header className="sheet-head">
        <DeviceIcon kind={device.class} size={30} />
        <h1 className="sheet-title">{pick(device.name)}</h1>
        <button type="button" className="icon-button" aria-label={t("device.close")} onClick={onClose}>
          <Glyph name="close" />
        </button>
      </header>
      <p className="sheet-line">
        {[zoneName(house, device.zone, language), said && t(said), t(`trust.${device.trust}`)]
          .filter(Boolean)
          .map((part) => (
            <span key={part}>{part}</span>
          ))}
      </p>
      {block && (
        <div className="sheet-block">
          <Glyph name="cut" />
          <span>
            <strong>{actionText(block.kind, language)}</strong>
            <span className="meta">
              {block.expires_at
                ? t("blocks.left", { time: format.duration(block.expires_at - house.now) })
                : t("blocks.forever")}
            </span>
          </span>
          <button type="button" className="button" onClick={() => run({ type: "release", action: block.id })}>
            {t("blocks.release")}
          </button>
        </div>
      )}
      <div className="sheet-buttons">
        {device.trust === "admin" ? (
          <p className="quiet">{t("device.protected")}</p>
        ) : (
          reachable &&
          !block && (
            <>
              <button
                type="button"
                className="button"
                onClick={() => run({ type: "enforce", action: { type: "block_internet" }, device: id })}
              >
                {t("device.cut")}
              </button>
              <button
                type="button"
                className="button button-alarm"
                onClick={() => run({ type: "enforce", action: { type: "quarantine" }, device: id })}
              >
                <Glyph name="cut" size={18} />
                {t("device.isolate")}
              </button>
            </>
          )
        )}
        {device.trust === "unknown" && (
          <button
            type="button"
            className="button"
            onClick={() => run({ type: "set_trust", device: id, trust: "trusted" })}
          >
            {t("trust.approve")}
          </button>
        )}
        {device.trust === "trusted" && (
          <button
            type="button"
            className="button button-quiet"
            onClick={() => run({ type: "set_trust", device: id, trust: "unknown" })}
          >
            {t("trust.revoke")}
          </button>
        )}
        {!editing && (
          <button type="button" className="button button-quiet" onClick={() => setEditing(true)}>
            {t("device.edit")}
          </button>
        )}
        {onPlace ? (
          <button type="button" className="button button-quiet" onClick={onPlace}>
            {t("device.place")}
          </button>
        ) : (
          <Link className="button button-quiet" to={{ view: "watch", device: id, incident: null }}>
            {t("device.show")}
          </Link>
        )}
      </div>
      {editing && <DeviceEditor device={device} onDone={() => setEditing(false)} />}
      {CAMERAS.has(device.class) && <LivePicture device={device} />}
      {reachable && <Traffic device={device} />}
      <Character key={id} device={device} />
      <dl className="facts">
        {facts
          .filter(([, value]) => value)
          .map(([label, value]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
      </dl>
    </article>
  );
}
