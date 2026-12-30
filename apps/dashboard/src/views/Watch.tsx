// The watch: the house on the left, what matters about it on the right, the last hour below.
import { useEffect, useRef, useState } from "react";
import { useHouse } from "../api/store.ts";
import type { Incident } from "../api/types.ts";
import { useLang } from "../i18n.ts";
import { activeIncidents, deviceName, isActive, isRehearsal } from "../lib/describe.ts";
import { useFormat } from "../lib/format.ts";
import { useRemembered } from "../lib/hooks.ts";
import { useCommand } from "../lib/notices.ts";
import { Link, navigate, type Route } from "../lib/router.tsx";
import { reasoning } from "../lib/waterfall.ts";
import { ActionList, Blocks } from "../parts/Actions.tsx";
import { Chains } from "../parts/Chains.tsx";
import { DeviceSheet } from "../parts/DeviceSheet.tsx";
import { HouseControls, ManualControls, Trackers } from "../parts/HouseControls.tsx";
import { SeverityMark } from "../parts/icons.tsx";
import { Drill, Scenarios } from "../parts/Scenarios.tsx";
import { Timeline } from "../parts/Timeline.tsx";
import { EvidenceMeta, MoreEvidence } from "../parts/Why.tsx";
import { type Layers, Plan } from "../plan/Plan.tsx";

const isLayers = (value: unknown): value is Layers =>
  typeof value === "object" && value !== null && ["network", "radio", "sight"].every((k) => k in value);

function Calm() {
  const house = useHouse();
  const { t } = useLang();
  const format = useFormat();
  const home = house.residents_home;
  // Without anybody's phone to go by, KALE does not know who is home and does not pretend to.
  const who =
    home.length > 0
      ? ` ${t(home.length === 1 ? "home.one" : "home.many", { names: format.list(home) })}`
      : house.mode === "away"
        ? ` ${t("home.nobody")}`
        : "";
  const lockdown = house.blocks.find((b) => b.kind.type === "lockdown");
  const watching = house.chains.some((c) => c.score_db > 0 && !c.fired);
  const seeing = house.cameras.filter((c) => c.online && c.disposition === "clear").length;
  const trial = !house.demo && house.drivers.length > 0 && house.drivers.every((d) => d === "dry-run");
  if (lockdown) {
    const n = format.number(lockdown.devices.length);
    const { expires_at: end } = lockdown;
    if (isRehearsal(lockdown)) {
      return (
        <header className="situation" data-tone="calm">
          <h1>{t("kill.trial")}.</h1>
          <p className="quiet">{t("kill.trial_lead", { n })}</p>
        </header>
      );
    }
    return (
      <header className="situation" data-tone="lockdown">
        <h1>
          {t("kill.active")}.{who}
        </h1>
        <p className="quiet">
          {end ? t("kill.lead", { n, time: format.duration(end - house.now) }) : t("kill.lead_forever", { n })}
        </p>
      </header>
    );
  }
  return (
    <header className="situation" data-tone="calm">
      <h1>
        {t(watching ? "calm.watching" : "calm.title")}.{who}
      </h1>
      <p className="quiet">
        {house.night && `${t("calm.night")} `}
        {house.cameras.length > 0 &&
          (house.shield_active
            ? t("calm.shield")
            : seeing > 0
              ? t("calm.cameras", { n: format.number(seeing) })
              : t("calm.no_picture"))}
        {trial && ` ${t("calm.trial")}`}
      </p>
      {/* On a small screen the plan scrolls sideways and has no room for words. */}
      {house.zones.length === 0 && (
        <p className="quiet narrow-only">
          {t("plan.empty")}. {t("plan.empty_hint")}
        </p>
      )}
    </header>
  );
}

function Alarm({
  incident,
  others,
  onPoint,
}: {
  incident: Incident;
  others: number;
  onPoint: (n: number | null) => void;
}) {
  const { siren_until: siren } = useHouse();
  const { t, pick } = useLang();
  const format = useFormat();
  const run = useCommand();
  return (
    <article className="situation" data-tone="alarm" data-incident={incident.id} data-rule={incident.rule}>
      <p className="verdict">
        <SeverityMark severity={incident.severity} size={18} />
        <strong>{t(`severity.${incident.severity}`)}</strong>
        <span>{t(`status.${incident.status}`)}</span>
        <time>{format.seconds(incident.opened_at)}</time>
      </p>
      <h1>{pick(incident.title)}</h1>
      <p className="measure">{pick(incident.why)}</p>
      <h2>{t("why.title")}</h2>
      <ol className="links">
        {reasoning(incident).steps.map((step) => (
          <li key={step.id} onPointerEnter={() => onPoint(step.number)} onPointerLeave={() => onPoint(null)}>
            <span className="stop-number">{step.number}</span>
            <div>
              <strong>{pick(step.label)}</strong>
              <p>{pick(step.lead.summary)}</p>
              <EvidenceMeta item={step.lead} />
              <MoreEvidence step={step} />
            </div>
          </li>
        ))}
      </ol>
      <h2>{t("actions.title")}</h2>
      <ActionList records={incident.actions} />
      <p className="situation-buttons">
        {siren !== null && (
          <button type="button" className="button button-alarm" onClick={() => run({ type: "silence_siren" })}>
            {t("siren.silence")}
          </button>
        )}
        <Link className="button" to={{ view: "incidents", id: incident.id }}>
          {t("incidents.open")}
        </Link>
        {isActive(incident) && (
          <button
            type="button"
            className="button button-quiet"
            onClick={() => run({ type: "close_incident", incident: incident.id, false_alarm: false })}
          >
            {t("incidents.resolve")}
          </button>
        )}
        {others > 0 && (
          <Link className="button button-quiet" to={{ view: "incidents", id: null }}>
            {t("incident.more", { n: others })}
          </Link>
        )}
      </p>
    </article>
  );
}

export function Watch({ route }: { route: Extract<Route, { view: "watch" }> }) {
  const house = useHouse();
  const language = useLang();
  const { t } = language;
  const [layers, setLayers] = useRemembered<Layers>("layers", { network: true, radio: true, sight: true }, isLayers);
  const [highlight, setHighlight] = useState<number | null>(null);
  const [placing, setPlacing] = useState<string | null>(null);
  const run = useCommand();
  const active = activeIncidents(house.incidents);
  const incident = house.incidents.find((i) => i.id === route.incident) ?? active[0] ?? null;
  const select = (device: string | null) => navigate({ view: "watch", device, incident: route.incident }, true);

  // An alarm appears at the top of the column. Whoever has scrolled down must not miss it.
  const side = useRef<HTMLDivElement>(null);
  const alarm = route.device ? null : incident?.id;
  useEffect(() => {
    const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (alarm) side.current?.scrollTo({ top: 0, behavior: still ? "auto" : "smooth" });
  }, [alarm]);

  return (
    <div className="watch">
      <div className="watch-plan">
        <fieldset className="layers">
          <legend className="unseen">{t("plan.layers")}</legend>
          {(["network", "radio", "sight"] as const).map((layer) => (
            <label key={layer}>
              <input
                type="checkbox"
                checked={layers[layer]}
                onChange={(event) => setLayers({ ...layers, [layer]: event.target.checked })}
              />
              <span className={`layer-key layer-key-${layer}`} />
              {t(`plan.${layer}`)}
            </label>
          ))}
        </fieldset>
        <div className="plan-frame">
          <Plan
            layers={layers}
            incident={incident}
            selected={route.device}
            highlight={highlight}
            onSelect={select}
            placing={placing && deviceName(house, placing, language)}
            onPlace={(patch) => {
              if (placing && patch) run({ type: "update_device", device: placing, patch });
              setPlacing(null);
            }}
          />
        </div>
      </div>
      <div className="watch-side" ref={side}>
        {route.device ? (
          <DeviceSheet
            key={route.device}
            id={route.device}
            onClose={() => select(null)}
            onPlace={() => setPlacing(route.device)}
          />
        ) : (
          <>
            {incident ? (
              <Alarm
                incident={incident}
                others={active.filter((i) => i.id !== incident.id).length}
                onPoint={setHighlight}
              />
            ) : (
              <Calm />
            )}
            <HouseControls />
            <ManualControls />
            <div className="console">
              <Chains />
              <Blocks />
              <Trackers />
              {house.demo ? <Scenarios /> : <Drill />}
            </div>
          </>
        )}
      </div>
      <Timeline />
    </div>
  );
}
