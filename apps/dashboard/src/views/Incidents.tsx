// Every alarm KALE ever raised, with the full reasoning, and the raw event log behind it.
import { useState } from "react";
import { api } from "../api/client.ts";
import { useHouse } from "../api/store.ts";
import type { Domain, Incident } from "../api/types.ts";
import { useLang } from "../i18n.ts";
import { deviceName, isActive, zoneName } from "../lib/describe.ts";
import { useFormat } from "../lib/format.ts";
import { useCommand } from "../lib/notices.ts";
import { Link } from "../lib/router.tsx";
import { LANES } from "../lib/timeline.ts";
import { ActionList } from "../parts/Actions.tsx";
import { Section, Segmented } from "../parts/controls.tsx";
import { Glyph, SeverityMark } from "../parts/icons.tsx";
import { Why } from "../parts/Why.tsx";

function Detail({ incident }: { incident: Incident }) {
  const house = useHouse();
  const language = useLang();
  const { t, pick } = language;
  const format = useFormat();
  const run = useCommand();
  const close = (falseAlarm: boolean) =>
    run({ type: "close_incident", incident: incident.id, false_alarm: falseAlarm });
  const subject = incident.scope.type === "device" ? deviceName(house, incident.scope.id, language) : null;
  return (
    <article className="incident" data-incident={incident.id} data-status={incident.status}>
      <p className="verdict">
        <SeverityMark severity={incident.severity} size={18} />
        <strong>{t(`severity.${incident.severity}`)}</strong>
        <span>{t(`status.${incident.status}`)}</span>
        <span>{t("incidents.opened", { date: format.full(incident.opened_at) })}</span>
        {incident.closed_at && <span>{t("incidents.closed", { date: format.full(incident.closed_at) })}</span>}
      </p>
      <h1>{pick(incident.title)}</h1>
      <p className="measure">
        {subject && <strong>{subject}. </strong>}
        {pick(incident.why)}
      </p>
      {incident.absorbed.length > 0 && (
        <p className="quiet">{t("incidents.absorbed", { ids: format.list(incident.absorbed) })}</p>
      )}
      {incident.merged_into && (
        <p>
          <Link to={{ view: "incidents", id: incident.merged_into }}>
            {t("incidents.merged", { id: incident.merged_into })}
          </Link>
        </p>
      )}
      <p className="situation-buttons">
        <Link className="button" to={{ view: "watch", device: null, incident: incident.id }}>
          {t("incidents.show")}
        </Link>
        <a className="button" href={api.bundleUrl(incident.id)} download>
          <Glyph name="download" size={18} />
          {t("incidents.export")}
        </a>
        {isActive(incident) && (
          <>
            <button type="button" className="button" onClick={() => close(false)}>
              {t("incidents.resolve")}
            </button>
            <button type="button" className="button button-quiet" onClick={() => close(true)}>
              {t("incidents.dismiss")}
            </button>
          </>
        )}
      </p>
      <Why incident={incident} />
      <div className="incident-columns">
        <Section title={t("actions.title")}>
          <ActionList records={incident.actions} />
        </Section>
        <Section title={t("incidents.stages")}>
          <ul className="checks">
            {incident.stages.map((stage) => (
              <li key={stage.id} data-passed={stage.satisfied}>
                <Glyph name={stage.satisfied ? "check" : "close"} size={16} />
                {pick(stage.label)}
              </li>
            ))}
          </ul>
          {incident.attack.length > 0 && (
            <p className="quiet">
              {t("incidents.attack")}: {incident.attack.join(", ")}
            </p>
          )}
        </Section>
      </div>
    </article>
  );
}

const LOG_PAGE = 60;

function Log() {
  const house = useHouse();
  const language = useLang();
  const { t, pick } = language;
  const format = useFormat();
  const [domain, setDomain] = useState<Domain | "all">("all");
  const [length, setLength] = useState(LOG_PAGE);
  const matching = house.events.filter((e) => domain === "all" || e.domain === domain);
  const events = matching.slice(-length).reverse();
  return (
    <Section
      title={t("incidents.log")}
      className="log"
      aside={
        <Segmented<Domain | "all">
          label={t("devices.filter")}
          hideLabel
          value={domain}
          choices={[
            { value: "all", label: t("incidents.log_all") },
            ...[...LANES, "system" as const].map((d) => ({ value: d, label: t(`domain.${d}`) })),
          ]}
          onChange={setDomain}
        />
      }
    >
      <table className="table">
        <thead>
          <tr>
            <th>{t("why.time")}</th>
            <th>{t("ledger.kind.event")}</th>
            <th>{t("devices.name")}</th>
            <th className="roomy-only">{t("devices.where")}</th>
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.id}>
              <td className="nowrap">{format.seconds(event.ts)}</td>
              <td>
                <span className="log-what">
                  <SeverityMark severity={event.severity} size={12} />
                  <span className={`key key-${event.domain}`} role="img" aria-label={t(`domain.${event.domain}`)} />
                  {pick(event.summary)}
                </span>
              </td>
              <td>{deviceName(house, event.device ?? null, language)}</td>
              <td className="roomy-only">{zoneName(house, event.zone, language)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {matching.length > length && (
        <button type="button" className="button button-quiet" onClick={() => setLength(length + LOG_PAGE)}>
          {t("incidents.log_older")}
        </button>
      )}
    </Section>
  );
}

/** What the loaded rules look for, in the words of the rules. */
function Rules() {
  const { rules } = useHouse();
  const { t, pick } = useLang();
  return (
    <details className="rules">
      <summary>
        <h2>{t("incidents.rules")}</h2>
      </summary>
      <ul>
        {rules.map((rule) => (
          <li key={rule.id}>
            <SeverityMark severity={rule.severity} size={16} />
            <div>
              <strong>{pick(rule.title)}</strong>
              <p>{pick(rule.why)}</p>
              <span className="meta">
                <span>{t(`severity.${rule.severity}`)}</span>
                <span>{rule.id}</span>
                {rule.attack.length > 0 && <span>{`${t("incidents.attack")} ${rule.attack.join(", ")}`}</span>}
              </span>
            </div>
          </li>
        ))}
      </ul>
    </details>
  );
}

export function Incidents({ id }: { id: string | null }) {
  const house = useHouse();
  const { t, pick } = useLang();
  const format = useFormat();
  const all = [...house.incidents].reverse();
  const shown = all.find((i) => i.id === id) ?? null;
  return (
    <div className="split" data-detail={shown ? true : undefined}>
      <nav className="split-list" aria-label={t("incidents.list")}>
        <h1 className="page-title">{t("nav.incidents")}</h1>
        {all.length === 0 ? (
          <p className="quiet">{t("incidents.empty")}</p>
        ) : (
          <ul>
            {all.map((incident) => (
              <li key={incident.id}>
                <Link
                  to={{ view: "incidents", id: incident.id }}
                  className="list-row"
                  aria-current={incident.id === id || undefined}
                >
                  <SeverityMark severity={incident.severity} size={16} />
                  <span>
                    {pick(incident.title)}
                    <span className="meta">
                      <time>{format.full(incident.opened_at)}</time>
                      <span>{t(`status.${incident.status}`)}</span>
                    </span>
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </nav>
      <div className="split-detail">
        {shown ? (
          <>
            <Link className="button button-quiet split-back" to={{ view: "incidents", id: null }}>
              <Glyph name="back" size={18} />
              {t("incidents.back")}
            </Link>
            <Detail key={shown.id} incident={shown} />
          </>
        ) : (
          all.length > 0 && <p className="quiet split-hint">{t("incidents.pick")}</p>
        )}
        {!shown && <Rules />}
        {!shown && <Log />}
      </div>
    </div>
  );
}
