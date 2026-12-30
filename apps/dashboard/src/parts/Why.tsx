// "Why did KALE raise the alarm?" as a staircase from the prior to the verdict.
import { useState } from "react";
import { useHouse } from "../api/store.ts";
import type { Evidence, Incident } from "../api/types.ts";
import { useLang } from "../i18n.ts";
import { deviceName } from "../lib/describe.ts";
import { useFormat } from "../lib/format.ts";
import { probability, reasoning, type Step, scaleOf } from "../lib/waterfall.ts";
import { Section } from "./controls.tsx";

export const FIRE_DB = 10;

/** Time, domain and device of one piece of evidence. */
export function EvidenceMeta({ item }: { item: Evidence }) {
  const house = useHouse();
  const language = useLang();
  const { t } = language;
  const format = useFormat();
  return (
    <span className="meta">
      <span className="meta-key">
        <span className={`key key-${item.domain}`} />
        {t(`domain.${item.domain}`)}
      </span>
      <time>{format.seconds(item.ts)}</time>
      {item.device && <span>{deviceName(house, item.device, language)}</span>}
      {item.count > 1 && <span>{t("why.count", { n: item.count })}</span>}
    </span>
  );
}

/** The other evidence for a link, folded away. */
export function MoreEvidence({ step }: { step: Step }) {
  const { t, pick } = useLang();
  const others = step.evidence.filter((e) => e !== step.lead);
  if (others.length === 0) return null;
  return (
    <details className="more">
      <summary>{t("why.more", { n: others.length })}</summary>
      <ul>
        {others.map((item) => (
          <li key={item.event_id}>
            {pick(item.summary)}
            <EvidenceMeta item={item} />
          </li>
        ))}
      </ul>
    </details>
  );
}

function Table({ incident }: { incident: Incident }) {
  const house = useHouse();
  const language = useLang();
  const { t, pick } = language;
  const format = useFormat();
  const { steps, context } = reasoning(incident);
  return (
    <table className="table">
      <thead>
        <tr>
          <th className="numeric">{t("why.link")}</th>
          <th>{t("why.time")}</th>
          <th>{t("why.evidence")}</th>
          <th>{t("devices.name")}</th>
          <th className="roomy-only">{t("why.domain")}</th>
          <th className="numeric">{t("why.weight")}</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td />
          <td />
          <td colSpan={3}>{t("why.prior")}</td>
          <td className="numeric">{format.signed(incident.prior_db)}</td>
        </tr>
        {steps.flatMap((step) =>
          step.evidence.map((item) => (
            <tr key={`${step.id} ${item.event_id}`}>
              <td className="numeric">{step.number}</td>
              <td>{format.seconds(item.ts)}</td>
              <td>{pick(item.summary)}</td>
              <td>{deviceName(house, item.device, language)}</td>
              <td className="roomy-only">{t(`domain.${item.domain}`)}</td>
              <td className="numeric">{format.signed(item.db)}</td>
            </tr>
          )),
        )}
        {context.map((c) => (
          <tr key={c.label.en}>
            <td />
            <td />
            <td colSpan={3}>{pick(c.label)}</td>
            <td className="numeric">{format.signed(c.db)}</td>
          </tr>
        ))}
        <tr>
          <td />
          <td />
          <td colSpan={3}>
            <strong>{t("why.sum")}</strong>
          </td>
          <td className="numeric">
            <strong>{format.signed(incident.score_db)}</strong>
          </td>
        </tr>
      </tbody>
    </table>
  );
}

function Stairs({ incident }: { incident: Incident }) {
  const { t, pick } = useLang();
  const format = useFormat();
  const { steps, context } = reasoning(incident);
  const [low, high] = scaleOf(incident, FIRE_DB);
  const at = (db: number) => `${((db - low) / (high - low)) * 100}%`;
  const span = (from: number, to: number) => ({
    left: at(Math.min(from, to)),
    right: `calc(100% - ${at(Math.max(from, to))})`,
  });
  const share = probability(incident.score_db);
  // Never "100 %": evidence makes things likely, not certain.
  const percent = share > 0.99 ? format.percent(Math.min(share, 0.999), 1) : format.percent(share);
  const domains = (["rf", "physical", "cyber"] as const).filter((d) =>
    steps.some((s) => s.segments.some((g) => g.domain === d)),
  );
  return (
    <div className="stairs">
      <ul className="legend">
        {domains.map((domain) => (
          <li key={domain}>
            <span className={`key key-${domain}`} />
            {t(`domain.${domain}`)}
          </li>
        ))}
        {context.length > 0 && (
          <li>
            <span className="key key-context" />
            {t("why.context")}
          </li>
        )}
      </ul>
      <ol>
        <li className="stair">
          <span className="stair-number" />
          <span className="stair-text">{t("why.prior")}</span>
          <span className="stair-track">
            <span className="stair-start" style={{ left: at(incident.prior_db) }} />
            <span className="stair-db" style={{ left: at(incident.prior_db) }}>
              {format.signed(incident.prior_db)}
            </span>
          </span>
        </li>
        {steps.map((step) => (
          <li key={step.id} className="stair" data-step={step.number}>
            <span className="stair-number">{step.number}</span>
            <div className="stair-text">
              <strong>{pick(step.label)}</strong>
              <p>{pick(step.lead.summary)}</p>
              <EvidenceMeta item={step.lead} />
              <MoreEvidence step={step} />
            </div>
            <span className="stair-track">
              {step.segments.map((part, i) => (
                <span
                  key={part.domain}
                  className={`stair-bar bar-${part.domain}`}
                  data-last={i === step.segments.length - 1 || undefined}
                  style={span(part.from, part.to)}
                />
              ))}
              <span className="stair-db" style={{ left: at(step.to) }}>
                {format.signed(step.db)}
              </span>
            </span>
          </li>
        ))}
        {context.map((c) => (
          <li key={c.label.en} className="stair">
            <span className="stair-number" />
            <span className="stair-text">{pick(c.label)}</span>
            <span className="stair-track">
              <span
                className="stair-bar bar-context"
                data-last
                data-down={c.db < 0 || undefined}
                style={span(c.from, c.to)}
              />
              <span className="stair-db" style={{ left: at(Math.max(c.from, c.to)) }}>
                {format.signed(c.db)}
              </span>
            </span>
          </li>
        ))}
        <li className="stair stair-total">
          <span className="stair-number" />
          <strong className="stair-text">{t("why.total", { p: percent })}</strong>
          <span className="stair-track">
            <span className="stair-start stair-end" style={{ left: at(incident.score_db) }} />
            <span className="stair-db" style={{ left: at(incident.score_db) }}>
              {format.signed(incident.score_db)}
            </span>
          </span>
        </li>
      </ol>
      <div className="stairs-threshold" aria-hidden="true">
        <span style={{ left: at(FIRE_DB) }}>
          <em>{t("why.threshold", { db: FIRE_DB })}</em>
        </span>
      </div>
    </div>
  );
}

export function Why({ incident }: { incident: Incident }) {
  const { t } = useLang();
  const [asTable, setAsTable] = useState(false);
  return (
    <Section
      title={t("why.title")}
      className="why"
      aside={
        <button type="button" className="button button-quiet" onClick={() => setAsTable(!asTable)}>
          {t(asTable ? "why.chart" : "why.table")}
        </button>
      }
    >
      <p className="quiet measure">{t("why.help")}</p>
      {asTable ? <Table incident={incident} /> : <Stairs incident={incident} />}
    </Section>
  );
}
