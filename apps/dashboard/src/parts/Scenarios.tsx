// Attacks on the digital twin, played live, and the drill that tests the loaded rules.
import { useEffect, useState } from "react";
import { api } from "../api/client.ts";
import { useHouse } from "../api/store.ts";
import type { ScenarioInfo, ScenarioReport, ScenarioStatus } from "../api/types.ts";
import { useLang } from "../i18n.ts";
import { useFormat } from "../lib/format.ts";
import { announce, explain } from "../lib/notices.ts";
import { Section } from "./controls.tsx";
import { Glyph } from "./icons.tsx";

/** The end-to-end tests ask for faster playback in the address: ?speed=8 */
function playbackSpeed(): number {
  const asked = Number(new URLSearchParams(window.location.search).get("speed"));
  return asked > 0 ? asked : 1;
}

function Report({ report }: { report: ScenarioReport }) {
  const { t, pick } = useLang();
  const format = useFormat();
  const facts = [
    report.detected_after_s !== null && t("scenario.detected", { s: format.number(report.detected_after_s) }),
    report.contained_after_s !== null && t("scenario.contained", { s: format.number(report.contained_after_s) }),
    t("scenario.signals", { n: format.number(report.signals) }),
  ].filter((fact) => fact !== false);
  return (
    <div className="report" data-passed={report.passed}>
      <p>
        <strong>{t(report.passed ? "scenario.passed" : "scenario.failed")}</strong> {format.list(facts)}.
      </p>
      <ul className="checks">
        {report.checks.map((check) => (
          <li key={check.name.en} data-passed={check.passed}>
            <Glyph name={check.passed ? "check" : "close"} size={16} />
            {pick(check.name)}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Playing({ status, info }: { status: ScenarioStatus; info: ScenarioInfo | undefined }) {
  const { t, pick } = useLang();
  const format = useFormat();
  const phase = {
    approaching: t("scenario.approaching", { time: format.clock(status.starts_at) }),
    running: t("scenario.running"),
    finished: t("scenario.finished"),
  }[status.phase];
  return (
    <div className="playing" data-phase={status.phase}>
      <p>
        {info && <strong>{pick(info.title)}</strong>} <span className="quiet">{phase}</span>
      </p>
      {status.phase !== "finished" && (
        <progress max={1} value={status.progress} aria-label={phase}>
          {format.number(status.progress * 100)} %
        </progress>
      )}
      {status.report && <Report report={status.report} />}
    </div>
  );
}

export function Scenarios() {
  const { scenario } = useHouse();
  const language = useLang();
  const { t, pick } = language;
  const [all, setAll] = useState<ScenarioInfo[]>([]);
  useEffect(() => {
    api.scenarios().then(setAll, (error) => announce("bad", explain(error, language)));
  }, [language]);
  const busy = scenario !== null && scenario.phase !== "finished";
  const start = (info: ScenarioInfo) =>
    api.startScenario(info.id, playbackSpeed()).catch((error) => announce("bad", explain(error, language)));
  return (
    <Section title={t("scenario.title")} className="scenarios">
      <p className="quiet">{t("scenario.lead")}</p>
      {scenario && <Playing status={scenario} info={all.find((s) => s.id === scenario.scenario)} />}
      <ul className="scenario-list">
        {all.map((info) => (
          <li key={info.id}>
            <details>
              <summary>{pick(info.title)}</summary>
              <p className="quiet">{pick(info.story)}</p>
            </details>
            <button
              type="button"
              className="button"
              data-scenario={info.id}
              aria-label={`${t("scenario.start")}: ${pick(info.title)}`}
              disabled={busy}
              onClick={() => start(info)}
            >
              <Glyph name="play" size={16} />
              {t("scenario.start")}
            </button>
          </li>
        ))}
      </ul>
    </Section>
  );
}

export function Drill() {
  const language = useLang();
  const { t, pick } = language;
  const [reports, setReports] = useState<ScenarioReport[] | null>(null);
  const [running, setRunning] = useState(false);
  const start = async () => {
    setRunning(true);
    try {
      setReports(await api.drill());
    } catch (error) {
      announce("bad", explain(error, language));
    } finally {
      setRunning(false);
    }
  };
  return (
    <Section title={t("drill.title")}>
      <p className="quiet">{t("drill.lead")}</p>
      <button type="button" className="button" disabled={running} onClick={start}>
        {t(running ? "drill.running" : "drill.start")}
      </button>
      {reports?.map((report) => (
        <details key={report.scenario} className="drill-report">
          <summary data-passed={report.passed}>
            <Glyph name={report.passed ? "check" : "close"} size={16} />
            {pick(report.title)}
          </summary>
          <Report report={report} />
        </details>
      ))}
    </Section>
  );
}
