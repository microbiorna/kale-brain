// Hypotheses KALE is weighing right now. Most of them never reach the threshold, and that is the point.
import { useHouse } from "../api/store.ts";
import type { Chain } from "../api/types.ts";
import { useLang } from "../i18n.ts";
import { deviceName } from "../lib/describe.ts";
import { useFormat } from "../lib/format.ts";
import { Section } from "./controls.tsx";

/** The threshold sits at four fifths of the gauge, so there is room to go past it. */
const THRESHOLD_AT = 80;
const FLOOR_DB = -40;

export function gauge(score: number, fire: number): number {
  const share = (score - FLOOR_DB) / (fire - FLOOR_DB);
  return Math.min(100, Math.max(1.5, share * THRESHOLD_AT));
}

function Row({ chain }: { chain: Chain }) {
  const house = useHouse();
  const language = useLang();
  const { t, pick } = language;
  const format = useFormat();
  const subject = chain.scope.type === "device" ? deviceName(house, chain.scope.id, language) : null;
  const score = t("chains.score", { score: format.number(chain.score_db, 1), fire: format.number(chain.fire_db) });
  const met = chain.stages.filter((s) => s.satisfied);
  return (
    <li className="chain" data-fired={chain.fired || undefined}>
      <span className="chain-title">
        {pick(chain.title)}
        {subject && <span className="quiet"> {subject}</span>}
      </span>
      <meter
        className="unseen"
        aria-label={pick(chain.title)}
        min={FLOOR_DB}
        max={chain.fire_db}
        value={Math.min(chain.fire_db, chain.score_db)}
      >
        {score}
      </meter>
      <span className="chain-gauge" aria-hidden="true">
        <span className="chain-fill" style={{ width: `${gauge(chain.score_db, chain.fire_db)}%` }} />
        <span className="chain-mark" style={{ left: `${THRESHOLD_AT}%` }} />
      </span>
      <span className="chain-foot">
        <span>{met.map((s) => pick(s.label)).join(", ")}</span>
        <span className="numeric">{score}</span>
      </span>
    </li>
  );
}

export function Chains() {
  const { chains } = useHouse();
  const { t } = useLang();
  return (
    <Section title={t("chains.title")}>
      {chains.length === 0 ? (
        <p className="quiet">{t("chains.empty")}</p>
      ) : (
        <ul className="chains">
          {chains.slice(0, 5).map((chain) => (
            <Row key={`${chain.rule} ${chain.scope.type === "device" ? chain.scope.id : ""}`} chain={chain} />
          ))}
        </ul>
      )}
    </Section>
  );
}
