// The last minutes or hours in three lanes. Every mark is one sealed event.
import { type PointerEvent, useMemo, useRef, useState } from "react";
import { useHouse } from "../api/store.ts";
import type { KaleEvent } from "../api/types.ts";
import { useLang } from "../i18n.ts";
import { deviceName, rank, zoneName } from "../lib/describe.ts";
import { useFormat } from "../lib/format.ts";
import { useRemembered, useWidth } from "../lib/hooks.ts";
import { Link, navigate } from "../lib/router.tsx";
import { inRange, LANES, type Lane, RANGES, type RangeId, ticks } from "../lib/timeline.ts";
import { Segmented } from "./controls.tsx";
import { SeverityMark } from "./icons.tsx";

const LANE = 28;
const GAP = 2;
const TOP = 6;
const HEIGHT = TOP + LANES.length * (LANE + GAP) + 22;

const isRange = (value: unknown): value is RangeId => typeof value === "string" && value in RANGES;

export function Timeline() {
  const house = useHouse();
  const language = useLang();
  const { t, pick } = language;
  const format = useFormat();
  const [range, setRange] = useRemembered<RangeId>("range", "1h", isRange);
  const [chosen, setChosen] = useState<number | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const width = useWidth(box);

  const { now, timezone } = house;
  const start = now - RANGES[range] * 60_000;
  const events = useMemo(() => inRange(house.events, range, now), [house.events, range, now]);
  const x = (ts: number) => ((ts - start) / (now - start)) * width;
  const y = (event: KaleEvent) => TOP + LANES.indexOf(event.domain as Lane) * (LANE + GAP);
  const index = chosen === null ? -1 : events.findIndex((e) => e.id === chosen);
  const event = events[index];
  const spans = house.incidents.filter((i) => i.status !== "merged" && (i.closed_at ?? now) >= start);

  const follow = (pointer: PointerEvent<HTMLDivElement>) => {
    const rect = pointer.currentTarget.getBoundingClientRect();
    const [px, py] = [pointer.clientX - rect.left, pointer.clientY - rect.top];
    let best: { id: number; far: number } | null = null;
    for (const candidate of events) {
      const far = Math.hypot(x(candidate.ts) - px, (y(candidate) + LANE / 2 - py) * 0.6);
      if (!best || far < best.far) best = { id: candidate.id, far };
    }
    setChosen(best && best.far < 40 ? best.id : null);
  };
  const open = () => {
    if (event?.device) navigate({ view: "watch", device: event.device, incident: null });
  };
  const said = (e: KaleEvent) =>
    [format.seconds(e.ts), pick(e.summary), deviceName(house, e.device ?? null, language)].filter(Boolean).join(", ");

  return (
    <section className="timeline" aria-label={t("timeline.title")}>
      <header className="timeline-head">
        <h2>{t("timeline.title")}</h2>
        <span className="quiet">{t("timeline.count", { n: format.number(events.length) })}</span>
        <Segmented
          label={t("timeline.range")}
          hideLabel
          value={range}
          choices={(Object.keys(RANGES) as RangeId[]).map((id) => ({ value: id, label: t(`timeline.${id}`) }))}
          onChange={setRange}
        />
      </header>
      <div className="timeline-body">
        <ul className="lane-names">
          {LANES.map((lane) => (
            <li key={lane}>
              <span className={`key key-${lane}`} />
              {t(`domain.${lane}`)}
            </li>
          ))}
        </ul>
        <div className="lanes" ref={box} onPointerMove={follow} onPointerLeave={() => setChosen(null)}>
          {width > 0 && (
            <svg width={width} height={HEIGHT} aria-hidden="true">
              {LANES.map((lane, i) => (
                <rect key={lane} x="0" y={TOP + i * (LANE + GAP)} width={width} height={LANE} className="lane" />
              ))}
              {spans.map((incident) => {
                const from = Math.max(0, x(Math.min(incident.opened_at, ...incident.evidence.map((e) => e.ts))));
                const to = x(incident.closed_at ?? now);
                return (
                  <g key={incident.id} className={`span span-${incident.status}`}>
                    <rect x={from} y={TOP} width={Math.max(3, to - from)} height={LANES.length * (LANE + GAP) - GAP} />
                    <line x1={from} x2={Math.max(from + 3, to)} y1={TOP - 2} y2={TOP - 2} />
                  </g>
                );
              })}
              {ticks(range, now, timezone).map((at) => (
                <g key={at} transform={`translate(${x(at)} ${HEIGHT - 20})`}>
                  <line y1="0" y2="4" className="axis" />
                  {x(at) > 18 && x(at) < width - 18 && (
                    <text y="16" textAnchor="middle" className="axis-text">
                      {format.clock(at)}
                    </text>
                  )}
                </g>
              ))}
              {events.map((e) => {
                const weight = rank(e.severity);
                const tall = weight >= 3 ? LANE - 4 : weight === 2 ? LANE - 10 : 9;
                return (
                  <rect
                    key={e.id}
                    x={x(e.ts) - (weight >= 2 ? 1.5 : 1)}
                    y={y(e) + (LANE - tall) / 2}
                    width={weight >= 2 ? 3 : 2}
                    height={tall}
                    rx="1"
                    className={`mark mark-${e.domain}`}
                    data-weight={weight}
                  />
                );
              })}
              {event && <line x1={x(event.ts)} x2={x(event.ts)} y1={TOP - 4} y2={HEIGHT - 20} className="crosshair" />}
            </svg>
          )}
          {events.length === 0 && <p className="timeline-empty">{t("timeline.empty")}</p>}
          {events.length > 0 && (
            <input
              type="range"
              className="scrubber"
              min={0}
              max={events.length - 1}
              value={index < 0 ? events.length - 1 : index}
              aria-label={t("timeline.title")}
              aria-valuetext={said(event ?? (events.at(-1) as KaleEvent))}
              onChange={(change) => setChosen(events[Number(change.target.value)]?.id ?? null)}
              onClick={open}
              onKeyDown={(key) => key.key === "Enter" && open()}
              onBlur={() => setChosen(null)}
            />
          )}
          {event && (
            <div
              className="tip"
              style={{ left: Math.min(Math.max(x(event.ts), 130), width - 130), bottom: HEIGHT - 2 }}
            >
              <strong>{pick(event.summary)}</strong>
              <span className="tip-row">
                <SeverityMark severity={event.severity} size={12} />
                {t(`severity.${event.severity}`)}
                <span>{format.seconds(event.ts)}</span>
              </span>
              <span>{deviceName(house, event.device ?? null, language) ?? zoneName(house, event.zone, language)}</span>
            </div>
          )}
        </div>
      </div>
      {spans.length > 0 && (
        <ul className="span-links">
          {spans.map((incident) => (
            <li key={incident.id}>
              <Link to={{ view: "incidents", id: incident.id }}>
                <SeverityMark severity={incident.severity} size={12} />
                {format.clock(incident.opened_at)} {pick(incident.title)}
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
