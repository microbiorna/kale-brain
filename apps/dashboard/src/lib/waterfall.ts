// The arithmetic behind "why": how a hypothesis went from unlikely to certain. Evidence is grouped
// by the links of the chain, because three links tell the story better than sixteen signals.
import type { Domain, Evidence, Incident, Text } from "../api/types.ts";

export interface Segment {
  domain: Domain;
  from: number;
  to: number;
}

/** One link of the chain, numbered in the order in which the links appeared. */
export interface Step {
  number: number;
  id: string;
  label: Text;
  /** In the order it happened. */
  evidence: Evidence[];
  /** The strongest piece of evidence speaks for the link. */
  lead: Evidence;
  db: number;
  from: number;
  to: number;
  segments: Segment[];
}

export interface Circumstance {
  label: Text;
  db: number;
  from: number;
  to: number;
}

export interface Reasoning {
  steps: Step[];
  context: Circumstance[];
}

export function reasoning(incident: Incident): Reasoning {
  let level = incident.prior_db;
  const climb = (db: number) => {
    const from = level;
    level += db;
    return { from, to: level };
  };
  const links = incident.stages
    .map((stage) => {
      const evidence = incident.evidence
        .filter((e) => e.stage === stage.id)
        .sort((a, b) => a.ts - b.ts || a.event_id - b.event_id);
      return { stage, evidence, first: evidence[0] };
    })
    .filter((link) => link.first !== undefined)
    .sort((a, b) => (a.first?.ts ?? 0) - (b.first?.ts ?? 0));
  const steps = links.map(({ stage, evidence }, i) => {
    const start = level;
    const byDomain = new Map<Domain, number>();
    for (const e of evidence) byDomain.set(e.domain, (byDomain.get(e.domain) ?? 0) + e.db);
    const segments = [...byDomain].map(([domain, db]) => ({ domain, ...climb(db) }));
    return {
      number: i + 1,
      id: stage.id,
      label: stage.label,
      evidence,
      lead: evidence.reduce((best, e) => (e.db > best.db ? e : best)),
      db: level - start,
      from: start,
      to: level,
      segments,
    };
  });
  const context = incident.context.map((c) => ({ label: c.label, db: c.db, ...climb(c.db) }));
  return { steps, context };
}

/** Lower and upper end of the scale, on round tens, with the threshold always inside. */
export function scaleOf(incident: Incident, threshold: number): [number, number] {
  const { steps, context } = reasoning(incident);
  const levels = [incident.prior_db, incident.score_db, threshold, 0];
  for (const part of [...steps, ...context]) levels.push(part.from, part.to);
  return [Math.floor(Math.min(...levels) / 10) * 10, Math.ceil((Math.max(...levels) + 2) / 10) * 10];
}

/** 10 dB means ten to one. */
export function probability(db: number): number {
  const odds = 10 ** (db / 10);
  return odds / (1 + odds);
}
