import { describe, expect, test } from "bun:test";
import { breakIn, incidentOf } from "../fixtures.ts";
import { probability, reasoning, scaleOf } from "./waterfall.ts";

describe("reasoning", () => {
  test("prior, links and circumstances add up to the score of the engine", () => {
    for (const incident of breakIn.incidents) {
      const { steps, context } = reasoning(incident);
      const last = context.at(-1) ?? steps.at(-1);
      expect(last?.to).toBeCloseTo(incident.score_db, 6);
      let level = incident.prior_db;
      for (const part of [...steps, ...context]) {
        expect(part.from).toBeCloseTo(level, 6);
        level = part.to;
      }
    }
  });

  test("a break-in reads as three links in the order they appeared", () => {
    const { steps } = reasoning(incidentOf("KC-001"));
    expect(steps.map((s) => s.id)).toEqual(["rf_suppression", "eyes_blinded", "breach"]);
    expect(steps.map((s) => s.number)).toEqual([1, 2, 3]);
    for (const step of steps) {
      expect(step.evidence.every((e) => e.db <= step.lead.db)).toBe(true);
      expect(step.db).toBeCloseTo(
        step.evidence.reduce((sum, e) => sum + e.db, 0),
        6,
      );
      expect(step.segments.at(-1)?.to).toBeCloseTo(step.to, 6);
    }
  });

  test("the scale always shows the threshold and never cuts a bar", () => {
    const incident = incidentOf("KC-001");
    const [low, high] = scaleOf(incident, 10);
    expect(low).toBeLessThanOrEqual(incident.prior_db);
    expect(high).toBeGreaterThan(incident.score_db);
    const doubtful = { ...incident, stages: [], evidence: [], context: [], prior_db: -30, score_db: -30 };
    expect(scaleOf(doubtful, 10)).toEqual([-30, 20]);
  });

  test("ten decibels are ten to one", () => {
    expect(probability(0)).toBe(0.5);
    expect(probability(10)).toBeCloseTo(10 / 11, 12);
    expect(probability(-30)).toBeCloseTo(1 / 1001, 12);
  });
});
