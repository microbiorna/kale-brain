// Recorded from a real kaled by scripts/record-fixtures.ts. Only tests import this.
import house from "../test/fixtures/break-in.json";
import ledger from "../test/fixtures/ledger.json";
import type { Incident, LedgerEntry, Snapshot } from "./api/types.ts";

export const breakIn = house as unknown as Snapshot;
export const ledgerKey = ledger.public_key;
export const ledgerEntries = ledger.entries as LedgerEntry[];

export function incidentOf(rule: string): Incident {
  const found = breakIn.incidents.find((i) => i.rule === rule);
  if (!found) throw new Error(`no ${rule} in the fixture`);
  return found;
}
