// The ledger, and three ways not to have to trust it: the server's check, this browser's own check,
// and a witness from an earlier visit.
import { useEffect, useState } from "react";
import { api } from "../api/client.ts";
import { useHouse, useKale } from "../api/store.ts";
import type { LedgerEntry, VerifyReport } from "../api/types.ts";
import { type Key, useLang } from "../i18n.ts";
import { useFormat } from "../lib/format.ts";
import { ChainVerifier, type Fault, forge, isReadable } from "../lib/ledger.ts";
import { announce, explain } from "../lib/notices.ts";
import { Section } from "../parts/controls.tsx";
import { Glyph } from "../parts/icons.tsx";
import { Seal } from "../parts/Seal.tsx";

const PAGE = 1000;
const LATEST = 40;

interface Witness {
  key: string;
  seq: number;
  hash: string;
  at: number;
}

const breathe = () => new Promise((done) => setTimeout(done, 0));

/** Downloads and checks the whole chain without freezing the page. */
async function verifyHere(
  key: string,
  total: number,
  progress: (done: number) => void,
  change: (entry: LedgerEntry) => LedgerEntry = (entry) => entry,
): Promise<ChainVerifier> {
  const verifier = new ChainVerifier(key);
  let paused = performance.now();
  for (let from = 0; from < total; ) {
    const page = await api.ledger(from, Math.min(PAGE, total - from));
    if (page.length === 0) break;
    for (const entry of page) {
      if (!verifier.push(change(entry))) return verifier;
      if (performance.now() - paused > 16) {
        progress(verifier.entries);
        await breathe();
        paused = performance.now();
      }
    }
    from += page.length;
  }
  progress(verifier.entries);
  return verifier;
}

function readWitness(): Witness | null {
  try {
    const stored = JSON.parse(window.localStorage.getItem("kale.witness") ?? "null");
    return stored && typeof stored.hash === "string" && typeof stored.seq === "number" ? stored : null;
  } catch {
    return null;
  }
}

function saveWitness(witness: Witness): void {
  try {
    window.localStorage.setItem("kale.witness", JSON.stringify(witness));
  } catch {
    // Without storage there is no witness, and everything else still works.
  }
}

type Seen = { state: "ok" | "gone" | "other_key"; witness: Witness } | null;

/** Asks whether what this browser saw last time is still part of history. */
function useWitness(publicKey: string, demo: boolean): Seen {
  const [seen, setSeen] = useState<Seen>(null);
  useEffect(() => {
    const witness = readWitness();
    if (!witness) return;
    if (witness.key !== publicKey) {
      // Every start of the digital twin writes a new ledger with a new key.
      if (!demo) setSeen({ state: "other_key", witness });
      return;
    }
    let alive = true;
    api.witness(witness.seq, witness.hash).then(
      ({ contained }) => alive && setSeen({ state: contained ? "ok" : "gone", witness }),
      () => undefined,
    );
    return () => {
      alive = false;
    };
  }, [publicKey, demo]);
  return seen;
}

export function Ledger() {
  const house = useHouse();
  const faultOnServer = useKale((s) => s.ledgerFault);
  const language = useLang();
  const { t } = language;
  const format = useFormat();
  const { entries, head, public_key: key } = house.ledger;
  const [busy, setBusy] = useState<"server" | "browser" | "forged" | null>(null);
  const [done, setDone] = useState(0);
  const [server, setServer] = useState<VerifyReport | null>(null);
  const [browser, setBrowser] = useState<{ entries: number; fault: Fault | null } | null>(null);
  const [forged, setForged] = useState<{ fault: Fault | null; before: string; after: string } | null>(null);
  const [latest, setLatest] = useState<LedgerEntry[]>([]);
  const [shown, setShown] = useState(LATEST);
  const seen = useWitness(key, house.demo);

  useEffect(() => {
    let alive = true;
    api.ledger(Math.max(0, entries - shown), shown).then(
      (page) => alive && setLatest([...page].reverse()),
      () => undefined,
    );
    return () => {
      alive = false;
    };
  }, [entries, shown]);

  const work = async (kind: "server" | "browser" | "forged", job: () => Promise<void>) => {
    setBusy(kind);
    setDone(0);
    try {
      await job();
    } catch (error) {
      announce("bad", explain(error, language));
    } finally {
      setBusy(null);
    }
  };
  const checkServer = () => work("server", async () => setServer(await api.verifyLedger()));
  const checkHere = () =>
    work("browser", async () => {
      const verifier = await verifyHere(key, entries, setDone);
      setBrowser({ entries: verifier.entries, fault: verifier.fault });
      if (!verifier.fault && verifier.head) {
        saveWitness({ key, seq: verifier.entries - 1, hash: verifier.head, at: Date.now() });
      }
    });
  const checkForged = () =>
    work("forged", async () => {
      const middle = Math.floor(entries / 2);
      let changed: { before: string; after: string } | null = null;
      const verifier = await verifyHere(key, entries, setDone, (entry) => {
        if (changed || entry.seq < middle || !isReadable(entry)) return entry;
        const { entry: copy, ...words } = forge(entry);
        changed = words;
        return copy;
      });
      if (changed) setForged({ fault: verifier.fault, ...(changed as { before: string; after: string }) });
    });

  const fault = browser?.fault ?? server?.fault ?? null;
  const state = fault ? "broken" : server || browser ? "intact" : "plain";
  const title =
    state === "broken"
      ? t("ledger.broken")
      : state === "intact"
        ? t("ledger.intact")
        : t("ledger.unchecked", { n: format.number(entries) });
  const faultText = (f: { seq: number; kind: string }) =>
    t("ledger.fault", { seq: format.number(f.seq), kind: t(`fault.${f.kind}` as Key) });

  return (
    <div className="ledger" data-state={state}>
      <header className="ledger-head">
        <Seal hash={head} state={state} />
        <div>
          <h1>{title}</h1>
          <p className="measure">{t("ledger.lead")}</p>
          <p className="situation-buttons">
            <button type="button" className="button" disabled={busy !== null} onClick={checkServer}>
              {t(busy === "server" ? "ledger.verifying" : "ledger.verify_server")}
            </button>
            <button type="button" className="button" disabled={busy !== null} onClick={checkHere}>
              {t(busy === "browser" ? "ledger.verifying" : "ledger.verify_browser")}
            </button>
          </p>
          {busy === "browser" && (
            <progress max={entries} value={done}>
              {t("ledger.progress", { n: done, total: entries })}
            </progress>
          )}
          <ul className="checks" aria-live="polite">
            {server && (
              <li data-passed={server.ok} data-check="server">
                <Glyph name={server.ok ? "check" : "close"} size={18} />
                {server.fault
                  ? faultText(server.fault)
                  : t("ledger.server_ok", {
                      n: format.number(server.entries),
                      c: format.number(server.checkpoints),
                      ms: format.number(server.took_ms),
                    })}
              </li>
            )}
            {browser && (
              <li data-passed={!browser.fault} data-check="browser">
                <Glyph name={browser.fault ? "close" : "check"} size={18} />
                {browser.fault
                  ? faultText(browser.fault)
                  : t("ledger.browser_ok", { n: format.number(browser.entries) })}
              </li>
            )}
            {seen && (
              <li data-passed={seen.state === "ok"} data-check="witness">
                <Glyph name={seen.state === "ok" ? "check" : "close"} size={18} />
                {seen.state === "ok"
                  ? t("ledger.witness_ok", { date: format.full(seen.witness.at) })
                  : seen.state === "gone"
                    ? t("ledger.witness_bad", { seq: format.number(seen.witness.seq) })
                    : t("ledger.witness_key")}
              </li>
            )}
            {faultOnServer && (
              <li data-passed={false}>
                <Glyph name="close" size={18} />
                {t("ledger.fault_banner", { why: faultOnServer })}
              </li>
            )}
          </ul>
          <p className="quiet key-line">
            {t("ledger.key")}: <code>{key}</code>
          </p>
        </div>
      </header>
      <Section title={t("ledger.tamper_title")} className="tamper">
        <p className="measure">{t("ledger.tamper_lead")}</p>
        <button type="button" className="button" disabled={busy !== null || entries < 2} onClick={checkForged}>
          {t(busy === "forged" ? "ledger.verifying" : "ledger.tamper_run")}
        </button>
        {forged?.fault && (
          <p className="measure tamper-result" data-check="forged" role="status">
            {t("ledger.tamper_result", {
              seq: format.number(forged.fault.seq),
              before: forged.before,
              after: forged.after,
              kind: t(`fault.${forged.fault.kind}`),
            })}
          </p>
        )}
      </Section>
      <Section title={t("ledger.latest")}>
        <table className="table">
          <thead>
            <tr>
              <th className="numeric">{t("ledger.seq")}</th>
              <th>{t("why.time")}</th>
              <th>{t("ledger.what")}</th>
              <th>{t("ledger.seal")}</th>
            </tr>
          </thead>
          <tbody>
            {latest.map((entry) => (
              <tr key={entry.seq}>
                <td className="numeric">{entry.seq}</td>
                <td className="nowrap">{format.seconds(entry.ts)}</td>
                <td>
                  <details className="payload">
                    <summary>
                      {t(`ledger.kind.${entry.kind}`)} <span className="quiet">{summaryOf(entry, language.lang)}</span>
                    </summary>
                    <pre>{pretty(entry.payload)}</pre>
                  </details>
                </td>
                <td className="nowrap">
                  <code title={entry.hash}>{entry.hash.slice(0, 12)}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {shown < entries && (
          <button type="button" className="button button-quiet" onClick={() => setShown(Math.min(1000, shown * 3))}>
            {t("ledger.older")}
          </button>
        )}
      </Section>
    </div>
  );
}

function pretty(payload: string): string {
  try {
    return JSON.stringify(JSON.parse(payload), null, 2);
  } catch {
    return payload;
  }
}

/** The readable line of an entry, when it has one. */
function summaryOf(entry: LedgerEntry, lang: "tr" | "en"): string {
  try {
    const data = JSON.parse(entry.payload);
    const text = data.summary ?? data.title ?? data.request?.reason ?? data.reason;
    return typeof text?.[lang] === "string" ? text[lang] : "";
  } catch {
    return "";
  }
}
