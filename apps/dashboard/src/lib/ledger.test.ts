import { describe, expect, test } from "bun:test";
import { ed25519 } from "@noble/curves/ed25519.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import type { LedgerEntry } from "../api/types.ts";
import { ledgerEntries, ledgerKey } from "../fixtures.ts";
import { ChainVerifier, entryHash, forge, isReadable } from "./ledger.ts";

function verify(entries: LedgerEntry[], key = ledgerKey): ChainVerifier {
  const verifier = new ChainVerifier(key);
  for (const entry of entries) if (!verifier.push(entry)) break;
  return verifier;
}
const change = (seq: number, patch: Partial<LedgerEntry>) =>
  ledgerEntries.map((e) => (e.seq === seq ? { ...e, ...patch } : e));
const at = (seq: number) => ledgerEntries[seq] as LedgerEntry;
const flip = (hex: string) => (hex.startsWith("0") ? "1" : "0") + hex.slice(1);

describe("a ledger written by the Rust service", () => {
  test("verifies here, independently", () => {
    const verifier = verify(ledgerEntries);
    expect(verifier.fault).toBeNull();
    expect(verifier.entries).toBe(ledgerEntries.length);
    expect(verifier.checkpoints).toBe(1);
    expect(verifier.head).toBe(at(ledgerEntries.length - 1).hash);
  });

  test("every kind of tampering is found at the entry where it happened", () => {
    const rewritten = at(10).payload.replace("0", "1");
    expect(rewritten).not.toBe(at(10).payload);
    expect(verify(change(10, { payload: rewritten })).fault).toEqual({ seq: 10, kind: "content" });
    expect(verify(change(10, { ts: at(10).ts + 1 })).fault).toEqual({ seq: 10, kind: "content" });
    expect(verify(change(10, { kind: "admin" })).fault).toEqual({ seq: 10, kind: "content" });
    expect(verify(change(10, { sig: flip(at(10).sig) })).fault).toEqual({ seq: 10, kind: "signature" });
    expect(verify(change(10, { sig: "short" })).fault).toEqual({ seq: 10, kind: "malformed" });
    expect(verify(change(10, { hash: at(10).hash.toUpperCase() })).fault).toEqual({ seq: 10, kind: "malformed" });
    const removed = ledgerEntries.filter((e) => e.seq !== 10);
    expect(verify(removed).fault).toEqual({ seq: 11, kind: "sequence" });
  });

  test("recomputing the hash after a change breaks the next link or the signature", () => {
    const forged = { ...at(10), payload: '{"forged":true}' };
    forged.hash = bytesToHex(entryHash(forged));
    expect(verify(change(10, forged)).fault).toEqual({ seq: 10, kind: "signature" });
    expect(verify(change(11, { prev_hash: forged.hash })).fault).toEqual({ seq: 11, kind: "broken_link" });
  });

  test("somebody else's key does not fit", () => {
    // The base point: a valid key, but not the one that signed.
    expect(verify(ledgerEntries, `58${"66".repeat(31)}`).fault).toEqual({ seq: 0, kind: "signature" });
  });

  test("checkpoints are recomputed, not believed", () => {
    const secret = new Uint8Array(32).fill(7);
    const key = bytesToHex(ed25519.getPublicKey(secret));
    // Writes a chain the way the service does, with whatever the checkpoint claims.
    const write = (claim: (hashes: string[]) => object): LedgerEntry[] => {
      const chain: LedgerEntry[] = [];
      for (let seq = 0; seq < 4; seq += 1) {
        const last = seq === 3;
        const entry: LedgerEntry = {
          seq,
          ts: seq,
          sealed_at: seq,
          kind: last ? "checkpoint" : "event",
          payload: JSON.stringify(last ? claim(chain.map((e) => e.hash)) : { n: seq }),
          prev_hash: chain.at(-1)?.hash ?? "00".repeat(32),
          hash: "",
          sig: "",
        };
        const hash = entryHash(entry);
        entry.hash = bytesToHex(hash);
        entry.sig = bytesToHex(ed25519.sign(concatBytes(utf8ToBytes("KALE-LEDGER-ENTRY-V1"), hash), secret));
        chain.push(entry);
      }
      return chain;
    };
    const root = (hashes: string[]) => {
      const leaf = (h: string) => blake3(concatBytes(Uint8Array.of(0), hexToBytes(h)));
      const node = (l: Uint8Array, r: Uint8Array) => blake3(concatBytes(Uint8Array.of(1), l, r));
      const [a, b, c] = hashes.map(leaf) as [Uint8Array, Uint8Array, Uint8Array];
      return bytesToHex(node(node(a, b), c));
    };
    expect(
      verify(
        write((h) => ({ from: 0, to: 2, root: root(h) })),
        key,
      ).fault,
    ).toBeNull();
    const wrong = { seq: 3, kind: "checkpoint" } as const;
    expect(
      verify(
        write(() => ({ from: 0, to: 2, root: "00".repeat(32) })),
        key,
      ).fault,
    ).toEqual(wrong);
    expect(
      verify(
        write((h) => ({ from: 1, to: 2, root: root(h) })),
        key,
      ).fault,
    ).toEqual(wrong);
    expect(
      verify(
        write((h) => ({ from: 0, to: 1, root: root(h) })),
        key,
      ).fault,
    ).toEqual(wrong);
  });

  test("the experiment changes one letter of a readable word", () => {
    const readable = ledgerEntries.find(isReadable) as LedgerEntry;
    const { entry, before, after } = forge(readable);
    expect(before).not.toBe(after);
    expect(before.length).toBe(after.length);
    expect([...before].filter((letter, i) => letter !== [...after][i])).toHaveLength(1);
    expect(() => JSON.parse(entry.payload)).not.toThrow();
    expect(verify(ledgerEntries.map((e) => (e.seq === entry.seq ? entry : e))).fault).toEqual({
      seq: entry.seq,
      kind: "content",
    });
  });
});
