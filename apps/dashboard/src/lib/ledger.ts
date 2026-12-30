// Verifies the ledger without trusting the server: hashes, links, signatures and checkpoints are
// computed here, from the raw entries.
import { ed25519 } from "@noble/curves/ed25519.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import type { LedgerEntry } from "../api/types.ts";

const PAYLOAD = utf8ToBytes("KALE-BRAIN 2026-12-28 ledger payload v1");
const ENTRY = utf8ToBytes("KALE-BRAIN 2026-12-28 ledger entry v1");
const SIGNATURE = utf8ToBytes("KALE-LEDGER-ENTRY-V1");
const KINDS = { event: 1, incident: 2, action: 3, admin: 4, system: 5, checkpoint: 6 } as const;
const GENESIS = "00".repeat(32);

export type FaultKind = "malformed" | "sequence" | "broken_link" | "content" | "signature" | "checkpoint";

export interface Fault {
  seq: number;
  kind: FaultKind;
}

export function entryHash(entry: LedgerEntry): Uint8Array {
  const head = new Uint8Array(25);
  const view = new DataView(head.buffer);
  view.setBigUint64(0, BigInt(entry.seq), true);
  view.setBigInt64(8, BigInt(entry.ts), true);
  view.setBigInt64(16, BigInt(entry.sealed_at), true);
  view.setUint8(24, KINDS[entry.kind]);
  const payload = blake3(utf8ToBytes(entry.payload), { context: PAYLOAD });
  return blake3(concatBytes(head, hexToBytes(entry.prev_hash), payload), { context: ENTRY });
}

function merkleRoot(hashes: string[]): string {
  let level = hashes.map((hash) => blake3(concatBytes(Uint8Array.of(0), hexToBytes(hash))));
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const [left, right] = [level[i], level[i + 1]];
      if (left) next.push(right ? blake3(concatBytes(Uint8Array.of(1), left, right)) : left);
    }
    level = next as typeof level;
  }
  return level[0] ? bytesToHex(level[0]) : GENESIS;
}

/** Checks entries in order as they arrive in batches. */
export class ChainVerifier {
  readonly #key: Uint8Array;
  #next = 0;
  #previous = GENESIS;
  #checkpointFrom = 0;
  #hashes: string[] = [];
  checkpoints = 0;
  fault: Fault | null = null;

  constructor(publicKey: string) {
    this.#key = hexToBytes(publicKey);
  }

  get entries(): number {
    return this.#next;
  }

  get head(): string | null {
    return this.#next ? this.#previous : null;
  }

  /** Returns false as soon as something does not match. */
  push(entry: LedgerEntry): boolean {
    if (this.fault) return false;
    const kind = this.#check(entry);
    if (kind) {
      this.fault = { seq: entry.seq, kind };
      return false;
    }
    if (entry.kind === "checkpoint") {
      this.checkpoints += 1;
      this.#checkpointFrom = entry.seq;
      this.#hashes = [];
    }
    this.#hashes.push(entry.hash);
    this.#previous = entry.hash;
    this.#next += 1;
    return true;
  }

  #check(entry: LedgerEntry): FaultKind | null {
    if (!(entry.kind in KINDS) || !/^[0-9a-f]{64}$/.test(entry.prev_hash) || !/^[0-9a-f]{64}$/.test(entry.hash)) {
      return "malformed";
    }
    if (entry.seq !== this.#next) return "sequence";
    if (entry.prev_hash !== this.#previous) return "broken_link";
    const hash = entryHash(entry);
    if (bytesToHex(hash) !== entry.hash) return "content";
    if (!/^[0-9a-f]{128}$/.test(entry.sig)) return "malformed";
    if (!ed25519.verify(hexToBytes(entry.sig), concatBytes(SIGNATURE, hash), this.#key)) return "signature";
    return entry.kind === "checkpoint" ? this.#checkpoint(entry) : null;
  }

  #checkpoint(entry: LedgerEntry): FaultKind | null {
    let stated: { from?: unknown; to?: unknown; root?: unknown };
    try {
      stated = JSON.parse(entry.payload);
    } catch {
      return "malformed";
    }
    const honest =
      stated.from === this.#checkpointFrom && stated.to === entry.seq - 1 && stated.root === merkleRoot(this.#hashes);
    return honest ? null : "checkpoint";
  }
}

/** The words a person would read in an entry: the Turkish or English text of its summary. */
const READABLE = /"(?:tr|en)":"((?:[^"\\]|\\.)+)"/;

export function isReadable(entry: LedgerEntry): boolean {
  return READABLE.test(entry.payload);
}

/**
 * Changes one letter inside the readable part of an entry, as someone covering their tracks would.
 * Returns the forged copy and the word that was changed.
 */
export function forge(entry: LedgerEntry): { entry: LedgerEntry; before: string; after: string } {
  const text = READABLE.exec(entry.payload);
  const [start, body] = text?.[1] ? [text.index + text[0].indexOf(text[1]), text[1]] : [0, entry.payload];
  const words = [...body.matchAll(/\p{L}{4,}/gu)];
  const word = words[Math.floor(words.length / 2)];
  const before = word ? word[0] : body.slice(0, 1);
  const at = start + (word?.index ?? 0);
  const after = before.slice(0, -1) + (before.endsWith("a") ? "e" : "a");
  const payload = entry.payload.slice(0, at) + after + entry.payload.slice(at + before.length);
  return { entry: { ...entry, payload }, before, after };
}
