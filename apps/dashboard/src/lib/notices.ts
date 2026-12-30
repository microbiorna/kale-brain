// Short messages about the outcome of what the operator did.
import { useCallback, useSyncExternalStore } from "react";
import { ApiError, api } from "../api/client.ts";
import type { Command } from "../api/types.ts";
import { type Language, useLang } from "../i18n.ts";

export interface Notice {
  id: number;
  tone: "good" | "bad";
  text: string;
}

let notices: Notice[] = [];
let counter = 0;
const listeners = new Set<() => void>();

function publish(next: Notice[]): void {
  notices = next;
  for (const listener of listeners) listener();
}

export function dismiss(id: number): void {
  publish(notices.filter((n) => n.id !== id));
}

export function announce(tone: Notice["tone"], text: string): void {
  counter += 1;
  const id = counter;
  publish([...notices.filter((n) => n.text !== text), { id, tone, text }].slice(-4));
  setTimeout(() => dismiss(id), tone === "bad" ? 12_000 : 6_000);
}

export function useNotices(): Notice[] {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    () => notices,
  );
}

export function explain(error: unknown, { t }: Language): string {
  if (!(error instanceof ApiError)) return t("error.generic", { why: String(error) });
  if (error.status === 409) return t("error.conflict");
  if (error.status === 0) return t("signin.unreachable");
  return t("error.generic", { why: error.message });
}

/** Sends a command. Problems become a notice; the live connection reports the result. */
export function useCommand(): (command: Command) => Promise<boolean> {
  const language = useLang();
  return useCallback(
    async (command) => {
      try {
        await api.command(command);
        return true;
      } catch (error) {
        announce("bad", explain(error, language));
        return false;
      }
    },
    [language],
  );
}
