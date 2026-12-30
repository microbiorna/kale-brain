// Times, sizes and counts the way people read them, in the time zone of the house.
import { useMemo } from "react";
import { useKale } from "../api/store.ts";
import type { Lang } from "../api/types.ts";
import { useLang } from "../i18n.ts";

const UNITS = {
  tr: { d: "g", h: "sa", m: "dk", s: "sn" },
  en: { d: "d", h: "h", m: "min", s: "s" },
} as const;

export interface Format {
  clock: (ts: number) => string;
  seconds: (ts: number) => string;
  day: (ts: number) => string;
  full: (ts: number) => string;
  duration: (ms: number) => string;
  bytes: (n: number) => string;
  rate: (bitsPerSecond: number) => string;
  number: (n: number, digits?: number) => string;
  percent: (share: number, digits?: number) => string;
  /** With an explicit sign, for evidence weights. */
  signed: (n: number) => string;
  list: (items: string[]) => string;
}

export function makeFormat(lang: Lang, timeZone: string): Format {
  const locale = lang === "tr" ? "tr-TR" : "en-GB";
  const dates = (options: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat(locale, { ...options, timeZone });
  const clock = dates({ hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  const seconds = dates({ hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
  const day = dates({ weekday: "long", day: "numeric", month: "long" });
  const full = dates({
    day: "numeric",
    month: "long",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  });
  const list = new Intl.ListFormat(locale, { type: "conjunction" });
  const number = (n: number, digits = 0) =>
    new Intl.NumberFormat(locale, { minimumFractionDigits: digits, maximumFractionDigits: digits }).format(n);
  const scaled = (n: number, units: readonly string[], step: number) => {
    let value = n;
    let unit = 0;
    while (value >= step && unit < units.length - 1) {
      value /= step;
      unit += 1;
    }
    return `${number(value, unit > 0 && value < 10 ? 1 : 0)} ${units[unit]}`;
  };
  return {
    clock: (ts) => clock.format(ts),
    seconds: (ts) => seconds.format(ts),
    day: (ts) => day.format(ts),
    full: (ts) => full.format(ts),
    duration: (ms) => {
      const u = UNITS[lang];
      const total = Math.max(0, Math.round(ms / 1000));
      if (total < 60) return `${total} ${u.s}`;
      const minutes = Math.round(total / 60);
      if (minutes < 60) return `${minutes} ${u.m}`;
      const hours = Math.floor(minutes / 60);
      if (hours < 24) return minutes % 60 ? `${hours} ${u.h} ${minutes % 60} ${u.m}` : `${hours} ${u.h}`;
      const days = Math.floor(hours / 24);
      return hours % 24 ? `${days} ${u.d} ${hours % 24} ${u.h}` : `${days} ${u.d}`;
    },
    bytes: (n) => scaled(n, ["B", "KB", "MB", "GB", "TB"], 1000),
    rate: (n) => scaled(n, ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"], 1000),
    number,
    percent: (share, digits = 0) =>
      new Intl.NumberFormat(locale, {
        style: "percent",
        minimumFractionDigits: digits,
        maximumFractionDigits: digits,
      }).format(share),
    signed: (n) => `${n < 0 ? "−" : "+"}${number(Math.abs(n), 1)}`,
    list: (items) => list.format(items),
  };
}

export function useFormat(): Format {
  const { lang } = useLang();
  const timeZone = useKale((s) => s.house?.timezone ?? "UTC");
  return useMemo(() => makeFormat(lang, timeZone), [lang, timeZone]);
}
