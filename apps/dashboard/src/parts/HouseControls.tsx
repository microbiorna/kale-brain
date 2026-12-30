import { useState } from "react";
import { useHouse } from "../api/store.ts";
import type { HomeMode, ShieldPolicy } from "../api/types.ts";
import { useLang } from "../i18n.ts";
import { useFormat } from "../lib/format.ts";
import { useCommand } from "../lib/notices.ts";
import { HoldButton, Section, Segmented } from "./controls.tsx";
import { Glyph } from "./icons.tsx";

/** Who is home, and what the cameras may show. */
export function HouseControls() {
  const house = useHouse();
  const { t } = useLang();
  const run = useCommand();
  return (
    <div className="house-controls">
      <Segmented<HomeMode>
        label={t("mode.label")}
        value={house.mode}
        choices={(["home", "night", "away"] as const).map((mode) => ({ value: mode, label: t(`mode.${mode}`) }))}
        onChange={(mode) => run({ type: "set_mode", mode })}
      />
      <div>
        <Segmented<ShieldPolicy>
          label={t("shield.label")}
          value={house.shield}
          choices={(["auto", "on", "off"] as const).map((policy) => ({ value: policy, label: t(`shield.${policy}`) }))}
          onChange={(policy) => run({ type: "set_shield", policy })}
        />
        {house.cameras.length > 0 && (
          <p className="shield-state" data-active={house.shield_active} data-broken={house.glass_broken || undefined}>
            <Glyph name="shield" size={16} />
            {t(house.glass_broken ? "shield.broken" : house.shield_active ? "shield.active" : "shield.inactive")}
          </p>
        )}
      </div>
    </div>
  );
}

const MAINTENANCE_MINUTES = [30, 120];

/** Things an operator rarely needs, folded away so that the watch stays calm. */
export function ManualControls() {
  const house = useHouse();
  const { t } = useLang();
  const format = useFormat();
  const run = useCommand();
  const { maintenance_until: until } = house;
  const [open, setOpen] = useState(until !== null);
  const act = (type: "lock_doors" | "capture_clip" | "sound_siren") => run({ type: "enforce", action: { type } });
  return (
    <details className="manual" open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>{t("more.title")}</summary>
      <div className="manual-parts">
        <div>
          <h2 className="minor">{t("maintenance.label")}</h2>
          <p className="quiet">
            {until
              ? t("maintenance.left", { time: format.duration(Math.max(0, until - house.now)) })
              : t("maintenance.lead")}
          </p>
          <p className="situation-buttons">
            {until ? (
              <button type="button" className="button" onClick={() => run({ type: "set_maintenance", minutes: 0 })}>
                {t("maintenance.end")}
              </button>
            ) : (
              MAINTENANCE_MINUTES.map((minutes) => (
                <button
                  key={minutes}
                  type="button"
                  className="button"
                  onClick={() => run({ type: "set_maintenance", minutes })}
                >
                  {t("maintenance.start", { time: format.duration(minutes * 60_000) })}
                </button>
              ))
            )}
          </p>
        </div>
        <div>
          <h2 className="minor">{t("manual.label")}</h2>
          <p className="situation-buttons">
            <button type="button" className="button" onClick={() => act("lock_doors")}>
              {t("manual.lock")}
            </button>
            <button type="button" className="button" onClick={() => act("capture_clip")}>
              {t("manual.clip")}
            </button>
            <HoldButton hint={t("kill.hint")} confirm={t("kill.confirm")} onDone={() => act("sound_siren")}>
              {t("manual.siren")}
            </HoldButton>
          </p>
        </div>
      </div>
    </details>
  );
}

/** Cuts the whole house off the internet and locks the doors. */
export function KillSwitch() {
  const house = useHouse();
  const { t } = useLang();
  const run = useCommand();
  const active = house.blocks.find((b) => b.kind.type === "lockdown");
  if (active) {
    return (
      <button type="button" className="button button-alarm" onClick={() => run({ type: "release", action: active.id })}>
        <Glyph name="unlock" size={18} />
        {t("kill.release")}
      </button>
    );
  }
  return (
    <HoldButton
      hint={t("kill.hint")}
      confirm={t("kill.confirm")}
      onDone={() => run({ type: "enforce", action: { type: "lockdown" } })}
    >
      <Glyph name="lock" size={18} />
      {t("kill.label")}
    </HoldButton>
  );
}

/** Bluetooth trackers that have been around for suspiciously long. */
export function Trackers() {
  const { trackers } = useHouse();
  const { t } = useLang();
  const format = useFormat();
  const run = useCommand();
  if (trackers.length === 0) return null;
  return (
    <Section title={t("trackers.title")}>
      <ul className="blocks">
        {trackers.map((tracker) => (
          <li key={tracker.address} className="block">
            <Glyph name="search" size={20} />
            <span className="action-text">
              {tracker.address}
              <span className="meta">
                <span>{t("trackers.since", { time: format.duration(tracker.dwell_s * 1000) })}</span>
                <span>{tracker.rssi} dBm</span>
              </span>
            </span>
            <button
              type="button"
              className="button"
              onClick={() => run({ type: "trust_tracker", address: tracker.address })}
            >
              {t("trackers.mine")}
            </button>
          </li>
        ))}
      </ul>
    </Section>
  );
}
