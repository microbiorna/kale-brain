import { type FormEvent, useId, useState } from "react";
import { useHouse } from "../api/store.ts";
import type { Device, DevicePatch } from "../api/types.ts";
import { type Key, useLang } from "../i18n.ts";
import { useCommand } from "../lib/notices.ts";
import { freeSpot } from "../plan/geometry.ts";
import { DEVICE_CLASSES } from "./icons.tsx";

/** What the operator knows about a device that the network cannot tell. */
export function DeviceEditor({ device, onDone }: { device: Device; onDone: () => void }) {
  const { zones, devices } = useHouse();
  const { t, pick, lang } = useLang();
  const run = useCommand();
  const id = useId();
  const [name, setName] = useState(device.name[lang]);
  const [kind, setKind] = useState(device.class);
  const [zone, setZone] = useState(device.zone ?? "");
  const [perimeter, setPerimeter] = useState(device.perimeter);

  const save = async (event: FormEvent) => {
    event.preventDefault();
    const patch: DevicePatch = {};
    const clean = name.trim();
    if (clean && clean !== device.name[lang]) {
      // A name typed once is meant for both languages, unless they already differ.
      patch.name = device.name.tr === device.name.en ? { tr: clean, en: clean } : { ...device.name, [lang]: clean };
    }
    if (kind !== device.class) patch.class = kind;
    if (perimeter !== device.perimeter) patch.perimeter = perimeter;
    const room = zones.find((z) => z.id === zone);
    if (room && zone !== device.zone) {
      patch.zone = zone;
      // The device moves into its room on the plan as well.
      patch.position = freeSpot(
        room,
        devices.flatMap((d) => (d.position && d.id !== device.id ? [d.position] : [])),
      );
    }
    if (Object.keys(patch).length === 0 || (await run({ type: "update_device", device: device.id, patch }))) onDone();
  };

  return (
    <form className="editor" onSubmit={save}>
      <div>
        <label htmlFor={`${id}name`}>{t("device.name")}</label>
        <input
          id={`${id}name`}
          value={name}
          maxLength={60}
          required
          onChange={(event) => setName(event.target.value)}
        />
      </div>
      <div>
        <label htmlFor={`${id}class`}>{t("device.class")}</label>
        <select id={`${id}class`} value={kind} onChange={(event) => setKind(event.target.value)}>
          {DEVICE_CLASSES.map((c) => ({ value: c, label: t(`class.${c}` as Key) }))
            .sort((a, b) => a.label.localeCompare(b.label, lang))
            .map(({ value, label }) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
        </select>
      </div>
      <div>
        <label htmlFor={`${id}zone`}>{t("device.zone")}</label>
        <select id={`${id}zone`} value={zone} onChange={(event) => setZone(event.target.value)}>
          {!device.zone && <option value="">{t("device.no_zone")}</option>}
          {zones.map((z) => (
            <option key={z.id} value={z.id}>
              {pick(z.name)}
            </option>
          ))}
        </select>
      </div>
      <label className="editor-check">
        <input type="checkbox" checked={perimeter} onChange={(event) => setPerimeter(event.target.checked)} />
        {t("device.perimeter")}
      </label>
      <p className="editor-buttons">
        <button type="submit" className="button">
          {t("device.save")}
        </button>
        <button type="button" className="button button-quiet" onClick={onDone}>
          {t("device.cancel")}
        </button>
      </p>
    </form>
  );
}
