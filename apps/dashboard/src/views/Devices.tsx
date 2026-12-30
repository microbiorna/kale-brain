// The register: every device in one table. Also the text version of the plan.
import { useState } from "react";
import { useHouse } from "../api/store.ts";
import { useLang } from "../i18n.ts";
import { blockKey, blockOf, stateKey, zoneName } from "../lib/describe.ts";
import { useFormat } from "../lib/format.ts";
import { Link, navigate } from "../lib/router.tsx";
import { Segmented } from "../parts/controls.tsx";
import { DeviceSheet } from "../parts/DeviceSheet.tsx";
import { DeviceIcon, Glyph } from "../parts/icons.tsx";

type Filter = "all" | "unknown" | "blocked";

/** Finds "salon" in "Salon Kamerası" and "isik" in "Işık": people do not type accents. */
export function fold(text: string): string {
  return text.toLocaleLowerCase("tr").normalize("NFD").replace(/\p{M}/gu, "").replaceAll("ı", "i");
}

export function Devices({ id }: { id: string | null }) {
  const house = useHouse();
  const language = useLang();
  const { t, pick } = language;
  const format = useFormat();
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const needle = fold(query.trim());
  const shown = house.devices
    .filter((d) => filter !== "unknown" || d.trust === "unknown")
    .filter((d) => filter !== "blocked" || blockOf(house, d.id))
    .filter((d) =>
      [pick(d.name), d.ip, d.mac, d.vendor, zoneName(house, d.zone, language)].some(
        (v) => v && fold(v).includes(needle),
      ),
    )
    .sort((a, b) => pick(a.name).localeCompare(pick(b.name), language.lang));
  return (
    <div className="split split-wide" data-detail={id ? true : undefined}>
      <div className="split-list">
        <header className="page-head">
          <h1 className="page-title">{t("nav.devices")}</h1>
          <label className="search">
            <Glyph name="search" size={18} />
            <input
              type="search"
              value={query}
              placeholder={t("devices.search")}
              aria-label={t("devices.search")}
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>
          <Segmented<Filter>
            label={t("devices.filter")}
            hideLabel
            value={filter}
            choices={(["all", "unknown", "blocked"] as const).map((f) => ({ value: f, label: t(`devices.${f}`) }))}
            onChange={setFilter}
          />
        </header>
        <table className="table table-links">
          <thead>
            <tr>
              <th>{t("devices.name")}</th>
              <th>{t("devices.where")}</th>
              <th>{t("devices.state")}</th>
              <th className="wide-only">{t("devices.address")}</th>
              <th className="wide-only">{t("devices.trust")}</th>
              <th className="wide-only">{t("devices.dna")}</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((device) => {
              const block = blockOf(house, device.id);
              const said = stateKey(device, house.states[device.id]);
              return (
                <tr key={device.id} aria-current={device.id === id || undefined} data-row={device.id}>
                  <td>
                    <Link to={{ view: "devices", id: device.id }} className="device-link">
                      <DeviceIcon kind={device.class} size={20} />
                      {pick(device.name)}
                    </Link>
                  </td>
                  <td>{zoneName(house, device.zone, language)}</td>
                  <td>
                    {block ? (
                      <span className="tag-blocked">
                        <Glyph name="cut" size={16} />
                        {t(blockKey(block))}
                      </span>
                    ) : (
                      said && t(said)
                    )}
                  </td>
                  <td className="wide-only">{device.ip}</td>
                  <td className="wide-only">{t(`trust.${device.trust}`)}</td>
                  <td className="wide-only">
                    {device.dna &&
                      (device.dna[0] === "active"
                        ? t("dna.active")
                        : t("dna.learning", { p: format.percent(device.dna[1]) }))}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {shown.length === 0 && <p className="quiet">{t("devices.none")}</p>}
      </div>
      {id && (
        <div className="split-detail">
          <DeviceSheet key={id} id={id} onClose={() => navigate({ view: "devices", id: null })} />
        </div>
      )}
    </div>
  );
}
