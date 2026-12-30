// What was done about an incident, and the buttons to undo or confirm it.
import { useHouse } from "../api/store.ts";
import type { ActionRecord, Block } from "../api/types.ts";
import { useLang } from "../i18n.ts";
import { actionReason, actionText, deviceName, isRehearsal } from "../lib/describe.ts";
import { useFormat } from "../lib/format.ts";
import { useCommand } from "../lib/notices.ts";
import { Section } from "./controls.tsx";
import { Glyph, type GlyphName } from "./icons.tsx";

const MARK: Record<ActionRecord["status"]["state"], GlyphName> = {
  proposed: "pencil",
  applied: "check",
  rehearsed: "pencil",
  denied: "close",
  failed: "close",
  rolled_back: "back",
  skipped: "check",
};

export function ActionList({ records }: { records: ActionRecord[] }) {
  const house = useHouse();
  const language = useLang();
  const { t } = language;
  const format = useFormat();
  const run = useCommand();
  if (records.length === 0) return <p className="quiet">{t("actions.none")}</p>;
  return (
    <ul className="actions">
      {records.map((record) => {
        const { request, status } = record;
        const block = house.blocks.find((b) => b.id === request.id && !isRehearsal(b));
        const target = deviceName(house, request.target, language);
        const reason = actionReason(record, language);
        return (
          <li key={request.id} data-state={status.state} data-action={request.kind.type}>
            <Glyph name={MARK[status.state]} size={18} />
            <span className="action-text">
              {status.state === "proposed" &&
              (request.kind.type === "quarantine" || request.kind.type === "block_internet")
                ? t(`propose.${request.kind.type}`)
                : actionText(request.kind, language)}
              {target && <span className="quiet"> {target}</span>}
              <span className="meta">
                <time>{format.seconds(record.at)}</time>
                {status.state !== "applied" && <span>{t(`state.${status.state}`)}</span>}
                {reason && <span>{reason}</span>}
                {block?.expires_at && (
                  <span>{t("blocks.left", { time: format.duration(block.expires_at - house.now) })}</span>
                )}
              </span>
            </span>
            {status.state === "proposed" && (
              <button type="button" className="button" onClick={() => run({ type: "approve", action: request.id })}>
                {t("actions.approve")}
              </button>
            )}
            {block && (
              <button type="button" className="button" onClick={() => run({ type: "release", action: block.id })}>
                {t("blocks.release")}
              </button>
            )}
          </li>
        );
      })}
    </ul>
  );
}

function BlockRow({ block }: { block: Block }) {
  const house = useHouse();
  const language = useLang();
  const { t } = language;
  const format = useFormat();
  const run = useCommand();
  const names = block.devices.map((id) => deviceName(house, id, language) ?? id);
  return (
    <li className="block" data-block={block.id}>
      <Glyph name={block.kind.type === "lockdown" ? "lock" : "cut"} size={20} />
      <span className="action-text">
        {names.length > 0 ? format.list(names) : actionText(block.kind, language)}
        <span className="meta">
          {names.length > 0 && <span>{actionText(block.kind, language)}</span>}
          <span>{t(block.auto ? "blocks.auto" : "blocks.manual")}</span>
          {isRehearsal(block) && <span>{t("state.rehearsed")}</span>}
          <span>
            {block.stuck
              ? t("blocks.stuck")
              : block.expires_at
                ? t("blocks.left", { time: format.duration(block.expires_at - house.now) })
                : t("blocks.forever")}
          </span>
        </span>
      </span>
      <span className="block-buttons">
        <button type="button" className="button" onClick={() => run({ type: "release", action: block.id })}>
          {t("blocks.release")}
        </button>
        {block.expires_at && !isRehearsal(block) && (
          <button
            type="button"
            className="button button-quiet"
            onClick={() => run({ type: "make_permanent", action: block.id })}
          >
            {t("blocks.keep")}
          </button>
        )}
      </span>
    </li>
  );
}

export function Blocks() {
  const { blocks, drivers, demo } = useHouse();
  const { t } = useLang();
  const format = useFormat();
  const pretending = drivers.length > 0 && drivers.every((d) => d === "dry-run");
  return (
    <Section title={t("blocks.title")}>
      {blocks.length === 0 ? (
        <p className="quiet">{t("blocks.empty")}</p>
      ) : (
        <ul className="blocks">
          {blocks.map((block) => (
            <BlockRow key={block.id} block={block} />
          ))}
        </ul>
      )}
      {!demo && drivers.length > 0 && (
        <p className="drivers" data-pretending={pretending || undefined}>
          {pretending ? t("blocks.dry_run") : t("blocks.drivers", { names: format.list(drivers) })}
        </p>
      )}
    </Section>
  );
}
