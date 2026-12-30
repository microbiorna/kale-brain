import { useEffect } from "react";
import { getState, onMessage } from "../api/store.ts";
import { useLang } from "../i18n.ts";
import { actionReason, actionText, deviceName } from "../lib/describe.ts";
import { announce, dismiss, useNotices } from "../lib/notices.ts";
import { Glyph } from "./icons.tsx";

/** Reports what became of the operator's own actions. What KALE does by itself shows in the incident. */
export function Notices() {
  const language = useLang();
  const { t } = language;
  const notices = useNotices();
  useEffect(
    () =>
      onMessage((message) => {
        const { house } = getState();
        if (message.type !== "action" || !house) return;
        const record = message.data;
        const { status } = record;
        // Lifting a block that KALE had placed is the operator's doing as well.
        const mine =
          record.request.by === "operator" || (status.state === "rolled_back" && status.cause === "operator");
        if (!mine) return;
        const what = [actionText(record.request.kind, language), deviceName(house, record.request.target, language)]
          .filter(Boolean)
          .join(": ");
        const why = actionReason(record, language) ?? "";
        switch (status.state) {
          case "applied":
            return announce("good", what);
          case "rehearsed":
            return announce("good", t("toast.rehearsed", { what }));
          case "rolled_back":
            return announce("good", t("toast.released", { what }));
          case "skipped":
            return announce("good", t("toast.denied", { why }));
          case "denied":
            return announce("bad", t("toast.denied", { why }));
          case "failed":
            return announce("bad", t("toast.failed", { why }));
        }
      }),
    [language, t],
  );
  return (
    <div className="notices" role="status" aria-live="polite">
      {notices.map((notice) => (
        <div key={notice.id} className="notice" data-tone={notice.tone}>
          <span>{notice.text}</span>
          <button
            type="button"
            className="icon-button"
            aria-label={t("toast.close")}
            onClick={() => dismiss(notice.id)}
          >
            <Glyph name="close" size={16} />
          </button>
        </div>
      ))}
    </div>
  );
}
