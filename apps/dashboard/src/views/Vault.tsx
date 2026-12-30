// Encrypted clips. They are decrypted by the server, frame by frame, only while somebody watches.
import { useEffect, useState } from "react";
import { api } from "../api/client.ts";
import { useHouse, useKale } from "../api/store.ts";
import type { Clip } from "../api/types.ts";
import { useLang } from "../i18n.ts";
import { deviceName } from "../lib/describe.ts";
import { useFormat } from "../lib/format.ts";
import { announce, explain } from "../lib/notices.ts";
import { Link, navigate } from "../lib/router.tsx";
import { ConfirmButton } from "../parts/controls.tsx";
import { Glyph } from "../parts/icons.tsx";

function Player({ clip, onDelete }: { clip: Clip; onDelete: () => void }) {
  const house = useHouse();
  const language = useLang();
  const { t } = language;
  const format = useFormat();
  const [frame, setFrame] = useState(0);
  const [playing, setPlaying] = useState(false);
  const last = clip.frames.length - 1;

  useEffect(() => {
    if (!playing) return;
    if (frame >= last) {
      setPlaying(false);
      return;
    }
    const wait = (clip.frames[frame + 1] as number) - (clip.frames[frame] as number);
    const timer = setTimeout(() => setFrame(frame + 1), Math.min(1000, Math.max(60, wait)));
    return () => clearTimeout(timer);
  }, [playing, frame, last, clip.frames]);

  const camera = deviceName(house, clip.camera, language) ?? clip.camera;
  return (
    <article className="player" data-clip={clip.id}>
      <h1>{t("vault.recorded", { camera, date: format.full(clip.created_at) })}</h1>
      <figure className="picture">
        <img src={api.clipFrameUrl(clip.id, frame)} alt={`${camera}, ${format.seconds(clip.frames[frame] ?? 0)}`} />
      </figure>
      <div className="player-bar">
        <button
          type="button"
          className="button"
          onClick={() => {
            if (!playing && frame >= last) setFrame(0);
            setPlaying(!playing);
          }}
        >
          <Glyph name={playing ? "pause" : "play"} size={18} />
          {t(playing ? "vault.pause" : "vault.play")}
        </button>
        <input
          type="range"
          min={0}
          max={last}
          value={frame}
          aria-label={t("vault.frame")}
          aria-valuetext={format.seconds(clip.frames[frame] ?? 0)}
          onChange={(event) => {
            setPlaying(false);
            setFrame(Number(event.target.value));
          }}
        />
        <time>{format.seconds(clip.frames[frame] ?? 0)}</time>
      </div>
      <p className="situation-buttons">
        {clip.incident && (
          <Link className="button" to={{ view: "incidents", id: clip.incident }}>
            {t("incidents.open")}
          </Link>
        )}
        <ConfirmButton
          question={t("vault.confirm")}
          yes={t("vault.delete_yes")}
          no={t("device.cancel")}
          onConfirm={onDelete}
        >
          <Glyph name="trash" size={18} />
          {t("vault.delete")}
        </ConfirmButton>
      </p>
    </article>
  );
}

export function Vault({ id }: { id: string | null }) {
  const house = useHouse();
  const version = useKale((s) => s.clipsVersion);
  const language = useLang();
  const { t } = language;
  const format = useFormat();
  const [vault, setVault] = useState<{ clips: Clip[]; used_bytes: number } | null>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new version means the list has changed
  useEffect(() => {
    let alive = true;
    api.clips().then(
      (found) => alive && setVault(found),
      (error) => alive && announce("bad", explain(error, language)),
    );
    return () => {
      alive = false;
    };
  }, [version, language]);
  if (!vault) return null;
  const clips = [...vault.clips].sort((a, b) => b.created_at - a.created_at);
  const shown = clips.find((c) => c.id === id);
  const remove = async (clip: Clip) => {
    try {
      await api.deleteClip(clip.id);
      setVault(await api.clips());
      navigate({ view: "vault", id: null }, true);
    } catch (error) {
      announce("bad", explain(error, language));
    }
  };
  return (
    <div className="split" data-detail={shown ? true : undefined}>
      <nav className="split-list" aria-label={t("vault.title")}>
        <h1 className="page-title">{t("vault.title")}</h1>
        {clips.length === 0 ? (
          <p className="quiet measure">{t("vault.empty")}</p>
        ) : (
          <>
            <p className="quiet">{t("vault.used", { size: format.bytes(vault.used_bytes) })}</p>
            <ul>
              {clips.map((clip) => (
                <li key={clip.id}>
                  <Link
                    to={{ view: "vault", id: clip.id }}
                    className="list-row"
                    aria-current={clip.id === id || undefined}
                  >
                    <Glyph name="play" size={18} />
                    <span>
                      {deviceName(house, clip.camera, language)}
                      <span className="meta">
                        <time>{format.full(clip.created_at)}</time>
                        <span>{t("vault.frames", { n: format.number(clip.frames.length) })}</span>
                        <span>{t(clip.masked ? "vault.masked" : "vault.clear")}</span>
                      </span>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          </>
        )}
      </nav>
      <div className="split-detail">
        {shown ? (
          <Player key={shown.id} clip={shown} onDelete={() => remove(shown)} />
        ) : (
          clips.length > 0 && <p className="quiet split-hint">{t("vault.pick")}</p>
        )}
      </div>
    </div>
  );
}
