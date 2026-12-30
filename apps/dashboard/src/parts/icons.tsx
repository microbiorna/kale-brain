// All marks are drawn here, on a 24 by 24 grid with one stroke weight.
import type { Severity } from "../api/types.ts";

const DEVICE: Record<string, string> = {
  ip_camera: "M3.5 7h11v7.5h-11zM14.5 9.7l5.5-2.6v7.3l-5.5-2.6M9 14.5V19M6 19h6",
  doorbell:
    "M8.5 3.5h7a1 1 0 0 1 1 1v15a1 1 0 0 1-1 1h-7a1 1 0 0 1-1-1v-15a1 1 0 0 1 1-1zM12 16a2 2 0 1 0 0-4 2 2 0 0 0 0 4z",
  smart_plug: "M6.5 9.5h11V13a5.5 5.5 0 0 1-11 0zM9.5 9.5V4.5M14.5 9.5V4.5M12 18.5V21",
  smart_tv: "M3.5 5.5h17v11h-17zM8 20h8M12 16.5V20",
  smart_speaker: "M7 3.5h10v17H7zM12 17a2.7 2.7 0 1 0 0-5.4 2.7 2.7 0 0 0 0 5.4zM12 7.5h.01",
  thermostat: "M14.2 13.5V6a2.2 2.2 0 1 0-4.4 0v7.5a4.2 4.2 0 1 0 4.4 0zM12 9.5V17",
  vacuum: "M12 20.2a8.2 8.2 0 1 0 0-16.4 8.2 8.2 0 0 0 0 16.4zM5 9h14M12 15.5h.01",
  printer: "M7 8.5V4h10v4.5M7.5 16.5H4.5v-8h15v8h-3M7.5 13.5h9V20h-9z",
  hub: "M12 12h.01M9 9a4.3 4.3 0 0 0 0 6M15 9a4.3 4.3 0 0 1 0 6M6 6a8.5 8.5 0 0 0 0 12M18 6a8.5 8.5 0 0 1 0 12",
  nas: "M5 4h14v16H5zM5 9.3h14M5 14.7h14M16 6.7h.01M16 12h.01M16 17.3h.01",
  server: "M4 4.5h16V11H4zM4 13h16v6.5H4zM7.5 7.75h.01M7.5 16.25h.01M12 7.75h4.5M12 16.25h4.5",
  router: "M4 13h16v6H4zM7.5 16h.01M11 16h.01M7.5 13V5.5M16.5 13V5.5",
  access_point: "M12 17.5h.01M8.7 14a4.8 4.8 0 0 1 6.6 0M5.4 10.5a9.5 9.5 0 0 1 13.2 0",
  phone: "M8 3h8a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zM11 18h2",
  tablet: "M5.5 3.5h13a1 1 0 0 1 1 1v15a1 1 0 0 1-1 1h-13a1 1 0 0 1-1-1v-15a1 1 0 0 1 1-1zM11 17.5h2",
  laptop: "M5.5 5h13v10.5h-13zM2.5 19h19",
  contact_sensor: "M5 3.5h9v17H5zM17 8h2.5v5H17zM11 12.2h.01",
  motion_sensor: "M6 11.5a6 6 0 0 1 12 0zM8.3 15l-1.6 3.5M12 15v4M15.7 15l1.6 3.5",
  vibration_sensor: "M9 5.5h6v13H9zM6 9v6M3.2 10.5v3M18 9v6M20.8 10.5v3",
  smoke_detector:
    "M4 5h16v3.5a3 3 0 0 1-3 3H7a3 3 0 0 1-3-3zM12 8.2h.01M8.5 14.5c-1 1.2 1 2.3 0 3.5s1 1.8 0 2.5M12 14.5c-1 1.2 1 2.3 0 3.5s1 1.8 0 2.5M15.5 14.5c-1 1.2 1 2.3 0 3.5s1 1.8 0 2.5",
  smart_lock: "M6 11h12v9H6zM8.3 11V7.7a3.7 3.7 0 0 1 7.4 0V11M12 14.5v2",
  siren: "M7 16v-4.5a5 5 0 0 1 10 0V16M5 16h14v4H5zM12 2.8v1.4M4 6.5l1.3 1M20 6.5l-1.3 1",
  microphone:
    "M12 3.5a2.7 2.7 0 0 1 2.7 2.7v5a2.7 2.7 0 0 1-5.4 0v-5A2.7 2.7 0 0 1 12 3.5zM6.2 11.5a5.8 5.8 0 0 0 11.6 0M12 17.3v3.2",
  rf_scanner: "M12 12l5.5-6M12 20.2a8.2 8.2 0 1 1 8.2-8.2M12 16.2a4.2 4.2 0 1 1 4.2-4.2",
  unknown: "M8.8 9.2a3.2 3.2 0 1 1 4.7 2.8c-1 .6-1.5 1.2-1.5 2.4M12 18h.01",
};

export const DEVICE_CLASSES = Object.keys(DEVICE);

const GLYPH = {
  check: "M5 12.5l4.5 4.5L19 7.5",
  close: "M6 6l12 12M18 6L6 18",
  shield: "M12 3.5l7.5 2.7v5.3c0 4.6-3.1 7.7-7.5 9.2-4.4-1.5-7.5-4.6-7.5-9.2V6.2z",
  lock: "M6 11h12v9H6zM8.3 11V7.7a3.7 3.7 0 0 1 7.4 0V11",
  unlock: "M6 11h12v9H6zM8.3 11V7.7a3.7 3.7 0 0 1 7-1.7",
  play: "M8 5.5v13l10.5-6.5z",
  pause: "M8.5 5.5v13M15.5 5.5v13",
  download: "M12 4v11M7.5 11l4.5 4.5 4.5-4.5M5 20h14",
  trash: "M5 7h14M10 7V4.5h4V7M7 7l.8 13h8.4L17 7M10.5 11v5.5M13.5 11v5.5",
  cut: "M4 12h5M15 12h5M10.5 7.5l-1 9M14.5 7.5l-1 9",
  back: "M14.5 5.5L8 12l6.5 6.5",
  search: "M10.8 17.3a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM15.6 15.6L20 20",
  pencil: "M5 19l.9-3.9L15.5 5.5l3 3L8.9 18.1z",
} as const;

export type GlyphName = keyof typeof GLYPH;

interface MarkProps {
  size?: number;
  className?: string | undefined;
}

function Drawing({ path, size = 20, className }: MarkProps & { path: string }) {
  return (
    <svg className={className} width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <path d={path} fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function DeviceIcon({ kind, ...rest }: MarkProps & { kind: string }) {
  return <Drawing path={DEVICE[kind] ?? (DEVICE.unknown as string)} {...rest} />;
}

export function Glyph({ name, ...rest }: MarkProps & { name: GlyphName }) {
  return <Drawing path={GLYPH[name]} {...rest} />;
}

/** Severity is told by shape as well as colour: dot, ring, triangle, diamond, octagon. */
export function SeverityMark({ severity, size = 14 }: { severity: Severity; size?: number }) {
  const shape = {
    info: <circle cx="8" cy="8" r="2.5" fill="currentColor" />,
    low: <circle cx="8" cy="8" r="4.5" fill="none" stroke="currentColor" strokeWidth="2" />,
    medium: <path d="M8 2l6.5 11.5h-13z" fill="currentColor" />,
    high: <path d="M8 1l7 7-7 7-7-7z" fill="currentColor" />,
    critical: (
      <>
        <path d="M5 1h6l4 4v6l-4 4H5l-4-4V5z" fill="currentColor" />
        <path d="M8 4.2v4.6M8 11.4v.4" stroke="var(--page)" strokeWidth="2" strokeLinecap="round" />
      </>
    ),
  }[severity];
  return (
    <svg className={`severity severity-${severity}`} width={size} height={size} viewBox="0 0 16 16" aria-hidden="true">
      {shape}
    </svg>
  );
}

/** The gate of the castle: the mark of the product. */
export function KaleMark({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <path d="M4 28V7h5v4.5h4.5V7h5v4.5H23V7h5v21h-8.5v-7a3.5 3.5 0 0 0-7 0v7z" fill="currentColor" />
    </svg>
  );
}
