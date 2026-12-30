import type {
  Clip,
  Command,
  Dna,
  Health,
  LedgerEntry,
  ScenarioId,
  ScenarioInfo,
  ScenarioReport,
  VerifyReport,
} from "./types.ts";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function request(path: string, init?: RequestInit): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, { credentials: "same-origin", ...init });
  } catch {
    throw new ApiError(0, "unreachable", "KALE is not reachable");
  }
  if (response.ok) return response;
  const body: { error?: string; message?: string } = await response.json().catch(() => ({}));
  throw new ApiError(response.status, body.error ?? "unknown", body.message ?? response.statusText);
}

async function json<T>(path: string, init?: RequestInit): Promise<T> {
  return (await request(path, init)).json() as Promise<T>;
}

function post(path: string, body?: unknown): Promise<Response> {
  return request(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body ?? {}),
  });
}

export const api = {
  health: () => json<Health>("/health"),
  signIn: (token: string) => post("/session", { token }),
  signOut: () => request("/session", { method: "DELETE" }),
  command: (command: Command) => post("/command", command),
  dna: (device: string) => json<Dna>(`/devices/${encodeURIComponent(device)}/dna`),
  clips: () => json<{ clips: Clip[]; used_bytes: number }>("/clips"),
  deleteClip: (id: string) => request(`/clips/${id}`, { method: "DELETE" }),
  ledger: (from: number, limit: number) => json<LedgerEntry[]>(`/ledger?from=${from}&limit=${limit}`),
  verifyLedger: async () => (await post("/ledger/verify")).json() as Promise<VerifyReport>,
  witness: (seq: number, hash: string) => json<{ contained: boolean }>(`/ledger/witness?seq=${seq}&hash=${hash}`),
  scenarios: () => json<ScenarioInfo[]>("/scenarios"),
  startScenario: (id: ScenarioId, speed: number) => post(`/scenarios/${id}?speed=${speed}`),
  drill: async () => (await post("/drill")).json() as Promise<ScenarioReport[]>,
  /** Resolves to null when the Privacy Shield keeps the camera dark. */
  cameraImage: async (device: string): Promise<Blob | null> => {
    const response = await request(`/cameras/${encodeURIComponent(device)}/image`);
    return response.status === 204 ? null : response.blob();
  },
  clipFrameUrl: (id: string, frame: number) => `/api/clips/${id}/frames/${frame}`,
  bundleUrl: (incident: string) => `/api/incidents/${encodeURIComponent(incident)}/bundle`,
};
