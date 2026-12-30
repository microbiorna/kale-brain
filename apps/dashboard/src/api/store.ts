// The live picture of the house. One WebSocket feeds one store; components subscribe to slices.
import { useSyncExternalStore } from "react";
import type {
  ActionRecord,
  DeviceState,
  Household,
  Incident,
  KaleEvent,
  Pulse,
  ScenarioStatus,
  Snapshot,
} from "./types.ts";

export type Connection = "connecting" | "live" | "lost" | "signed_out";

export interface State {
  connection: Connection;
  house: Snapshot | null;
  /** Counts up whenever a clip is stored, so the vault knows to reload. */
  clipsVersion: number;
  ledgerFault: string | null;
}

export type LiveMessage =
  | { type: "snapshot"; data: Snapshot }
  | { type: "pulse"; data: Pulse }
  | { type: "event"; data: KaleEvent }
  | { type: "incident"; data: Incident }
  | { type: "action"; data: ActionRecord }
  | { type: "household"; data: Household }
  | { type: "scenario"; data: ScenarioStatus }
  | { type: "clip"; data: unknown }
  | { type: "fault"; data: string };

const EVENT_LIMIT = 3000;

export const initialState: State = {
  connection: "connecting",
  house: null,
  clipsVersion: 0,
  ledgerFault: null,
};

/** Applies one message. Pure, so it can be tested without a server. */
export function reduce(state: State, message: LiveMessage): State {
  if (message.type === "snapshot") {
    return { ...state, connection: "live", house: message.data };
  }
  const { house } = state;
  if (!house) return state;
  switch (message.type) {
    case "pulse":
      return { ...state, house: { ...house, ...message.data } };
    case "household":
      return { ...state, house: { ...house, ...message.data } };
    case "event": {
      const event = message.data;
      // Doors and motion should not wait for the next pulse.
      const states = event.device
        ? { ...house.states, [event.device]: applyEvent(house.states[event.device], event) }
        : house.states;
      return { ...state, house: { ...house, states, events: [...house.events, event].slice(-EVENT_LIMIT) } };
    }
    case "incident": {
      const incidents = house.incidents.filter((i) => i.id !== message.data.id);
      incidents.push(message.data);
      incidents.sort((a, b) => a.opened_at - b.opened_at || a.id.localeCompare(b.id));
      return { ...state, house: { ...house, incidents } };
    }
    case "scenario":
      return { ...state, house: { ...house, scenario: message.data } };
    case "action":
      return state;
    case "clip":
      return { ...state, clipsVersion: state.clipsVersion + 1 };
    case "fault":
      return { ...state, ledgerFault: message.data };
  }
}

function applyEvent(before: DeviceState | undefined, event: KaleEvent): DeviceState {
  const next: DeviceState = { ...before, last_event: event.ts };
  const kind = event.kind;
  if (kind.type === "contact") next.open = kind.open === true;
  if (kind.type === "motion") next.motion = kind.active === true;
  if (kind.type === "relay") next.on = kind.on === true;
  if (kind.type === "camera_stream") next.online = kind.online === true;
  if (kind.type === "lock") next.lock = kind.state as NonNullable<DeviceState["lock"]>;
  if (event.severity === "medium" || event.severity === "high" || event.severity === "critical")
    next.last_alert = event.ts;
  return next;
}

let state = initialState;
const listeners = new Set<() => void>();

function set(next: State): void {
  if (next === state) return;
  state = next;
  for (const listener of listeners) listener();
}

export function getState(): State {
  return state;
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useKale<T>(select: (state: State) => T): T {
  return useSyncExternalStore(subscribe, () => select(state));
}

/** The house, for views that are only rendered once it is known. */
export function useHouse(): Snapshot {
  const house = useKale((s) => s.house);
  if (!house) throw new Error("the house is not known yet");
  return house;
}

const watchers = new Set<(message: LiveMessage) => void>();

/** Calls back for every message as it arrives, for things that happen once and are not state. */
export function onMessage(watcher: (message: LiveMessage) => void): () => void {
  watchers.add(watcher);
  return () => watchers.delete(watcher);
}

let socket: WebSocket | null = null;
let retry: ReturnType<typeof setTimeout> | undefined;
let delay = 500;

export function connect(): void {
  clearTimeout(retry);
  socket?.close();
  const url = new URL("/api/live", window.location.href);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  const current = new WebSocket(url);
  socket = current;
  // Messages may arrive in bursts. Fold them into one render per frame.
  let queue: LiveMessage[] = [];
  let scheduled = false;
  const flush = () => {
    scheduled = false;
    const batch = queue;
    queue = [];
    set(batch.reduce(reduce, state));
  };
  current.addEventListener("message", (event: MessageEvent<string>) => {
    delay = 500;
    const message = JSON.parse(event.data) as LiveMessage;
    queue.push(message);
    for (const watcher of watchers) watcher(message);
    if (!scheduled) {
      scheduled = true;
      // Hidden tabs get no animation frames but must stay current.
      if (document.hidden) setTimeout(flush, 50);
      else requestAnimationFrame(flush);
    }
  });
  current.addEventListener("close", () => {
    if (socket !== current) return;
    set({ ...state, connection: "lost" });
    retry = setTimeout(connect, delay);
    delay = Math.min(delay * 2, 10_000);
  });
}

export function disconnect(): void {
  clearTimeout(retry);
  const current = socket;
  socket = null;
  current?.close();
  set({ ...initialState, connection: "signed_out" });
}
