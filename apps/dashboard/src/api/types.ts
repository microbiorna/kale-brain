// Shapes sent by kaled. Field names follow the Rust types they come from.

export type Lang = "tr" | "en";
export interface Text {
  tr: string;
  en: string;
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Domain = "cyber" | "physical" | "rf" | "system";
export type HomeMode = "home" | "night" | "away";
export type ShieldPolicy = "auto" | "on" | "off";
export type Trust = "unknown" | "trusted" | "admin";

export interface Point {
  x: number;
  y: number;
}

export interface Zone {
  id: string;
  name: Text;
  kind: "indoor" | "outdoor";
  polygon: Point[];
  passages: Point[];
}

export interface DeviceState {
  open?: boolean;
  motion?: boolean;
  lock?: "locked" | "unlocked" | "jammed" | "forced";
  on?: boolean;
  online?: boolean;
  last_event?: number;
  last_alert?: number;
}

export interface Device {
  id: string;
  name: Text;
  class: string;
  trust: Trust;
  zone: string | null;
  mac: string | null;
  ip: string | null;
  aliases: string[];
  vendor: string | null;
  perimeter: boolean;
  position: Point | null;
  owner: string | null;
  first_seen: number | null;
  indoor: boolean;
  state: DeviceState;
  dna: ["learning" | "active", number] | null;
}

export interface KaleEvent {
  id: number;
  ts: number;
  source: string;
  domain: Domain;
  severity: Severity;
  device?: string;
  zone?: string;
  kind: { type: string } & Record<string, unknown>;
  summary: Text;
  ledger_seq?: number;
}

export interface Evidence {
  event_id: number;
  ledger_seq: number | null;
  ts: number;
  domain: Domain;
  stage: string;
  device: string | null;
  zone: string | null;
  db: number;
  count: number;
  summary: Text;
  /** Who was on the other end: a server's name or address, or a neighbour's address. */
  counterpart?: string;
}

export interface Stage {
  id: string;
  label: Text;
  required: boolean;
  satisfied: boolean;
  db: number;
}

export type Scope = { type: "site" } | { type: "device"; id: string };

export type ActionKind =
  | { type: "block_internet" }
  | { type: "quarantine" }
  | { type: "dns_sinkhole"; domain: string }
  | { type: "lock_doors" }
  | { type: "sound_siren" }
  | { type: "capture_clip" }
  | { type: "notify" }
  | { type: "lockdown" }
  | { type: "isolate_unknown" };

export type ActionStatus =
  | { state: "proposed" }
  | { state: "applied"; driver: string; expires_at: number | null }
  | { state: "rehearsed"; expires_at: number | null }
  | { state: "denied"; reason: Text }
  | { state: "failed"; error: string }
  | { state: "rolled_back"; cause: "ttl_expired" | "operator" | "health_check" | "dead_man" | "protected" }
  | { state: "skipped"; reason: Text };

export interface ActionRecord {
  request: {
    id: string;
    at: number;
    kind: ActionKind;
    target: string | null;
    incident: string | null;
    ttl_s: number | null;
    auto: boolean;
    by: string;
    reason: Text;
  };
  status: ActionStatus;
  at: number;
  detail?: string[];
}

export type IncidentStatus = "open" | "contained" | "resolved" | "dismissed" | "merged";

export interface Incident {
  id: string;
  rule: string;
  title: Text;
  why: Text;
  severity: Severity;
  status: IncidentStatus;
  scope: Scope;
  opened_at: number;
  updated_at: number;
  closed_at: number | null;
  prior_db: number;
  score_db: number;
  confidence: number;
  stages: Stage[];
  evidence: Evidence[];
  context: { label: Text; db: number }[];
  attack: string[];
  actions: ActionRecord[];
  break_glass: boolean;
  merged_into: string | null;
  absorbed: string[];
}

export interface Block {
  id: string;
  kind: ActionKind;
  devices: string[];
  applied_at: number;
  expires_at: number | null;
  auto: boolean;
  by: string;
  driver: string;
  incident: string | null;
  stuck: boolean;
  reason: Text;
}

export type FlowPeer =
  { type: "external"; name: string } | { type: "device"; id: string } | { type: "local"; ip: string };

export interface Flow {
  device: string;
  peer: FlowPeer;
  ip: string;
  port: number;
  bps_out: number;
  bps_in: number;
  total_out: number;
  total_in: number;
  encrypted: boolean;
  flagged: boolean;
}

export interface RadioNode {
  device: string;
  lqi: number;
  baseline: number;
  degraded: boolean;
  lost: boolean;
  last_seen: number;
}

export interface Chain {
  rule: string;
  title: Text;
  scope: Scope;
  score_db: number;
  fire_db: number;
  fired: boolean;
  stages: Stage[];
}

export interface CameraView {
  device: string;
  online: boolean;
  disposition: "clear" | "mask_people" | "blackout";
  people: number;
  last_frame: number | null;
}

export interface Tracker {
  address: string;
  kind: string;
  dwell_s: number;
  rssi: number;
  separated: boolean;
}

export interface Rule {
  id: string;
  title: Text;
  why: Text;
  severity: Severity;
  attack: string[];
}

export interface Household {
  mode: HomeMode;
  shield: ShieldPolicy;
  shield_active: boolean;
  glass_broken: boolean;
  residents_home: string[];
  maintenance_until: number | null;
  devices: Device[];
  blocks: Block[];
  trackers: Tracker[];
}

export interface Pulse {
  now: number;
  night: boolean;
  threat: Severity;
  states: Record<string, DeviceState>;
  flows: Flow[];
  radio: RadioNode[];
  chains: Chain[];
  cameras: CameraView[];
  siren_until: number | null;
  ledger: { entries: number; head: string | null; public_key: string };
  traffic: { frames: number; bytes: number; malformed: number };
}

export type ScenarioId = "silent_camera_leak" | "rf_jam_break_in" | "iot_lateral" | "innocent_day";

export interface ScenarioReport {
  scenario: ScenarioId;
  title: Text;
  passed: boolean;
  signals: number;
  events: number;
  detected_after_s: number | null;
  contained_after_s: number | null;
  incidents: [string, string, Severity][];
  checks: { name: Text; passed: boolean; detail: string }[];
}

export interface ScenarioStatus {
  scenario: ScenarioId;
  phase: "approaching" | "running" | "finished";
  starts_at: number;
  ends_at: number;
  progress: number;
  report: ScenarioReport | null;
}

export interface Snapshot extends Household, Pulse {
  demo: boolean;
  scenario: ScenarioStatus | null;
  timezone: string;
  zones: Zone[];
  rules: Rule[];
  drivers: string[];
  events: KaleEvent[];
  incidents: Incident[];
}

export interface Clip {
  id: string;
  camera: string;
  created_at: number;
  incident: string | null;
  frames: number[];
  masked: boolean;
}

export interface ScenarioInfo {
  id: ScenarioId;
  title: Text;
  story: Text;
  attack: boolean;
  local_time: string;
  seconds: number;
}

export interface Dna {
  device: string;
  phase: "learning" | "active";
  progress: number;
  windows: number;
  withheld: number;
  fingerprint: string;
  hours: number[];
  destinations: [string, number][];
  ja4: [string, number][];
  ports: [string, number][];
  typical_bytes_out: number;
  novelty: number;
  first_seen: number;
  last_seen: number;
}

export interface LedgerEntry {
  seq: number;
  ts: number;
  sealed_at: number;
  kind: "event" | "incident" | "action" | "admin" | "system" | "checkpoint";
  payload: string;
  prev_hash: string;
  hash: string;
  sig: string;
}

export interface VerifyReport {
  ok: boolean;
  entries: number;
  checkpoints: number;
  head: string | null;
  public_key: string;
  fault: { seq: number; kind: string } | null;
  took_ms: number;
}

export interface Health {
  status: string;
  version: string;
  demo: boolean;
  auth_required: boolean;
  signed_in: boolean;
}

export interface DevicePatch {
  name?: Text;
  class?: string;
  zone?: string;
  perimeter?: boolean;
  position?: Point;
}

export type Command =
  | { type: "set_mode"; mode: HomeMode }
  | { type: "set_shield"; policy: ShieldPolicy }
  | { type: "set_maintenance"; minutes: number }
  | { type: "enforce"; action: ActionKind; device?: string; ttl_s?: number }
  | { type: "release"; action: string }
  | { type: "make_permanent"; action: string }
  | { type: "approve"; action: string }
  | { type: "set_trust"; device: string; trust: Trust }
  | { type: "update_device"; device: string; patch: DevicePatch }
  | { type: "approve_destination"; device: string; destination: string }
  | { type: "forget_dna"; device: string }
  | { type: "trust_tracker"; address: string }
  | { type: "close_incident"; incident: string; false_alarm: boolean }
  | { type: "silence_siren" };
