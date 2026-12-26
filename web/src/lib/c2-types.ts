// Wire types for the C2-lite operator API. Shapes mirror server/c2_api.go and
// server/c2_session.go sessionDTO/meta responses.

export interface C2GlobalSettings {
  enabled: boolean;
  listen_port: number;
  target_host: string;
  target_port: number;
  global_max_sessions: number;
  idle_timeout_seconds: number;
}

export interface C2ListenerSnapshot {
  running: boolean;
  listen_port?: number;
  started_at?: number;
  listener_start?: string;
}

export interface C2Limits {
  global_max_sessions: number;
  global_active_sessions: number;
  idle_timeout_seconds: number;
  max_sessions_limit: number;
  scrollback_bytes: number;
  transcript_bytes: number;
  handshake_deadline_secs: number;
}

export interface C2TaskSummary {
  task_id: number;
  max_sessions: number;
  active_sessions: number;
  token_status: string;
}

export interface C2MetaResponse {
  settings: C2GlobalSettings;
  listener: C2ListenerSnapshot;
  limits: C2Limits;
  sessions: { active: number };
  task?: C2TaskSummary;
}

export interface C2SessionDTO {
  id: number;
  task_id: number;
  asset_id: number | null;
  foothold_id: number | null;
  channel: string;
  origin: string;
  status: string;
  close_reason: string;
  peer_addr: string;
  peer_hostname_hint: string;
  lease_holder: string;
  bytes_in: number;
  bytes_out: number;
  created_at: string | number;
  last_active_at: string | number;
  closed_at: string | number | null;
  finding_ids: number[];
  unlinked_asset: boolean;
  pending_triage: boolean;
  live: boolean;
  agent_stopped: boolean;
}

export interface C2SessionListResponse {
  sessions: C2SessionDTO[];
  count: number;
}

export interface C2TokenResponse {
  task_id: number;
  token: string;
  token_status: string;
}

export interface C2TaskSettingsResponse {
  task_id: number;
  max_sessions: number;
}

export interface C2AgentStopResponse {
  session_id: number;
  agent_stopped: boolean;
}

// Per-session UI slot for an open tab. `ready` carries the latest session DTO
// (live or closed); `deleted` is shown when the session row no longer exists.
export type C2SessionSlot =
  | { id: number; state: "loading" }
  | { id: number; state: "ready"; session: C2SessionDTO }
  | { id: number; state: "deleted" }
  | { id: number; state: "error"; message: string };
