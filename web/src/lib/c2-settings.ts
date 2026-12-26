// Client-side validation and error normalization for the C2 settings tab.
// Error keys reference the "c2" i18n namespace; the component translates them.

import type { C2GlobalSettings } from "./c2-types.ts";

export type C2ValidationKey =
  | "c2.invalidNumber"
  | "c2.errListenPortRange"
  | "c2.errListenPortReserved"
  | "c2.errTargetHostInvalid"
  | "c2.errTargetPortRange"
  | "c2.errGlobalMaxRange"
  | "c2.errIdleTimeoutRange"
  | "c2.errMaxSessionsRange";

export interface C2GlobalDraft {
  enabled: boolean;
  listen_port: string;
  target_host: string;
  target_port: string;
  global_max_sessions: string;
  idle_timeout_seconds: string;
}

export type C2GlobalField = keyof C2GlobalDraft;

export const C2_GLOBAL_FIELDS: readonly C2GlobalField[] = [
  "enabled",
  "listen_port",
  "target_host",
  "target_port",
  "global_max_sessions",
  "idle_timeout_seconds",
];

export interface C2GlobalParseResult {
  ok: boolean;
  errors: Partial<Record<C2GlobalField, C2ValidationKey>>;
  value?: C2GlobalSettings;
}

export interface C2ParseNumberResult {
  ok: boolean;
  value?: number;
  error?: C2ValidationKey;
}

export function draftFromGlobalSettings(settings: C2GlobalSettings): C2GlobalDraft {
  return {
    enabled: !!settings.enabled,
    listen_port: String(settings.listen_port),
    target_host: settings.target_host,
    target_port: String(settings.target_port),
    global_max_sessions: String(settings.global_max_sessions),
    idle_timeout_seconds: String(settings.idle_timeout_seconds),
  };
}

// c2GlobalDraftEqual detects unsaved edits against the last synced server
// settings so pristine drafts can follow external meta updates without
// overwriting an operator's in-progress edits.
export function c2GlobalDraftEqual(a: C2GlobalDraft, b: C2GlobalDraft): boolean {
  return C2_GLOBAL_FIELDS.every((field) => a[field] === b[field]);
}

function isIPv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith("0")) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isIPv6(host: string): boolean {
  if (!host.includes(":")) return false;
  if (!/^[0-9A-Fa-f:.]+$/.test(host)) return false;
  const colons = (host.match(/:/g) ?? []).length;
  if (colons < 2) return false;
  return host.length <= 45;
}

// validateC2TargetHost mirrors server validateC2TargetHost: hostname or IP,
// no scheme, path, whitespace, or all-numeric dotted names.
export function validateC2TargetHost(raw: string): boolean {
  const host = raw.trim();
  if (!host || host.length > 253) return false;
  if (/[\s/\\]/.test(host) || host.includes("://")) return false;
  if (isIPv4(host) || isIPv6(host)) return true;
  if (host.includes(":")) return false;
  const labels = host.split(".");
  let allNumeric = true;
  for (const label of labels) {
    if (!label || label.length > 63) return false;
    if (label.startsWith("-") || label.endsWith("-")) return false;
    for (const ch of label) {
      const isDigit = ch >= "0" && ch <= "9";
      const allowed = isDigit || (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "-";
      if (!allowed) return false;
      if (!isDigit) allNumeric = false;
    }
  }
  return !allNumeric;
}

function parseInteger(raw: string, rangeError: C2ValidationKey, min: number, max: number): { value?: number; error?: C2ValidationKey } {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return { error: "c2.invalidNumber" };
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < min || value > max) return { error: rangeError };
  return { value };
}

export function parseC2GlobalDraft(draft: C2GlobalDraft): C2GlobalParseResult {
  const errors: Partial<Record<C2GlobalField, C2ValidationKey>> = {};
  const listen = parseInteger(draft.listen_port, "c2.errListenPortRange", 1, 65535);
  if (listen.error) errors.listen_port = listen.error;
  else if (listen.value === 8787 || listen.value === 8788) errors.listen_port = "c2.errListenPortReserved";

  const targetHost = draft.target_host.trim();
  if (!validateC2TargetHost(targetHost)) errors.target_host = "c2.errTargetHostInvalid";

  const targetPort = parseInteger(draft.target_port, "c2.errTargetPortRange", 1, 65535);
  if (targetPort.error) errors.target_port = targetPort.error;

  const globalMax = parseInteger(draft.global_max_sessions, "c2.errGlobalMaxRange", 1, 4096);
  if (globalMax.error) errors.global_max_sessions = globalMax.error;

  const idle = parseInteger(draft.idle_timeout_seconds, "c2.errIdleTimeoutRange", 60, 604800);
  if (idle.error) errors.idle_timeout_seconds = idle.error;

  if (Object.keys(errors).length > 0) return { ok: false, errors };
  return {
    ok: true,
    errors,
    value: {
      enabled: !!draft.enabled,
      listen_port: listen.value as number,
      target_host: targetHost,
      target_port: targetPort.value as number,
      global_max_sessions: globalMax.value as number,
      idle_timeout_seconds: idle.value as number,
    },
  };
}

export function parseC2MaxSessions(raw: string | number): C2ParseNumberResult {
  const text = typeof raw === "number" ? String(raw) : raw.trim();
  if (!/^\d+$/.test(text)) return { ok: false, error: "c2.invalidNumber" };
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < 1 || value > 16) {
    return { ok: false, error: "c2.errMaxSessionsRange" };
  }
  return { ok: true, value };
}

export interface C2ApiErrorInfo {
  field: string | null;
  message: string;
  status: number | null;
}

// apiErrorToField extracts the backend's field-level error contract
// `{error, field}` while staying safe for network/unknown errors.
export function apiErrorToField(
  err: unknown,
  knownFields: readonly string[],
  fallbackMessage = "request failed",
): C2ApiErrorInfo {
  const e = err as { message?: unknown; field?: unknown; status?: unknown } | null;
  const rawMessage = typeof e?.message === "string" ? e.message.trim() : "";
  const message = rawMessage || fallbackMessage;
  const rawField = typeof e?.field === "string" ? e.field : null;
  const field = rawField && knownFields.includes(rawField) ? rawField : null;
  const status = typeof e?.status === "number" ? e.status : null;
  return { field, message, status };
}

export function tokenErrorHint(status: number | null, field: string | null): "c2.tokenMasterKeyHint" | "c2.tokenRevokedHint" | null {
  if (status === 503) return "c2.tokenMasterKeyHint";
  if (status === 409 || field === "token") return "c2.tokenRevokedHint";
  return null;
}
