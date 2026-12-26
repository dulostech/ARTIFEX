// Pure client-side helpers for the C2 workspace: tab storage, URL tab state,
// responsive tiers, rail/drawer geometry, and activity-log sanitization.
// Kept free of React and alias imports so node --test can exercise them.

import type { C2SessionDTO } from "./c2-types.ts";

export const C2_TABS_STORAGE_KEY = "artifex.c2.tabs.v1";
export const C2_RAIL_STORAGE_KEY = "artifex.c2.rail.v1";
export const C2_PHONE_PEEK_HEIGHT = 56;
export const C2_RAIL_COLLAPSED_WIDTH = 48;
export const C2_RAIL_DEFAULT_WIDTH = 320;
export const C2_RAIL_FOLDABLE_MAX_WIDTH = 320;

export type C2TabId = "sessions" | "settings" | `session:${number}`;
export type C2Tier = "phone" | "foldable" | "desktop";
export type C2PhoneSnap = "peek" | "half" | "full";
export type C2SessionTabState = "live" | "closed" | "deleted" | "error";

export interface C2RailPrefs {
  collapsed: boolean;
  width: number;
  phoneSnap: C2PhoneSnap;
}

export function parseSessionId(raw: unknown): number | null {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw <= 0) return null;
  return raw;
}

export function guardStorageGet(key: string): string | null {
  try {
    if (typeof window === "undefined") return null;
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

// parseStoredTabs accepts only the versioned object written by this app and
// drops invalid or duplicate ids instead of trusting browser storage.
export function parseStoredTabs(raw: string | null | undefined): number[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return [];
    const obj = parsed as { version?: unknown; sessionIds?: unknown };
    if (obj.version !== 1 || !Array.isArray(obj.sessionIds)) return [];
    const out: number[] = [];
    for (const value of obj.sessionIds) {
      const id = parseSessionId(value);
      if (id !== null && !out.includes(id)) out.push(id);
    }
    return out;
  } catch {
    return [];
  }
}

export function serializeStoredTabs(ids: number[]): string {
  const clean: number[] = [];
  for (const id of ids) {
    const valid = parseSessionId(id);
    if (valid !== null && !clean.includes(valid)) clean.push(valid);
  }
  return JSON.stringify({ version: 1, sessionIds: clean });
}

export function addOpenTab(ids: number[], id: number): number[] {
  const valid = parseSessionId(id);
  if (valid === null || ids.includes(valid)) return ids;
  return [...ids, valid];
}

export function removeOpenTab(ids: number[], id: number): number[] {
  return ids.filter((value) => value !== id);
}

export function sessionTabId(id: number): C2TabId {
  return `session:${id}`;
}

export function parseTabId(raw: string | null | undefined): C2TabId | null {
  if (!raw) return null;
  if (raw === "sessions" || raw === "settings") return raw;
  const match = /^session:([1-9]\d*)$/.exec(raw);
  if (!match) return null;
  const id = Number(match[1]);
  if (!Number.isSafeInteger(id) || id <= 0) return null;
  return `session:${id}`;
}

export function parseSessionTabId(tab: C2TabId): number | null {
  if (!tab.startsWith("session:")) return null;
  const parsed = parseTabId(tab);
  if (!parsed) return null;
  return Number(parsed.slice("session:".length));
}

export function readTabFromSearch(search: string): C2TabId {
  const raw = search.startsWith("?") ? search.slice(1) : search;
  const params = new URLSearchParams(raw);
  return parseTabId(params.get("tab")) ?? "sessions";
}

export function withTabParam(search: string, tab: C2TabId): string {
  const raw = search.startsWith("?") ? search.slice(1) : search;
  const params = new URLSearchParams(raw);
  params.set("tab", tab);
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}

// nextActiveAfterClose picks the neighbour tab when the active session tab is
// closed; closing a background tab leaves the active canvas object untouched.
export function nextActiveAfterClose(openTabs: number[], activeTab: C2TabId, closing: C2TabId): C2TabId {
  if (activeTab !== closing) return activeTab;
  if (!closing.startsWith("session:")) return "sessions";
  const closingId = Number(closing.slice("session:".length));
  const idx = openTabs.indexOf(closingId);
  const rest = openTabs.filter((id) => id !== closingId);
  if (rest.length === 0) return "sessions";
  const nextIndex = Math.max(0, Math.min(idx < 0 ? rest.length - 1 : idx, rest.length - 1));
  return sessionTabId(rest[nextIndex]);
}

export function sessionTabState(
  dto: C2SessionDTO | null | undefined,
  lookup: "found" | "missing" | "error" | null,
): C2SessionTabState {
  if (dto) return dto.live && dto.status === "active" ? "live" : "closed";
  if (lookup === "missing") return "deleted";
  return "error";
}

export function c2Tier(viewportWidth: number): C2Tier {
  if (viewportWidth < 600) return "phone";
  if (viewportWidth < 1024) return "foldable";
  return "desktop";
}

// clampRailWidth caps the docked rail at half the viewport while leaving the
// canvas at least 420px wide (or the configured minimum on narrow viewports).
export function clampRailWidth(viewportWidth: number, requested: number): number {
  const minRail = 260;
  const maxByViewport = Math.max(minRail, Math.floor(viewportWidth * 0.5));
  const maxByCanvas = Math.max(minRail, viewportWidth - 420);
  const maxRail = Math.min(maxByViewport, maxByCanvas);
  const minRailClamped = Math.min(minRail, maxRail);
  const target = Number.isFinite(requested) ? requested : C2_RAIL_DEFAULT_WIDTH;
  return Math.round(Math.min(Math.max(target, minRailClamped), maxRail));
}

export function railWidthForTier(
  tier: C2Tier,
  viewportWidth: number,
  prefs: Pick<C2RailPrefs, "collapsed" | "width">,
): number {
  if (tier === "phone") return 0;
  if (prefs.collapsed) return C2_RAIL_COLLAPSED_WIDTH;
  if (tier === "foldable") {
    return Math.min(C2_RAIL_FOLDABLE_MAX_WIDTH, Math.max(240, Math.floor(viewportWidth * 0.45)));
  }
  return clampRailWidth(viewportWidth, prefs.width);
}

export function phoneSnapHeight(snap: C2PhoneSnap, viewportHeight: number): number {
  if (snap === "full") return Math.round(viewportHeight * 0.85);
  if (snap === "half") return Math.round(viewportHeight * 0.45);
  return C2_PHONE_PEEK_HEIGHT;
}

export function nextPhoneSnap(snap: C2PhoneSnap): C2PhoneSnap {
  if (snap === "peek") return "half";
  if (snap === "half") return "full";
  return "peek";
}

export function parsePhoneSnap(raw: unknown): C2PhoneSnap {
  if (raw === "peek" || raw === "half" || raw === "full") return raw;
  return "peek";
}

// parseRailPrefs validates stored rail preferences; stale or malformed values
// fall back to the tier default rather than rendering an unusable rail.
export function parseRailPrefs(raw: string | null | undefined, tier: C2Tier, viewportWidth: number): C2RailPrefs {
  const fallback: C2RailPrefs = {
    collapsed: tier === "foldable",
    width: C2_RAIL_DEFAULT_WIDTH,
    phoneSnap: "peek",
  };
  if (!raw) return fallback;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return fallback;
    const obj = parsed as { version?: unknown; collapsed?: unknown; width?: unknown; phoneSnap?: unknown };
    if (obj.version !== 1) return fallback;
    const width = typeof obj.width === "number" ? clampRailWidth(viewportWidth, obj.width) : C2_RAIL_DEFAULT_WIDTH;
    return {
      collapsed: typeof obj.collapsed === "boolean" ? obj.collapsed : fallback.collapsed,
      width,
      phoneSnap: parsePhoneSnap(obj.phoneSnap),
    };
  } catch {
    return fallback;
  }
}

export function serializeRailPrefs(prefs: C2RailPrefs): string {
  return JSON.stringify({
    version: 1,
    collapsed: prefs.collapsed,
    width: Math.round(prefs.width),
    phoneSnap: parsePhoneSnap(prefs.phoneSnap),
  });
}

const SECRET_KEY = /token|secret|password|authorization|cookie/i;
const TOKEN_VALUE = /c2t_[A-Za-z0-9_-]{8,}/g;

export function redactTokensInText(text: string): string {
  return text.replace(TOKEN_VALUE, "c2t_***");
}

// sanitizeActivityMeta strips secret-named fields and task-token-looking values
// before an action is stored in the in-memory UI activity log.
export function sanitizeActivityMeta(meta: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!meta) return {};
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(meta)) {
    if (SECRET_KEY.test(key)) continue;
    if (typeof value === "string") out[key] = redactTokensInText(value);
    else if (typeof value === "number" || typeof value === "boolean" || value === null) out[key] = value;
  }
  return out;
}

export interface C2UiActivityEntry {
  id: number;
  at: number;
  action: string;
  detail: string;
}

export function buildUiActivityEntry(id: number, at: number, action: string, meta?: Record<string, unknown>): C2UiActivityEntry {
  const clean = sanitizeActivityMeta(meta);
  const detail = Object.entries(clean)
    .map(([key, value]) => `${key}=${typeof value === "string" ? redactTokensInText(value) : String(value)}`)
    .join(" ");
  return { id, at, action: redactTokensInText(action), detail: redactTokensInText(detail) };
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "0 B";
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

export function toC2Date(value: string | number | null | undefined): Date | null {
  if (value === null || value === undefined || value === "") return null;
  if (typeof value === "number") return new Date(value < 1e12 ? value * 1000 : value);
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatC2Time(value: string | number | null | undefined, locale: string): string {
  const date = toC2Date(value);
  return date ? date.toLocaleString(locale) : "—";
}
