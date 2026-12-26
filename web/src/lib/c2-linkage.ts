// Pure validation and option-pool helpers for the C2 session linkage/triage
// panel. Kept free of React so the server rules are mirrored and unit-testable:
// - origin=rce requires >=1 linked same-task finding (finding status not required)
// - origin=foothold requires a linked foothold
// - origin=manual may remain unlinked
// - peer_hostname_hint <= 255 runes, no control characters
// - asset/foothold/finding mismatches are warnings only, never hard blocks

import type { C2SessionDTO } from "./c2-types";

export const C2_MAX_HINT_RUNES = 255;
export const C2_ORIGINS = ["rce", "foothold", "manual"] as const;

export interface C2AssetOption {
  id: number;
  label: string;
  ip?: string;
  type?: string;
  task_ids?: number[];
}

export interface C2FootholdOption {
  id: number;
  task_id: number;
  asset_id: number | null;
  label: string;
  ip?: string;
  status?: string;
}

export interface C2FindingOption {
  id: number;
  name: string;
  severity?: string;
  status?: string;
  asset_ids: number[];
}

export type C2LinkageWarningKey =
  | "c2.warnPendingTriage"
  | "c2.warnUnlinkedAsset"
  | "c2.warnOriginRceUnlinked"
  | "c2.warnOriginFootholdUnlinked"
  | "c2.warnOriginFootholdNoAsset"
  | "c2.warnFootholdAssetMismatch"
  | "c2.warnFindingAssetMismatch";

export type C2ValidationKey =
  | "c2.errOriginInvalid"
  | "c2.errOriginRceNeedsFinding"
  | "c2.errOriginFootholdNeedsLink"
  | "c2.errHintTooLong"
  | "c2.errHintControl"
  | "c2.errAssetMissing"
  | "c2.errFootholdMissing"
  | "c2.errFindingMissing"
  | "c2.errFindingRequired";

export function c2AssetLabel(asset: C2AssetOption): string {
  let addr = `#${asset.id}`;
  if (asset.ip !== undefined && asset.ip !== "") {
    addr = asset.ip;
  } else if (asset.label !== "") {
    addr = asset.label;
  }
  return asset.type ? `${addr} (${asset.type})` : addr;
}

export function c2FootholdLabel(f: C2FootholdOption): string {
  const parts = [`#${f.id}`];
  if (f.label) parts.push(f.label);
  if (f.ip && f.ip !== f.label) parts.push(f.ip);
  return parts.join(" · ");
}

export function c2FindingLabel(f: C2FindingOption): string {
  const name = f.name || `#${f.id}`;
  return f.severity ? `#${f.id} · ${name} [${f.severity}]` : `#${f.id} · ${name}`;
}

/** Validate an operator-supplied peer_hostname_hint against server rules. */
export function c2ValidateHint(raw: string): { ok: true; value: string } | { ok: false; key: C2ValidationKey } {
  const value = raw.trim();
  if ([...value].length > C2_MAX_HINT_RUNES) return { ok: false, key: "c2.errHintTooLong" };
  for (const ch of value) {
    const code = ch.codePointAt(0) ?? 0;
    if (code < 0x20 || code === 0x7f) return { ok: false, key: "c2.errHintControl" };
  }
  return { ok: true, value };
}

/** Validate the origin triage against the session's current linkage. */
export function c2ValidateOrigin(
  origin: string,
  session: Pick<C2SessionDTO, "foothold_id" | "finding_ids">,
): { ok: true; origin: (typeof C2_ORIGINS)[number] } | { ok: false; key: C2ValidationKey } {
  if (!C2_ORIGINS.includes(origin as (typeof C2_ORIGINS)[number])) {
    return { ok: false, key: "c2.errOriginInvalid" };
  }
  if (origin === "rce" && session.finding_ids.length === 0) {
    return { ok: false, key: "c2.errOriginRceNeedsFinding" };
  }
  if (origin === "foothold" && session.foothold_id === null) {
    return { ok: false, key: "c2.errOriginFootholdNeedsLink" };
  }
  return { ok: true, origin: origin as (typeof C2_ORIGINS)[number] };
}

/** Assets selectable for a session are restricted to the session's task. */
export function c2AssetPoolForTask(assets: C2AssetOption[], taskId: number): C2AssetOption[] {
  return assets.filter((a) => {
    if (!Number.isFinite(a.id) || a.id <= 0) return false;
    return Array.isArray(a.task_ids) && a.task_ids.includes(taskId);
  });
}

/** Footholds selectable for a session are restricted to the session's task (task 0 is the server's detached wildcard). */
export function c2FootholdPoolForTask(footholds: C2FootholdOption[], taskId: number): C2FootholdOption[] {
  return footholds.filter((f) => (f.task_id === taskId || f.task_id === 0) && f.id > 0);
}

/** Linked findings shown for a session (only ids the session already carries). */
export function c2LinkedFindings(session: Pick<C2SessionDTO, "finding_ids">, findings: C2FindingOption[]): C2FindingOption[] {
  const byId = new Map(findings.map((f) => [f.id, f]));
  return session.finding_ids
    .map((id) => byId.get(id) ?? { id, name: `#${id}`, asset_ids: [] })
    .sort((a, b) => a.id - b.id);
}

/** Findings in the task pool not yet linked to the session. */
export function c2AttachableFindings(
  session: Pick<C2SessionDTO, "finding_ids">,
  findings: C2FindingOption[],
): C2FindingOption[] {
  const linked = new Set(session.finding_ids);
  return findings.filter((f) => !linked.has(f.id)).sort((a, b) => a.id - b.id);
}

/** Warnings are derived, never blocking: they never disable origin/link actions. */
export function c2LinkageWarnings(
  session: Pick<C2SessionDTO, "origin" | "asset_id" | "foothold_id" | "finding_ids" | "pending_triage">,
): C2LinkageWarningKey[] {
  const out: C2LinkageWarningKey[] = [];
  if (session.origin === "unknown" || session.pending_triage) out.push("c2.warnPendingTriage");
  if (session.asset_id === null) out.push("c2.warnUnlinkedAsset");
  if (session.origin === "rce" && session.finding_ids.length === 0) out.push("c2.warnOriginRceUnlinked");
  if (session.origin === "foothold") {
    if (session.foothold_id === null) out.push("c2.warnOriginFootholdUnlinked");
    else if (session.asset_id === null) out.push("c2.warnOriginFootholdNoAsset");
  }
  return out;
}

/** Linked foothold that points at a different asset than the session asset. */
export function c2FootholdAssetMismatch(
  session: Pick<C2SessionDTO, "asset_id" | "foothold_id">,
  footholds: C2FootholdOption[],
): boolean {
  if (session.foothold_id === null || session.asset_id === null) return false;
  const foothold = footholds.find((f) => f.id === session.foothold_id);
  return !!foothold && foothold.asset_id !== null && foothold.asset_id !== session.asset_id;
}

/** Any linked finding whose assets exclude the session's linked asset. */
export function c2FindingAssetMismatch(
  session: Pick<C2SessionDTO, "asset_id" | "finding_ids">,
  findings: C2FindingOption[],
): boolean {
  if (session.asset_id === null || session.finding_ids.length === 0) return false;
  return c2LinkedFindings(session, findings).some(
    (f) => f.asset_ids.length > 0 && !f.asset_ids.includes(session.asset_id as number),
  );
}

/** Build the POST body for /c2/sessions/{id}/asset (null clears the link). */
export function c2AssetPayload(assetId: number | null): { asset_id: number | null } {
  return { asset_id: assetId };
}

/** Build the POST body for /c2/sessions/{id}/foothold (null clears the link). */
export function c2FootholdPayload(footholdId: number | null): { foothold_id: number | null } {
  return { foothold_id: footholdId };
}

/** Build the POST body for /c2/sessions/{id}/findings. */
export function c2FindingsPayload(attach: number[], detach: number[] = []): { attach: number[]; detach: number[] } {
  return { attach: [...attach], detach: [...detach] };
}

/** Build the POST body for /c2/sessions/{id}/hints. */
export function c2HintsPayload(hint: string): { peer_hostname_hint: string } {
  return { peer_hostname_hint: hint };
}

/** Build the POST body for /c2/sessions/{id}/create-finding. */
export function c2CreateFindingPayload(input: {
  name: string;
  vulnclass: string;
  severity: string;
  summary: string;
  evidence: string;
}): { name: string; vulnclass: string; severity: string; summary: string; evidence: string } {
  return {
    name: input.name.trim(),
    vulnclass: input.vulnclass.trim(),
    severity: input.severity,
    summary: input.summary,
    evidence: input.evidence,
  };
}

/** Client-side check before POST create-finding (server re-validates). */
export function c2ValidateCreateFinding(input: { name: string; vulnclass: string }): boolean {
  return input.name.trim().length > 0 || input.vulnclass.trim().length > 0;
}
