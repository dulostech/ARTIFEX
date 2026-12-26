"use client";

import { useI18n } from "@/i18n";
import * as React from "react";

import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import {
  c2AssetLabel,
  c2AssetPoolForTask,
  c2AttachableFindings,
  c2CreateFindingPayload,
  c2FindingAssetMismatch,
  c2FindingLabel,
  c2FindingsPayload,
  c2FootholdAssetMismatch,
  c2FootholdLabel,
  c2FootholdPoolForTask,
  c2HintsPayload,
  c2LinkedFindings,
  c2LinkageWarnings,
  c2ValidateCreateFinding,
  c2ValidateHint,
  c2ValidateOrigin,
  type C2AssetOption,
  type C2FindingOption,
  type C2FootholdOption,
  type C2LinkageWarningKey,
  type C2ValidationKey,
} from "@/lib/c2-linkage";
import { apiErrorToField } from "@/lib/c2-settings";
import type { C2SessionDTO } from "@/lib/c2-types";

interface C2LinkagePanelProps {
  session: C2SessionDTO;
  c2Enabled: boolean;
  onSessionUpdate: (dto: C2SessionDTO) => void;
  onLog?: (action: string, meta?: Record<string, unknown>) => void;
}

const SEVERITIES = ["critical", "high", "medium", "low"] as const;

const WARNING_KEYS: Record<C2LinkageWarningKey, Parameters<ReturnType<typeof useI18n>["t"]>[0]> = {
  "c2.warnPendingTriage": "c2.warnPendingTriage",
  "c2.warnUnlinkedAsset": "c2.warnUnlinkedAsset",
  "c2.warnOriginRceUnlinked": "c2.warnOriginRceUnlinked",
  "c2.warnOriginFootholdUnlinked": "c2.warnOriginFootholdUnlinked",
  "c2.warnOriginFootholdNoAsset": "c2.warnOriginFootholdNoAsset",
  "c2.warnFootholdAssetMismatch": "c2.warnFootholdAssetMismatch",
  "c2.warnFindingAssetMismatch": "c2.warnFindingAssetMismatch",
};

const VALIDATION_KEYS: Record<C2ValidationKey, Parameters<ReturnType<typeof useI18n>["t"]>[0]> = {
  "c2.errOriginInvalid": "c2.errOriginInvalid",
  "c2.errOriginRceNeedsFinding": "c2.errOriginRceNeedsFinding",
  "c2.errOriginFootholdNeedsLink": "c2.errOriginFootholdNeedsLink",
  "c2.errHintTooLong": "c2.errHintTooLong",
  "c2.errHintControl": "c2.errHintControl",
  "c2.errAssetMissing": "c2.errAssetMissing",
  "c2.errFootholdMissing": "c2.errFootholdMissing",
  "c2.errFindingMissing": "c2.errFindingMissing",
  "c2.errFindingRequired": "c2.errFindingRequired",
};

export function C2LinkagePanel({ session, c2Enabled, onSessionUpdate, onLog }: C2LinkagePanelProps) {
  "use no memo";
  const { t: swt } = useI18n();

  const [assets, setAssets] = React.useState<C2AssetOption[]>([]);
  const [footholds, setFootholds] = React.useState<C2FootholdOption[]>([]);
  const [findings, setFindings] = React.useState<C2FindingOption[]>([]);
  const [poolsLoading, setPoolsLoading] = React.useState(true);
  const [poolsError, setPoolsError] = React.useState("");
  const [assetSel, setAssetSel] = React.useState(session.asset_id === null ? "" : String(session.asset_id));
  const [footholdSel, setFootholdSel] = React.useState(
    session.foothold_id === null ? "" : String(session.foothold_id),
  );
  const [findingSel, setFindingSel] = React.useState("");
  const [originSel, setOriginSel] = React.useState(session.origin === "unknown" ? "" : session.origin);
  const [hint, setHint] = React.useState(session.peer_hostname_hint || "");
  const [findingName, setFindingName] = React.useState("");
  const [findingClass, setFindingClass] = React.useState("rce");
  const [findingSeverity, setFindingSeverity] = React.useState<string>("medium");
  const [findingSummary, setFindingSummary] = React.useState("");
  const [findingEvidence, setFindingEvidence] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");

  const taskId = session.task_id;
  React.useEffect(() => {
    let alive = true;
    setPoolsLoading(true);
    setPoolsError("");
    const loadAssets = async () => {
      const out: Awaited<ReturnType<typeof api.taskAssets>>["assets"] = [];
      const limit = 200;
      for (let page = 0; page < 50; page++) {
        const res = await api.taskAssets(String(taskId), "", limit, page * limit);
        out.push(...res.assets);
        if (res.assets.length < limit || out.length >= res.total) break;
      }
      return out;
    };
    const loadFootholds = async () => {
      const out: Awaited<ReturnType<typeof api.footholds>> = [];
      const limit = 500;
      for (let page = 0; page < 20; page++) {
        const rows = await api.footholds(taskId, {
          includeClosed: true,
          includeDetached: true,
          limit,
          offset: page * limit,
        });
        out.push(...rows);
        if (rows.length < limit) break;
      }
      return out;
    };
    const loadFindings = async () => {
      const out: Awaited<ReturnType<typeof api.findingsPage>>["items"] = [];
      const pageSize = 200;
      for (let page = 1; page <= 50; page++) {
        // findings.id is the C2 link handle; the exploration-node view omits
        // C2-created findings, so load the findings-table page filtered by task_id.
        const res = await api.findingsPage({ page, pageSize, task: String(taskId) });
        out.push(...res.items);
        if (res.items.length === 0 || out.length >= res.total) break;
      }
      return out;
    };
    Promise.all([loadAssets(), loadFootholds(), loadFindings()])
      .then(([assetRows, footholdRows, findingRows]) => {
        if (!alive) return;
        const assetOpts: C2AssetOption[] = c2AssetPoolForTask(
          assetRows.map((a) => ({
            id: a.id,
            label: a.ip || a.domain || a.url || a.app_name || `#${a.id}`,
            ip: a.ip,
            type: a.type,
            task_ids: Array.isArray(a.task_ids) ? a.task_ids.map(Number) : [],
          })),
          taskId,
        );
        const footholdOpts: C2FootholdOption[] = c2FootholdPoolForTask(
          footholdRows.map((f) => ({
            id: f.id,
            task_id: f.task_id,
            // Foothold.AssetID is a non-null int64 on the wire (0 = no asset).
            asset_id: typeof f.asset_id === "number" && f.asset_id > 0 ? f.asset_id : null,
            label: f.label,
            ip: f.ip,
            status: f.status,
          })),
          taskId,
        );
        const findingOpts: C2FindingOption[] = [];
        for (const f of findingRows) {
          const rawId = typeof f.finding_id === "string" && f.finding_id.trim() !== "" ? f.finding_id : "";
          const id = Number(rawId);
          if (!rawId || !Number.isFinite(id) || id <= 0) continue;
          findingOpts.push({
            id,
            name: f.name || f.vulnclass,
            severity: f.severity,
            status: f.status,
            asset_ids: (f.assets ?? [])
              .map((a) => Number(a.id))
              .filter((n) => Number.isFinite(n) && n > 0),
          });
        }
        setAssets(assetOpts);
        setFootholds(footholdOpts);
        setFindings(findingOpts);
      })
      .catch((e) => {
        if (!alive) return;
        setPoolsError(apiErrorToField(e, [], swt("c2.linkagePoolsError")).message);
      })
      .finally(() => {
        if (alive) setPoolsLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [taskId, swt]);

  // Sync selections with server-derived state (e.g. a foothold infers an asset).
  React.useEffect(() => {
    setAssetSel(session.asset_id === null ? "" : String(session.asset_id));
  }, [session.asset_id]);
  React.useEffect(() => {
    setFootholdSel(session.foothold_id === null ? "" : String(session.foothold_id));
  }, [session.foothold_id]);
  React.useEffect(() => {
    setOriginSel(session.origin === "unknown" ? "" : session.origin);
  }, [session.origin]);
  React.useEffect(() => {
    setHint(session.peer_hostname_hint || "");
  }, [session.peer_hostname_hint]);
  // Reset transient form state when switching sessions/tabs.
  React.useEffect(() => {
    void session.id;
    setFindingSel("");
    setError("");
    setNotice("");
  }, [session.id]);

  const linkedFindings = c2LinkedFindings(session, findings);
  const attachable = c2AttachableFindings(session, findings);
  const warnings: C2LinkageWarningKey[] = c2LinkageWarnings(session);
  if (c2FootholdAssetMismatch(session, footholds)) warnings.push("c2.warnFootholdAssetMismatch");
  if (c2FindingAssetMismatch(session, findings)) warnings.push("c2.warnFindingAssetMismatch");

  const fieldKeyOf = (e: unknown, fields: string[]): string =>
    apiErrorToField(e, fields, swt("c2.linkageError")).message;

  const run = async (
    fn: () => Promise<void | Record<string, unknown>>,
    action: string,
    meta?: Record<string, unknown>,
  ) => {
    if (busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const extra = await fn();
      const logMeta: Record<string, unknown> = { session_id: session.id, ...meta };
      if (extra) Object.assign(logMeta, extra);
      onLog?.(action, logMeta);
    } catch (e) {
      setError(
        fieldKeyOf(e, [
          "asset_id",
          "foothold_id",
          "findings",
          "origin",
          "peer_hostname_hint",
          "finding",
          "name",
          "vulnclass",
          "severity",
          "summary",
          "evidence",
        ]),
      );
    } finally {
      setBusy(false);
    }
  };

  const applyAsset = () =>
    run(
      async () => {
        const id = assetSel === "" ? null : Number(assetSel);
        const dto = await api.c2.setAsset(session.id, id);
        onSessionUpdate(dto);
        setNotice(swt("c2.linkageSaved"));
        toast.success(swt("c2.linkageSaved"));
      },
      "asset_change",
      { asset_id: assetSel === "" ? null : Number(assetSel) },
    );

  const applyFoothold = () =>
    run(
      async () => {
        const id = footholdSel === "" ? null : Number(footholdSel);
        const dto = await api.c2.setFoothold(session.id, id);
        onSessionUpdate(dto);
        setNotice(swt("c2.linkageSaved"));
        toast.success(swt("c2.linkageSaved"));
      },
      "foothold_change",
      { foothold_id: footholdSel === "" ? null : Number(footholdSel) },
    );

  const attachFinding = () =>
    run(
      async () => {
        if (findingSel === "") {
          setError(swt("c2.errFindingMissing"));
          return;
        }
        const id = Number(findingSel);
        const dto = await api.c2.setFindings(session.id, c2FindingsPayload([id]).attach, []);
        onSessionUpdate(dto);
        setFindingSel("");
        setNotice(swt("c2.linkageSaved"));
        toast.success(swt("c2.linkageSaved"));
      },
      "findings_change",
      { attach: findingSel === "" ? [] : [Number(findingSel)], detach: [] },
    );

  const detachFinding = (id: number) =>
    run(
      async () => {
        const dto = await api.c2.setFindings(session.id, [], c2FindingsPayload([], [id]).detach);
        onSessionUpdate(dto);
        setNotice(swt("c2.linkageSaved"));
        toast.success(swt("c2.linkageSaved"));
      },
      "findings_change",
      { attach: [], detach: [id] },
    );

  const applyOrigin = () => {
    const check = c2ValidateOrigin(originSel, session);
    if (!check.ok) {
      setNotice("");
      setError(swt(VALIDATION_KEYS[check.key]));
      return;
    }
    void run(
      async () => {
        const dto = await api.c2.setOrigin(session.id, check.origin);
        onSessionUpdate(dto);
        setNotice(swt("c2.linkageSaved"));
        toast.success(swt("c2.linkageSaved"));
      },
      "origin_change",
      { origin: check.origin },
    );
  };

  const saveHint = () => {
    const check = c2ValidateHint(hint);
    if (!check.ok) {
      setNotice("");
      setError(swt(VALIDATION_KEYS[check.key]));
      return;
    }
    void run(
      async () => {
        const dto = await api.c2.setHints(session.id, c2HintsPayload(check.value).peer_hostname_hint);
        onSessionUpdate(dto);
        setNotice(swt("c2.hintSaved"));
        toast.success(swt("c2.hintSaved"));
      },
      "hints_change",
      { peer_hostname_hint: check.value },
    );
  };

  const createFinding = () => {
    if (!c2ValidateCreateFinding({ name: findingName, vulnclass: findingClass })) {
      setError(swt("c2.errFindingRequired"));
      return;
    }
    const createdName = findingName.trim() || findingClass.trim();
    void run(
      async () => {
        const payload = c2CreateFindingPayload({
          name: findingName,
          vulnclass: findingClass,
          severity: findingSeverity,
          summary: findingSummary,
          evidence: findingEvidence,
        });
        const res = await api.c2.createFinding(session.id, payload);
        const dto = await api.c2.session(session.id);
        onSessionUpdate(dto);
        setFindings((current) => [
          ...current.filter((f) => f.id !== res.finding_id),
          {
            id: res.finding_id,
            name: createdName,
            severity: findingSeverity,
            status: res.status,
            asset_ids: dto.asset_id !== null ? [dto.asset_id] : [],
          },
        ]);
        setFindingName("");
        setFindingSummary("");
        setFindingEvidence("");
        setNotice(swt("c2.findingCreated", { id: res.finding_id, status: res.status }));
        toast.success(swt("c2.findingCreated", { id: res.finding_id, status: res.status }));
        return { finding_id: res.finding_id, status: res.status };
      },
      "finding_create",
    );
  };

  const disabled = busy || !c2Enabled;

  return (
    <div className="flex flex-col gap-3 rounded-md border bg-muted/20 p-3 text-xs" data-testid="c2-linkage-panel">
      <p className="text-muted-foreground">{swt("c2.linkageIntro")}</p>
      {poolsLoading ? (
        <p className="text-muted-foreground" data-testid="c2-linkage-loading">
          {swt("c2.linkagePoolsLoading")}
        </p>
      ) : null}
      {poolsError ? (
        <Alert variant="destructive" className="py-1.5">
          <AlertDescription className="text-xs" data-testid="c2-linkage-pools-error">
            {poolsError || swt("c2.linkagePoolsError")}
          </AlertDescription>
        </Alert>
      ) : null}
      {warnings.length > 0 ? (
        <div className="flex flex-col gap-1" data-testid="c2-linkage-warnings">
          {warnings.map((key) => (
            <div key={key} className="flex items-start gap-1.5 text-amber-700 dark:text-amber-300">
              <Badge variant="secondary" className="shrink-0">
                {swt("c2.linkage")}
              </Badge>
              <span>{swt(WARNING_KEYS[key])}</span>
            </div>
          ))}
        </div>
      ) : null}
      {error ? (
        <Alert variant="destructive" className="py-1.5" data-testid="c2-linkage-error">
          <AlertTitle>{swt("c2.linkageError")}</AlertTitle>
          <AlertDescription className="text-xs">{error}</AlertDescription>
        </Alert>
      ) : null}
      {notice ? (
        <p className="text-emerald-700 dark:text-emerald-300" data-testid="c2-linkage-notice">
          {notice}
        </p>
      ) : null}
      {!c2Enabled ? <p className="text-xs text-muted-foreground">{swt("c2.sessionDisabled")}</p> : null}

      <div className="grid gap-2 sm:grid-cols-2">
        <label className="flex flex-col gap-1">
          <span className="font-medium">{swt("c2.fieldAsset")}</span>
          <select
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={assetSel}
            onChange={(e) => setAssetSel(e.target.value)}
            data-testid="c2-linkage-asset-select"
            disabled={disabled}
          >
            <option value="">{swt("c2.assetNone")}</option>
            {assets.map((a) => (
              <option key={a.id} value={String(a.id)}>
                {c2AssetLabel(a)}
              </option>
            ))}
          </select>
        </label>
        <Button size="sm" variant="outline" onClick={applyAsset} disabled={disabled} data-testid="c2-linkage-asset-save">
          {swt("c2.linkageSave")}
        </Button>
        <label className="flex flex-col gap-1">
          <span className="font-medium">{swt("c2.fieldFoothold")}</span>
          <select
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={footholdSel}
            onChange={(e) => setFootholdSel(e.target.value)}
            data-testid="c2-linkage-foothold-select"
            disabled={disabled}
          >
            <option value="">{swt("c2.footholdNone")}</option>
            {footholds.map((f) => (
              <option key={f.id} value={String(f.id)}>
                {c2FootholdLabel(f)}
              </option>
            ))}
          </select>
        </label>
        <Button
          size="sm"
          variant="outline"
          onClick={applyFoothold}
          disabled={disabled}
          data-testid="c2-linkage-foothold-save"
        >
          {swt("c2.linkageSave")}
        </Button>
      </div>

      <div className="space-y-1.5">
        <span className="font-medium">{swt("c2.fieldFindings")}</span>
        {linkedFindings.length === 0 ? (
          <p className="text-muted-foreground">{swt("c2.findingsNone")}</p>
        ) : (
          <ul className="flex flex-col gap-1" data-testid="c2-linkage-findings">
            {linkedFindings.map((f) => (
              <li key={f.id} className="flex items-center justify-between gap-2 rounded border px-2 py-1">
                <span className="min-w-0 truncate">{c2FindingLabel(f)}</span>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => detachFinding(f.id)}
                  disabled={disabled}
                  data-testid={`c2-linkage-finding-detach-${f.id}`}
                >
                  {swt("c2.findingDetach")}
                </Button>
              </li>
            ))}
          </ul>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <select
            className="h-8 min-w-0 flex-1 rounded-md border bg-background px-2 text-xs"
            value={findingSel}
            onChange={(e) => setFindingSel(e.target.value)}
            data-testid="c2-linkage-finding-select"
            disabled={disabled || attachable.length === 0}
          >
            <option value="">{swt("c2.findingAttachPlaceholder")}</option>
            {attachable.map((f) => (
              <option key={f.id} value={String(f.id)}>
                {c2FindingLabel(f)}
              </option>
            ))}
          </select>
          <Button
            size="sm"
            variant="outline"
            onClick={attachFinding}
            disabled={disabled || attachable.length === 0}
            data-testid="c2-linkage-finding-attach"
          >
            {swt("c2.findingAttachButton")}
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-end gap-2">
        <label className="flex min-w-40 flex-1 flex-col gap-1">
          <span className="font-medium">{swt("c2.fieldOrigin")}</span>
          <select
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={originSel}
            onChange={(e) => setOriginSel(e.target.value)}
            data-testid="c2-linkage-origin-select"
            disabled={disabled}
          >
            <option value="">{swt("c2.originUnknownOption")}</option>
            <option value="rce">rce</option>
            <option value="foothold">foothold</option>
            <option value="manual">manual</option>
          </select>
        </label>
        <Button size="sm" variant="outline" onClick={applyOrigin} disabled={disabled} data-testid="c2-linkage-origin-save">
          {swt("c2.originSave")}
        </Button>
      </div>

      <div className="flex flex-wrap items-end gap-2">
        <label className="flex min-w-40 flex-1 flex-col gap-1">
          <span className="font-medium">{swt("c2.fieldHint")}</span>
          <input
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={hint}
            onChange={(e) => setHint(e.target.value)}
            placeholder={swt("c2.hintPlaceholder")}
            data-testid="c2-linkage-hint-input"
            disabled={disabled}
          />
        </label>
        <Button size="sm" variant="outline" onClick={saveHint} disabled={disabled} data-testid="c2-linkage-hint-save">
          {swt("c2.hintSave")}
        </Button>
      </div>

      <div className="space-y-2 rounded-md border border-dashed p-2">
        <p className="font-medium">{swt("c2.linkageCreateTitle")}</p>
        <div className="grid gap-2 sm:grid-cols-2">
          <input
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={findingName}
            onChange={(e) => setFindingName(e.target.value)}
            placeholder={swt("c2.fieldFindingName")}
            data-testid="c2-linkage-create-name"
            disabled={disabled}
          />
          <input
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={findingClass}
            onChange={(e) => setFindingClass(e.target.value)}
            placeholder={swt("c2.fieldFindingVulnClass")}
            data-testid="c2-linkage-create-class"
            disabled={disabled}
          />
          <select
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={findingSeverity}
            onChange={(e) => setFindingSeverity(e.target.value)}
            data-testid="c2-linkage-create-severity"
            disabled={disabled}
          >
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <input
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={findingSummary}
            onChange={(e) => setFindingSummary(e.target.value)}
            placeholder={swt("c2.fieldFindingSummary")}
            data-testid="c2-linkage-create-summary"
            disabled={disabled}
          />
          <textarea
            className="min-h-16 rounded-md border bg-background px-2 py-1 text-xs sm:col-span-2"
            value={findingEvidence}
            onChange={(e) => setFindingEvidence(e.target.value)}
            placeholder={swt("c2.fieldFindingEvidence")}
            data-testid="c2-linkage-create-evidence"
            disabled={disabled}
          />
        </div>
        <Button
          size="sm"
          variant="outline"
          onClick={createFinding}
          disabled={disabled}
          data-testid="c2-linkage-create-submit"
        >
          {busy ? swt("c2.creatingFinding") : swt("c2.createFinding")}
        </Button>
      </div>
    </div>
  );
}
