"use client";

import { useI18n, type MessageKey } from "@/i18n";
import * as React from "react";

import {
  AlertCircleIcon,
  CopyIcon,
  EyeIcon,
  EyeOffIcon,
  KeyRoundIcon,
  PlayIcon,
  RotateCwIcon,
  SaveIcon,
  SquareIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import {
  C2_GLOBAL_FIELDS,
  type C2GlobalDraft,
  type C2GlobalField,
  apiErrorToField,
  c2GlobalDraftEqual,
  draftFromGlobalSettings,
  parseC2GlobalDraft,
  parseC2MaxSessions,
  tokenErrorHint,
} from "@/lib/c2-settings";
import type { C2MetaResponse, C2TaskSummary } from "@/lib/c2-types";
import type { Task } from "@/lib/types";
import { copyText } from "@/lib/utils";

interface C2SettingsViewProps {
  meta: C2MetaResponse | null;
  metaLoading: boolean;
  metaError: string;
  tasks: Task[];
  onReload: () => Promise<void>;
}

type FieldErrors = Partial<Record<string, string>>;

function Field({
  id,
  label,
  help,
  error,
  children,
}: {
  id: string;
  label: string;
  help?: string;
  error?: string;
  children: React.ReactNode;
}) {
  "use no memo";
  return (
    <div className="grid gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      {children}
      {help ? (
        <p id={`${id}-help`} className="text-xs text-muted-foreground">
          {help}
        </p>
      ) : null}
      {error ? (
        <p id={`${id}-error`} role="alert" className="text-xs text-destructive" data-testid={`c2-error-${id}`}>
          {error}
        </p>
      ) : null}
    </div>
  );
}

function TaskSettingsPanel({ tasks, onChanged }: { tasks: Task[]; onChanged: () => Promise<void> }) {
  "use no memo";
  const { t: swt } = useI18n();
  const [taskId, setTaskId] = React.useState("");
  const [taskInfo, setTaskInfo] = React.useState<C2TaskSummary | null>(null);
  const [taskInfoError, setTaskInfoError] = React.useState("");
  const [maxInput, setMaxInput] = React.useState("4");
  const [errors, setErrors] = React.useState<FieldErrors>({});
  const [token, setToken] = React.useState<string | null>(null);
  const [tokenShown, setTokenShown] = React.useState(false);
  const [tokenBusy, setTokenBusy] = React.useState<"" | "show" | "regen" | "revoke" | "save">("");
  const [tokenError, setTokenError] = React.useState<{ message: string; hint?: string } | null>(null);
  const [confirmRegen, setConfirmRegen] = React.useState(false);
  const [confirmRevoke, setConfirmRevoke] = React.useState(false);
  const activeTaskRef = React.useRef(0);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const reloadTaskInfo = React.useCallback(async (id: number) => {
    if (!id) return;
    try {
      const next = await api.c2.meta(id);
      if (!mountedRef.current || activeTaskRef.current !== id) return;
      setTaskInfo(next.task ?? null);
      setTaskInfoError("");
    } catch (e) {
      if (mountedRef.current && activeTaskRef.current === id) setTaskInfoError((e as Error).message);
    }
  }, []);

  React.useEffect(() => {
    activeTaskRef.current = Number(taskId) || 0;
    setTaskInfo(null);
    setTaskInfoError("");
    setToken(null);
    setTokenShown(false);
    setTokenError(null);
    setErrors({});
    if (!taskId) return;
    const id = Number(taskId);
    let active = true;
    api.c2
      .meta(id)
      .then((next) => {
        if (!active) return;
        setTaskInfo(next.task ?? null);
        setMaxInput(String(next.task?.max_sessions ?? 4));
      })
      .catch((e) => {
        if (active) setTaskInfoError((e as Error).message);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  const showToken = async () => {
    if (!taskId || tokenBusy) return;
    if (token !== null) {
      setTokenShown((value) => !value);
      return;
    }
    setTokenBusy("show");
    setTokenError(null);
    const id = Number(taskId);
    try {
      const res = await api.c2.getToken(id);
      if (!mountedRef.current || activeTaskRef.current !== id) return;
      setToken(res.token);
      setTokenShown(true);
      setTaskInfo((current) => (current ? { ...current, token_status: res.token_status } : current));
    } catch (e) {
      if (!mountedRef.current || activeTaskRef.current !== id) return;
      const info = apiErrorToField(e, ["task_id", "token"]);
      setTokenError({ message: info.message, hint: tokenErrorHint(info.status, info.field) ?? undefined });
    } finally {
      if (mountedRef.current) setTokenBusy("");
    }
  };

  const copyToken = async () => {
    if (!token) return;
    const ok = await copyText(token);
    if (ok) toast.success(swt("c2.tokenCopied"));
    else toast.error(swt("c2.tokenCopyFailed"));
  };

  const saveMax = async () => {
    if (!taskId || tokenBusy) return;
    const parsed = parseC2MaxSessions(maxInput);
    if (!parsed.ok) {
      setErrors({ max_sessions: swt(parsed.error as MessageKey) });
      return;
    }
    setErrors({});
    setTokenBusy("save");
    try {
      const res = await api.c2.saveTaskSettings(Number(taskId), parsed.value as number);
      if (!mountedRef.current) return;
      setTaskInfo((current) => (current ? { ...current, max_sessions: res.max_sessions } : current));
      setMaxInput(String(res.max_sessions));
      toast.success(swt("c2.taskSettingsSaved"));
      await reloadTaskInfo(Number(taskId));
      await onChanged();
    } catch (e) {
      if (!mountedRef.current) return;
      const info = apiErrorToField(e, ["max_sessions", "task_id"]);
      setErrors({ [info.field ?? "form"]: info.message });
      toast.error(info.message);
    } finally {
      if (mountedRef.current) setTokenBusy("");
    }
  };

  const regenerate = async () => {
    if (!taskId) return;
    setTokenBusy("regen");
    setTokenError(null);
    try {
      const res = await api.c2.regenerateToken(Number(taskId));
      if (!mountedRef.current) return;
      setToken(res.token);
      setTokenShown(true);
      setTaskInfo((current) => (current ? { ...current, token_status: res.token_status } : current));
      setConfirmRegen(false);
      toast.success(swt("c2.tokenRegenerated", { id: taskId }));
      await reloadTaskInfo(Number(taskId));
      await onChanged();
    } catch (e) {
      if (!mountedRef.current) return;
      const info = apiErrorToField(e, ["task_id", "token"]);
      setTokenError({ message: info.message, hint: tokenErrorHint(info.status, info.field) ?? undefined });
      setConfirmRegen(false);
      toast.error(`${swt("c2.tokenActionError")} ${info.message}`);
    } finally {
      if (mountedRef.current) setTokenBusy("");
    }
  };

  const revoke = async () => {
    if (!taskId) return;
    setTokenBusy("revoke");
    setTokenError(null);
    try {
      const res = await api.c2.revokeToken(Number(taskId));
      if (!mountedRef.current) return;
      setToken(null);
      setTokenShown(false);
      setTaskInfo((current) => (current ? { ...current, token_status: res.token_status } : current));
      setConfirmRevoke(false);
      toast.success(swt("c2.tokenRevoked", { id: taskId }));
      await reloadTaskInfo(Number(taskId));
      await onChanged();
    } catch (e) {
      if (!mountedRef.current) return;
      const info = apiErrorToField(e, ["task_id", "token"]);
      setTokenError({ message: info.message, hint: tokenErrorHint(info.status, info.field) ?? undefined });
      setConfirmRevoke(false);
      toast.error(`${swt("c2.tokenActionError")} ${info.message}`);
    } finally {
      if (mountedRef.current) setTokenBusy("");
    }
  };

  const statusValue = taskInfo?.token_status ?? "";
  const tokenStatusLabel =
    statusValue === "active"
      ? swt("c2.tokenStatusActive")
      : statusValue === "revoked"
        ? swt("c2.tokenStatusRevoked")
        : statusValue === "missing"
          ? swt("c2.tokenStatusMissing")
          : statusValue === "error"
            ? swt("c2.tokenStatusError")
            : swt("c2.tokenStatusUnknown");
  const tokenStatusVariant = statusValue === "active" ? "default" : statusValue === "revoked" ? "destructive" : "secondary";

  return (
    <Card data-testid="c2-task-settings">
      <CardHeader>
        <CardTitle className="text-sm">{swt("c2.perTaskSection")}</CardTitle>
        <CardDescription>{swt("c2.perTaskHelp")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {errors.form ? (
          <Alert variant="destructive" data-testid="c2-task-settings-form-error">
            <AlertCircleIcon />
            <AlertDescription>{errors.form}</AlertDescription>
          </Alert>
        ) : null}
        {tasks.length === 0 ? (
          <p className="text-sm text-muted-foreground">{swt("c2.noTasks")}</p>
        ) : (
          <>
            <Field id="c2-task-picker" label={swt("c2.taskPicker")} error={errors.task_id}>
              <Select value={taskId} onValueChange={setTaskId} disabled={tokenBusy !== ""}>
                <SelectTrigger id="c2-task-picker" className="w-full sm:w-72">
                  <SelectValue placeholder={swt("c2.taskPickerPlaceholder")} />
                </SelectTrigger>
                <SelectContent>
                  {tasks.map((task) => (
                    <SelectItem key={task.id} value={String(task.id)}>
                      #{task.id} {task.name || task.description || swt("c2.taskBadge", { id: task.id })}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>

            {taskInfoError ? (
              <Alert variant="destructive">
                <AlertCircleIcon />
                <AlertDescription>{taskInfoError}</AlertDescription>
              </Alert>
            ) : null}

            {taskId ? (
              <>
                <div className="flex flex-wrap items-center gap-3 text-sm">
                  <span className="text-muted-foreground">{swt("c2.taskActiveSessions")}</span>
                  <span className="font-mono" data-testid="c2-task-usage">
                    {swt("c2.capacityValue", {
                      active: taskInfo?.active_sessions ?? 0,
                      limit: taskInfo?.max_sessions ?? "—",
                    })}
                  </span>
                  <span className="text-muted-foreground">{swt("c2.tokenStatusLabel")}</span>
                  <Badge variant={tokenStatusVariant as "default" | "destructive" | "secondary"} data-testid="c2-token-status">
                    {tokenStatusLabel}
                  </Badge>
                </div>

                <Field
                  id="c2-task-max-sessions"
                  label={swt("c2.taskMaxSessions")}
                  help={swt("c2.taskMaxSessionsHelp")}
                  error={errors.max_sessions}
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <Input
                      id="c2-task-max-sessions"
                      type="number"
                      min={1}
                      max={16}
                      step={1}
                      className="w-28"
                      value={maxInput}
                      disabled={tokenBusy !== ""}
                      aria-invalid={!!errors.max_sessions}
                      aria-describedby={errors.max_sessions ? "c2-task-max-sessions-error" : "c2-task-max-sessions-help"}
                      onChange={(event) => setMaxInput(event.target.value)}
                    />
                    <Button size="sm" variant="outline" onClick={saveMax} disabled={tokenBusy !== ""} data-testid="c2-save-task-settings">
                      <SaveIcon />
                      {swt("c2.saveTaskSettings")}
                    </Button>
                  </div>
                </Field>

                <div className="space-y-2 rounded-md border p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <KeyRoundIcon className="size-4" />
                    <span className="text-sm font-medium">{swt("c2.tokenSection")}</span>
                  </div>
                  <p className="text-xs text-muted-foreground">{swt("c2.tokenHelp")}</p>
                  {tokenError ? (
                    <Alert variant="destructive" className="py-2" data-testid="c2-token-error">
                      <AlertCircleIcon />
                      <AlertTitle>{swt("c2.tokenUnavailable")}</AlertTitle>
                      <AlertDescription className="space-y-1 text-xs">
                        <p>{tokenError.message}</p>
                        {tokenError.hint ? <p>{swt(tokenError.hint as MessageKey)}</p> : null}
                      </AlertDescription>
                    </Alert>
                  ) : null}
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={showToken}
                      disabled={tokenBusy !== ""}
                      data-testid="c2-token-toggle"
                      aria-pressed={tokenShown}
                    >
                      {tokenShown ? <EyeOffIcon /> : <EyeIcon />}
                      {tokenShown ? swt("c2.tokenHide") : swt("c2.tokenShow")}
                    </Button>
                    {tokenShown && token ? (
                      <Button size="sm" variant="outline" onClick={copyToken} data-testid="c2-token-copy">
                        <CopyIcon />
                        {swt("c2.tokenCopy")}
                      </Button>
                    ) : null}
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setConfirmRegen(true)}
                      disabled={tokenBusy !== ""}
                      data-testid="c2-token-regenerate"
                    >
                      <RotateCwIcon />
                      {swt("c2.tokenRegenerate")}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setConfirmRevoke(true)}
                      disabled={tokenBusy !== ""}
                      data-testid="c2-token-revoke"
                    >
                      <Trash2Icon />
                      {swt("c2.tokenRevoke")}
                    </Button>
                  </div>
                  {tokenShown && token ? (
                    <div className="space-y-1">
                      <Input
                        id="c2-token-value"
                        readOnly
                        value={token}
                        className="font-mono text-xs"
                        autoComplete="off"
                        spellCheck={false}
                        data-testid="c2-token-value"
                        aria-label={swt("c2.tokenSection")}
                      />
                      <p className="text-xs text-muted-foreground">{swt("c2.tokenRevealNote")}</p>
                    </div>
                  ) : (
                    <p className="text-xs text-muted-foreground">{swt("c2.tokenHidden")}</p>
                  )}
                </div>
              </>
            ) : null}
          </>
        )}
      </CardContent>

      <AlertDialog open={confirmRegen} onOpenChange={(next) => { if (tokenBusy === "") setConfirmRegen(next); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{swt("c2.tokenRegenerateConfirmTitle", { id: taskId })}</AlertDialogTitle>
            <AlertDialogDescription>{swt("c2.tokenRegenerateConfirmBody")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={tokenBusy !== ""}>{swt("c2.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={tokenBusy !== ""}
              data-testid="c2-confirm-regenerate"
              onClick={(event) => {
                event.preventDefault();
                void regenerate();
              }}
            >
              {swt("c2.tokenRegenerateConfirmAction")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={confirmRevoke} onOpenChange={(next) => { if (tokenBusy === "") setConfirmRevoke(next); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{swt("c2.tokenRevokeConfirmTitle", { id: taskId })}</AlertDialogTitle>
            <AlertDialogDescription>{swt("c2.tokenRevokeConfirmBody")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={tokenBusy !== ""}>{swt("c2.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={tokenBusy !== ""}
              data-testid="c2-confirm-revoke"
              onClick={(event) => {
                event.preventDefault();
                void revoke();
              }}
            >
              {swt("c2.tokenRevokeConfirmAction")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}

export function C2SettingsView({ meta, metaLoading, metaError, tasks, onReload }: C2SettingsViewProps) {
  "use no memo";
  const { t: swt } = useI18n();
  const [draft, setDraft] = React.useState<C2GlobalDraft | null>(null);
  const [errors, setErrors] = React.useState<FieldErrors>({});
  const [busy, setBusy] = React.useState<"" | "save" | "start" | "stop">("");
  const [confirmStart, setConfirmStart] = React.useState(false);
  const [confirmStop, setConfirmStop] = React.useState(false);
  const draftRef = React.useRef<C2GlobalDraft | null>(null);
  const baselineRef = React.useRef<C2GlobalDraft | null>(null);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Follow external meta updates only while the draft is pristine; unsaved
  // operator edits stay in the form until they are saved or discarded. The
  // baseline always tracks server truth so a dirty form that is edited back to
  // a stale value is still recognised as dirty.
  React.useEffect(() => {
    if (!meta) return;
    const next = draftFromGlobalSettings(meta.settings);
    const current = draftRef.current;
    const baseline = baselineRef.current;
    baselineRef.current = next;
    if (!current || !baseline || c2GlobalDraftEqual(current, baseline)) {
      draftRef.current = next;
      if (!current || !c2GlobalDraftEqual(current, next)) setDraft(next);
    }
  }, [meta]);

  const dirty =
    !!draft && !!baselineRef.current && !c2GlobalDraftEqual(draft, baselineRef.current);

  const setField = (field: C2GlobalField, value: string | boolean) => {
    if (!draft) return;
    const next = { ...draft, [field]: value };
    draftRef.current = next;
    setDraft(next);
    setErrors((current) => {
      if (!current[field]) return current;
      const nextErrors = { ...current };
      delete nextErrors[field];
      return nextErrors;
    });
  };

  const applyValidationErrors = (parsedErrors: Partial<Record<C2GlobalField, string>>) => {
    const next: FieldErrors = {};
    for (const [field, key] of Object.entries(parsedErrors)) {
      next[field] = swt(key as MessageKey);
    }
    setErrors(next);
  };

  const saveSettings = async () => {
    if (!draft || busy) return;
    const parsed = parseC2GlobalDraft(draft);
    if (!parsed.ok || !parsed.value) {
      applyValidationErrors(parsed.errors);
      return;
    }
    setBusy("save");
    setErrors({});
    try {
      const res = await api.c2.saveSettings(parsed.value);
      if (!mountedRef.current) return;
      const savedDraft = draftFromGlobalSettings(res.settings);
      baselineRef.current = savedDraft;
      draftRef.current = savedDraft;
      setDraft(savedDraft);
      toast.success(swt("c2.settingsSaved"));
      await onReload();
    } catch (e) {
      if (!mountedRef.current) return;
      const info = apiErrorToField(e, C2_GLOBAL_FIELDS);
      setErrors({ [info.field ?? "form"]: info.message });
      toast.error(`${swt("c2.settingsSaveError")} ${info.message}`);
    } finally {
      if (mountedRef.current) setBusy("");
    }
  };

  const requestStart = () => {
    if (!draft || busy) return;
    const parsed = parseC2GlobalDraft(draft);
    if (!parsed.ok || !parsed.value) {
      applyValidationErrors(parsed.errors);
      return;
    }
    setErrors({});
    setConfirmStart(true);
  };

  const startListener = async () => {
    if (busy || !draft) return;
    const parsed = parseC2GlobalDraft(draft);
    if (!parsed.ok || !parsed.value) {
      applyValidationErrors(parsed.errors);
      setConfirmStart(false);
      return;
    }
    const saveFirst = dirty;
    setBusy("start");
    setErrors({});
    try {
      let persisted = meta?.settings ?? null;
      if (saveFirst) {
        // Persist the draft first so the listener binds the same port the
        // confirmation dialog showed instead of silently using stale settings.
        const saved = await api.c2.saveSettings(parsed.value);
        if (!mountedRef.current) return;
        persisted = saved.settings;
        const savedDraft = draftFromGlobalSettings(saved.settings);
        baselineRef.current = savedDraft;
        draftRef.current = savedDraft;
        setDraft(savedDraft);
      }
      const snap = await api.c2.startListener();
      if (!mountedRef.current) return;
      setConfirmStart(false);
      const startedBase = draftRef.current ?? baselineRef.current;
      if (startedBase) {
        const startedDraft = { ...startedBase, enabled: true };
        baselineRef.current = startedDraft;
        draftRef.current = startedDraft;
        setDraft(startedDraft);
      }
      const port = snap.listen_port ?? persisted?.listen_port ?? parsed.value.listen_port ?? "";
      toast.success(swt("c2.listenerStarted", { port }));
      await onReload();
    } catch (e) {
      if (!mountedRef.current) return;
      const info = apiErrorToField(e, C2_GLOBAL_FIELDS);
      setErrors({ [info.field ?? "form"]: info.message });
      setConfirmStart(false);
      toast.error(`${swt("c2.startError")} ${info.message}`);
      await onReload();
    } finally {
      if (mountedRef.current) setBusy("");
    }
  };

  const stopListener = async () => {
    if (busy) return;
    setBusy("stop");
    setErrors({});
    try {
      await api.c2.stopListener();
      if (!mountedRef.current) return;
      setConfirmStop(false);
      if (!dirty && baselineRef.current) {
        const stoppedDraft = { ...baselineRef.current, enabled: false };
        baselineRef.current = stoppedDraft;
        draftRef.current = stoppedDraft;
        setDraft(stoppedDraft);
      }
      toast.success(swt("c2.listenerStoppedToast"));
      await onReload();
    } catch (e) {
      if (!mountedRef.current) return;
      const info = apiErrorToField(e, C2_GLOBAL_FIELDS);
      setErrors({ [info.field ?? "form"]: info.message });
      setConfirmStop(false);
      toast.error(`${swt("c2.stopError")} ${info.message}`);
    } finally {
      if (mountedRef.current) setBusy("");
    }
  };

  const running = !!meta?.listener.running;
  const formDisabled = !draft || busy !== "" || metaLoading;
  const formError = errors.form;

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden" data-testid="c2-settings-view">
      <div className="min-h-0 flex-1 overflow-y-auto p-4">
        <div className="mx-auto flex w-full max-w-3xl flex-col gap-4">
          <div>
            <h1 className="text-lg font-semibold">{swt("c2.settingsTitle")}</h1>
            <p className="text-sm text-muted-foreground">{swt("c2.settingsSubtitle")}</p>
          </div>

          {metaLoading && !meta ? (
            <div className="flex items-center gap-2 text-sm text-muted-foreground" data-testid="c2-settings-loading">
              <Spinner className="size-4" />
              {swt("c2.metaLoading")}
            </div>
          ) : null}

          {metaError && !meta ? (
            <Alert variant="destructive">
              <AlertCircleIcon />
              <AlertTitle>{swt("c2.metaError")}</AlertTitle>
              <AlertDescription className="flex flex-wrap items-center gap-2">
                <span>{metaError}</span>
                <Button size="sm" variant="outline" onClick={() => void onReload()}>
                  {swt("c2.retry")}
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}

          {formError ? (
            <Alert variant="destructive" data-testid="c2-settings-form-error">
              <AlertCircleIcon />
              <AlertDescription>{formError}</AlertDescription>
            </Alert>
          ) : null}

          <Card data-testid="c2-global-settings">
            <CardHeader>
              <CardTitle className="text-sm">{swt("c2.globalSection")}</CardTitle>
              <CardDescription>{swt("c2.globalHelp")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {draft ? (
                <>
                  <div className="flex items-start justify-between gap-4">
                    <div className="grid gap-1">
                      <Label htmlFor="c2-enabled">{swt("c2.fieldEnabled")}</Label>
                      <p className="text-xs text-muted-foreground">{swt("c2.fieldEnabledHelp")}</p>
                    </div>
                    <Switch
                      id="c2-enabled"
                      checked={draft.enabled}
                      disabled={formDisabled}
                      onCheckedChange={(checked) => setField("enabled", checked)}
                    />
                  </div>

                  <div className="grid gap-4 sm:grid-cols-2">
                    <Field
                      id="c2-listen-port"
                      label={swt("c2.fieldListenPort")}
                      help={swt("c2.fieldListenPortHelp")}
                      error={errors.listen_port}
                    >
                      <Input
                        id="c2-listen-port"
                        type="number"
                        min={1}
                        max={65535}
                        step={1}
                        value={draft.listen_port}
                        disabled={formDisabled}
                        aria-invalid={!!errors.listen_port}
                        aria-describedby={errors.listen_port ? "c2-listen-port-error" : "c2-listen-port-help"}
                        onChange={(event) => setField("listen_port", event.target.value)}
                      />
                    </Field>
                    <Field
                      id="c2-target-host"
                      label={swt("c2.fieldTargetHost")}
                      help={swt("c2.fieldTargetHostHelp")}
                      error={errors.target_host}
                    >
                      <Input
                        id="c2-target-host"
                        value={draft.target_host}
                        disabled={formDisabled}
                        autoComplete="off"
                        spellCheck={false}
                        aria-invalid={!!errors.target_host}
                        aria-describedby={errors.target_host ? "c2-target-host-error" : "c2-target-host-help"}
                        onChange={(event) => setField("target_host", event.target.value)}
                      />
                    </Field>
                    <Field
                      id="c2-target-port"
                      label={swt("c2.fieldTargetPort")}
                      help={swt("c2.fieldTargetPortHelp")}
                      error={errors.target_port}
                    >
                      <Input
                        id="c2-target-port"
                        type="number"
                        min={1}
                        max={65535}
                        step={1}
                        value={draft.target_port}
                        disabled={formDisabled}
                        aria-invalid={!!errors.target_port}
                        aria-describedby={errors.target_port ? "c2-target-port-error" : "c2-target-port-help"}
                        onChange={(event) => setField("target_port", event.target.value)}
                      />
                    </Field>
                    <Field
                      id="c2-global-max"
                      label={swt("c2.fieldGlobalMax")}
                      help={swt("c2.fieldGlobalMaxHelp")}
                      error={errors.global_max_sessions}
                    >
                      <Input
                        id="c2-global-max"
                        type="number"
                        min={1}
                        max={4096}
                        step={1}
                        value={draft.global_max_sessions}
                        disabled={formDisabled}
                        aria-invalid={!!errors.global_max_sessions}
                        aria-describedby={errors.global_max_sessions ? "c2-global-max-error" : "c2-global-max-help"}
                        onChange={(event) => setField("global_max_sessions", event.target.value)}
                      />
                    </Field>
                    <Field
                      id="c2-idle-timeout"
                      label={swt("c2.fieldIdleTimeout")}
                      help={swt("c2.fieldIdleTimeoutHelp")}
                      error={errors.idle_timeout_seconds}
                    >
                      <Input
                        id="c2-idle-timeout"
                        type="number"
                        min={60}
                        max={604800}
                        step={1}
                        value={draft.idle_timeout_seconds}
                        disabled={formDisabled}
                        aria-invalid={!!errors.idle_timeout_seconds}
                        aria-describedby={errors.idle_timeout_seconds ? "c2-idle-timeout-error" : "c2-idle-timeout-help"}
                        onChange={(event) => setField("idle_timeout_seconds", event.target.value)}
                      />
                    </Field>
                  </div>
                </>
              ) : (
                <div className="flex items-center gap-2 text-sm text-muted-foreground">
                  <Spinner className="size-4" />
                  {swt("c2.loadingGeneric")}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  onClick={saveSettings}
                  disabled={formDisabled || !draft}
                  data-testid="c2-save-settings"
                >
                  {busy === "save" ? <Spinner className="size-4" /> : <SaveIcon />}
                  {busy === "save" ? swt("c2.saving") : swt("c2.saveSettings")}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={requestStart}
                  disabled={formDisabled || running}
                  data-testid="c2-start-listener"
                >
                  <PlayIcon />
                  {swt("c2.startListener")}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setConfirmStop(true)}
                  disabled={formDisabled || !running}
                  data-testid="c2-stop-listener"
                >
                  <SquareIcon />
                  {swt("c2.stopListener")}
                </Button>
                {running ? (
                  <Badge variant="default">{swt("c2.listenerRunning", { port: meta?.listener.listen_port ?? "" })}</Badge>
                ) : null}
              </div>
            </CardContent>
          </Card>

          <TaskSettingsPanel tasks={tasks} onChanged={onReload} />
        </div>
      </div>

      <AlertDialog open={confirmStart} onOpenChange={(next) => { if (busy === "") setConfirmStart(next); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{swt("c2.startConfirmTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {swt("c2.startConfirmBody", { port: draft?.listen_port || "?" })}
              {dirty ? ` ${swt("c2.startConfirmSaveDraft")}` : ""}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy !== ""}>{swt("c2.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy !== ""}
              data-testid="c2-confirm-start"
              onClick={(event) => {
                event.preventDefault();
                void startListener();
              }}
            >
              {busy === "start" ? <Spinner className="size-4" /> : null}
              {swt("c2.startConfirmAction")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={confirmStop} onOpenChange={(next) => { if (busy === "") setConfirmStop(next); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{swt("c2.stopConfirmTitle")}</AlertDialogTitle>
            <AlertDialogDescription>{swt("c2.stopConfirmBody")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy !== ""}>{swt("c2.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy !== ""}
              data-testid="c2-confirm-stop"
              onClick={(event) => {
                event.preventDefault();
                void stopListener();
              }}
            >
              {busy === "stop" ? <Spinner className="size-4" /> : null}
              {swt("c2.stopConfirmAction")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
