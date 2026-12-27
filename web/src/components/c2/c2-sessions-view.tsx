"use client";

import { useI18n } from "@/i18n";
import { getIntlLocale } from "@/i18n/runtime";
import * as React from "react";

import { AlertCircleIcon, PowerIcon, PowerOffIcon, RadioTowerIcon, RefreshCwIcon, ServerIcon, Settings2Icon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { formatBytes, formatC2Time, sessionTabState } from "@/lib/c2-tabs";
import type { C2MetaResponse, C2SessionDTO } from "@/lib/c2-types";
import type { Task } from "@/lib/types";

interface C2SessionsViewProps {
  meta: C2MetaResponse | null;
  metaLoading: boolean;
  metaError: string;
  sessionList: C2SessionDTO[];
  sessionsLoading: boolean;
  sessionsError: string;
  tasks: Task[];
  onRetry: () => void;
  onOpenSettings: () => void;
  onOpenSession: (id: number) => void;
  onKillRequest: (session: C2SessionDTO) => void;
}

function taskTitle(tasks: Task[], taskId: number): string {
  const found = tasks.find((task) => String(task.id) === String(taskId));
  if (!found) return "";
  return found.name || found.description || "";
}

export function C2SessionsView({
  meta,
  metaLoading,
  metaError,
  sessionList,
  sessionsLoading,
  sessionsError,
  tasks,
  onRetry,
  onOpenSettings,
  onOpenSession,
  onKillRequest,
}: C2SessionsViewProps) {
  "use no memo";
  const { t: swt } = useI18n();

  const listener = meta?.listener;
  const running = !!listener?.running;
  const settings = meta?.settings;
  const globalActive = meta?.limits.global_active_sessions ?? 0;
  const globalLimit = meta?.limits.global_max_sessions ?? 0;

  const sorted = React.useMemo(
    () => [...sessionList].sort((a, b) => b.id - a.id),
    [sessionList],
  );

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden" data-testid="c2-sessions-view">
      <div className="min-h-0 flex-1 overflow-y-auto p-4">
        <div className="mx-auto flex w-full max-w-6xl flex-col gap-4">
          <div>
            <h1 className="text-lg font-semibold">{swt("c2.sessionsTitle")}</h1>
            <p className="text-sm text-muted-foreground">{swt("c2.sessionsSubtitle")}</p>
          </div>

          {metaLoading && !meta ? (
            <div className="grid gap-3 md:grid-cols-2" data-testid="c2-meta-loading">
              <Skeleton className="h-28 w-full" />
              <Skeleton className="h-28 w-full" />
            </div>
          ) : null}

          {metaError && !meta ? (
            <Alert variant="destructive" data-testid="c2-meta-error">
              <AlertCircleIcon />
              <AlertTitle>{swt("c2.metaError")}</AlertTitle>
              <AlertDescription className="flex flex-wrap items-center gap-2">
                <span>{metaError}</span>
                <Button size="sm" variant="outline" onClick={onRetry}>
                  <RefreshCwIcon />
                  {swt("c2.retry")}
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}

          {meta ? (
            <div className="grid gap-3 md:grid-cols-2">
              <Card data-testid="c2-listener-card">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-sm">
                    <RadioTowerIcon className="size-4" />
                    {swt("c2.listenerTitle")}
                    <Badge variant={running ? "default" : "secondary"} data-testid="c2-listener-state">
                      {running ? swt("c2.liveBadge") : swt("c2.listenerStopped")}
                    </Badge>
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-1.5 text-sm">
                  {running ? (
                    <p data-testid="c2-listener-running">
                      {swt("c2.listenerRunning", { port: listener?.listen_port ?? settings?.listen_port ?? "" })}
                    </p>
                  ) : (
                    <p className="text-muted-foreground">
                      {settings && !settings.enabled ? swt("c2.listenerDisabled") : swt("c2.listenerStopped")}
                    </p>
                  )}
                  {settings ? (
                    <p className="text-muted-foreground">
                      {swt("c2.listenerTarget", { host: settings.target_host, port: settings.target_port })}
                    </p>
                  ) : null}
                  {running && listener?.started_at ? (
                    <p className="text-xs text-muted-foreground">
                      {swt("c2.listenerSince", { time: formatC2Time(listener.started_at, getIntlLocale()) })}
                    </p>
                  ) : null}
                  {!running ? (
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <p className="text-xs text-muted-foreground">{swt("c2.configureListenerHint")}</p>
                      <Button size="sm" variant="outline" onClick={onOpenSettings}>
                        <Settings2Icon />
                        {swt("c2.openSettings")}
                      </Button>
                    </div>
                  ) : null}
                </CardContent>
              </Card>

              <Card data-testid="c2-capacity-card">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-sm">
                    <ServerIcon className="size-4" />
                    {swt("c2.capacityTitle")}
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-1.5 text-sm">
                  <p className="text-muted-foreground">{swt("c2.capacityGlobal")}</p>
                  <p className="font-mono text-lg" data-testid="c2-global-usage">
                    {swt("c2.capacityValue", { active: globalActive, limit: globalLimit })}
                  </p>
                </CardContent>
              </Card>
            </div>
          ) : null}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-semibold">{swt("c2.sessionsTitle")}</h2>
            <Button size="sm" variant="outline" onClick={onRetry} data-testid="c2-refresh">
              <RefreshCwIcon />
              {swt("c2.refresh")}
            </Button>
          </div>

          {sessionsLoading && sorted.length === 0 ? (
            <div className="flex flex-col gap-2" data-testid="c2-sessions-loading">
              <Skeleton className="h-20 w-full" />
              <Skeleton className="h-20 w-full" />
              <span className="sr-only">{swt("c2.sessionsLoading")}</span>
            </div>
          ) : null}

          {sessionsError && sorted.length === 0 ? (
            <Alert variant="destructive" data-testid="c2-sessions-error">
              <AlertCircleIcon />
              <AlertTitle>{swt("c2.sessionsErrorTitle")}</AlertTitle>
              <AlertDescription className="flex flex-wrap items-center gap-2">
                <span>{sessionsError}</span>
                <Button size="sm" variant="outline" onClick={onRetry}>
                  <RefreshCwIcon />
                  {swt("c2.retry")}
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}

          {!sessionsLoading && !sessionsError && sorted.length === 0 ? (
            <div
              className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed p-8 text-center"
              data-testid="c2-sessions-empty"
            >
              <PowerIcon className="size-6 text-muted-foreground" />
              <p className="font-medium">{swt("c2.sessionsEmptyTitle")}</p>
              <p className="max-w-md text-sm text-muted-foreground">{swt("c2.sessionsEmptyBody")}</p>
              <Button size="sm" variant="outline" onClick={onOpenSettings}>
                <Settings2Icon />
                {swt("c2.openSettings")}
              </Button>
            </div>
          ) : null}

          {sessionsError && sorted.length > 0 ? (
            <Alert variant="destructive" data-testid="c2-sessions-error-banner">
              <AlertCircleIcon />
              <AlertDescription className="flex flex-wrap items-center gap-2">
                <span>{sessionsError}</span>
                <Button size="sm" variant="outline" onClick={onRetry}>
                  {swt("c2.retry")}
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}

          {sorted.length > 0 ? (
            <ul className="flex flex-col gap-2" aria-label={swt("c2.sessionsTitle")}>
              {sorted.map((session) => {
                const state = sessionTabState(session, "found");
                const title = taskTitle(tasks, session.task_id);
                return (
                  <li key={session.id} className="rounded-lg border p-3" data-testid={`c2-session-row-${session.id}`}>
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="outline" className="font-mono">
                            {swt("c2.sessionTabLabel", { id: session.id })}
                          </Badge>
                          <Badge variant={state === "live" ? "default" : "secondary"} data-testid="c2-row-status">
                            {state === "live" ? swt("c2.liveBadge") : swt("c2.closedBadge")}
                          </Badge>
                          <Badge variant="outline" title={title || undefined}>
                            {swt("c2.taskBadge", { id: session.task_id })}
                          </Badge>
                          <Badge variant="outline">
                            {session.unlinked_asset || session.asset_id === null
                              ? swt("c2.badgeUnlinkedAsset")
                              : swt("c2.assetBadge", { id: session.asset_id })}
                          </Badge>
                          <Badge variant="outline" className="font-mono">
                            {session.channel}
                          </Badge>
                          <Badge variant={session.pending_triage ? "secondary" : "outline"}>
                            {session.pending_triage ? swt("c2.badgePendingTriage") : session.origin}
                          </Badge>
                          {session.agent_stopped ? (
                            <Badge variant="destructive">{swt("c2.agentStoppedBadge")}</Badge>
                          ) : null}
                        </div>
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
                          <span>
                            {swt("c2.colPeer")}: {session.peer_hostname_hint || session.peer_addr || "—"}
                          </span>
                          <span>
                            {swt("c2.colBytes")}: {formatBytes(session.bytes_in)} / {formatBytes(session.bytes_out)}
                          </span>
                          <span>
                            {swt("c2.colCreated")}: {formatC2Time(session.created_at, getIntlLocale())}
                          </span>
                          <span>
                            {session.lease_holder
                              ? swt("c2.leaseValue", { holder: session.lease_holder })
                              : swt("c2.leaseNone")}
                          </span>
                          {session.status === "closed" && session.close_reason ? (
                            <span>{swt("c2.closeReasonValue", { reason: session.close_reason })}</span>
                          ) : null}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        {session.live && session.status === "active" ? (
                          <Button
                            size="sm"
                            variant="destructive"
                            data-testid={`c2-kill-session-${session.id}`}
                            onClick={() => onKillRequest(session)}
                          >
                            <PowerOffIcon />
                            {swt("c2.killSession")}
                          </Button>
                        ) : null}
                        <Button
                          size="sm"
                          variant="outline"
                          data-testid={`c2-open-session-${session.id}`}
                          onClick={() => onOpenSession(session.id)}
                        >
                          {swt("c2.openSession")}
                        </Button>
                      </div>
                    </div>
                  </li>
                );
              })}
            </ul>
          ) : null}
        </div>
      </div>
    </div>
  );
}
