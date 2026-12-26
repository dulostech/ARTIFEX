"use client";

import { useI18n } from "@/i18n";
import { getIntlLocale } from "@/i18n/runtime";
import * as React from "react";

import Link from "next/link";

import {
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  ChevronUpIcon,
  CircleStopIcon,
  GripHorizontalIcon,
  HandIcon,
  MessageSquareIcon,
  PauseIcon,
  PlayIcon,
  PowerOffIcon,
  ShieldAlertIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { C2AgentInputEvent } from "@/lib/c2-terminal";
import { phoneSnapHeight, type C2PhoneSnap, type C2Tier, type C2UiActivityEntry } from "@/lib/c2-tabs";
import type { C2SessionDTO, C2SessionSlot } from "@/lib/c2-types";
import { cn } from "@/lib/utils";

interface C2AgentRailProps {
  tier: C2Tier;
  collapsed: boolean;
  snap: C2PhoneSnap;
  selectedId: number | null;
  selectedSlot: C2SessionSlot | null;
  liveSessions: C2SessionDTO[];
  agentEvents: C2AgentInputEvent[];
  uiActions: C2UiActivityEntry[];
  pausedHint: boolean;
  viewportHeight: number;
  onTogglePause: () => void;
  onTakeOver: () => void;
  onStopAgent: () => void;
  onResumeAgent: () => void;
  onKillRequest: (dto: C2SessionDTO) => void;
  onSelectSession: (id: number) => void;
  onOpenSessions: () => void;
  onToggleCollapse: () => void;
  onSnapChange: (snap: C2PhoneSnap) => void;
  chatOpen: boolean;
  onToggleChat: () => void;
  chatPane?: React.ReactNode;
}

function railStatus(
  dto: C2SessionDTO | null,
  pausedHint: boolean,
  hasAgentActivity: boolean,
): { key: "c2.agentStopped" | "c2.agentPausedHint" | "c2.operatorFocusHint" | "c2.agentActive" | "c2.agentIdle"; tone: string } {
  if (!dto) return { key: "c2.agentIdle", tone: "bg-muted-foreground" };
  if (dto.agent_stopped) return { key: "c2.agentStopped", tone: "bg-red-500" };
  if (pausedHint) return { key: "c2.agentPausedHint", tone: "bg-amber-500" };
  if (dto.lease_holder === "browser") return { key: "c2.operatorFocusHint", tone: "bg-blue-500" };
  if (dto.live && dto.status === "active" && (dto.lease_holder === "agent" || hasAgentActivity))
    return { key: "c2.agentActive", tone: "bg-emerald-500" };
  return { key: "c2.agentIdle", tone: "bg-muted-foreground" };
}

export function C2AgentRail({
  tier,
  collapsed,
  snap,
  selectedId,
  selectedSlot,
  liveSessions,
  agentEvents,
  uiActions,
  pausedHint,
  viewportHeight,
  onTogglePause,
  onTakeOver,
  onStopAgent,
  onResumeAgent,
  onKillRequest,
  onSelectSession,
  onOpenSessions,
  onToggleCollapse,
  onSnapChange,
  chatOpen,
  onToggleChat,
  chatPane,
}: C2AgentRailProps) {
  "use no memo";
  const { t: swt } = useI18n();
  const dto = selectedSlot?.state === "ready" ? selectedSlot.session : null;
  const tabState: "loading" | "live" | "closed" | "deleted" | "error" | null =
    selectedSlot?.state === "ready" ? (dto?.live && dto.status === "active" ? "live" : "closed") : (selectedSlot?.state ?? null);
  const live = !!dto && dto.live && dto.status === "active";
  const status = railStatus(dto, pausedHint, agentEvents.length > 0);
  const activityRef = React.useRef<HTMLDivElement | null>(null);
  const dragRef = React.useRef<{ startY: number; startSnap: C2PhoneSnap; moved: boolean } | null>(null);

  // Auto-scroll only the activity container itself, and only while the reader
  // is already near the bottom. Never scrolls the shell or canvas.
  React.useEffect(() => {
    if (agentEvents.length === 0) return;
    const el = activityRef.current;
    if (!el) return;
    if (el.scrollHeight - el.scrollTop - el.clientHeight < 48) {
      el.scrollTop = el.scrollHeight;
    }
  }, [agentEvents]);

  const onPointerDown = (event: React.PointerEvent<HTMLDivElement>) => {
    if (tier !== "phone") return;
    dragRef.current = { startY: event.clientY, startSnap: snap, moved: false };
    event.currentTarget.setPointerCapture?.(event.pointerId);
  };
  const onPointerMove = (event: React.PointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (drag && Math.abs(event.clientY - drag.startY) > 8) drag.moved = true;
  };
  const onPointerUp = (event: React.PointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    dragRef.current = null;
    if (!drag || !drag.moved) return;
    const delta = event.clientY - drag.startY;
    const currentHeight = phoneSnapHeight(drag.startSnap, viewportHeight);
    const targetHeight = currentHeight - delta;
    const candidates: C2PhoneSnap[] = ["peek", "half", "full"];
    let best: C2PhoneSnap = drag.startSnap;
    let bestDistance = Number.POSITIVE_INFINITY;
    for (const candidate of candidates) {
      const distance = Math.abs(phoneSnapHeight(candidate, viewportHeight) - targetHeight);
      if (distance < bestDistance) {
        bestDistance = distance;
        best = candidate;
      }
    }
    if (best !== drag.startSnap) onSnapChange(best);
  };

  const latestActivity = agentEvents.length > 0 ? agentEvents[agentEvents.length - 1] : null;
  const bodyDisplay: React.CSSProperties["display"] =
    (tier === "phone" && snap === "peek") || (tier !== "phone" && collapsed) ? "none" : "flex";

  return (
    <div className="flex h-full min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
      {tier === "phone" ? (
        <div
          className="flex h-14 shrink-0 cursor-grab touch-none items-center gap-2 overflow-hidden border-b px-3 active:cursor-grabbing"
          data-testid="c2-phone-drawer-header"
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerCancel={() => {
            dragRef.current = null;
          }}
        >
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-8 shrink-0"
            aria-label={swt("c2.changeRailHeight")}
            data-testid="c2-phone-drawer-handle"
            onClick={() => onSnapChange(snap === "peek" ? "half" : snap === "half" ? "full" : "peek")}
          >
            <GripHorizontalIcon className="size-4" />
          </Button>
          <span className={cn("size-2 shrink-0 rounded-full", status.tone)} aria-hidden="true" />
          <span className="truncate text-xs font-medium">{swt(status.key)}</span>
          {dto ? (
            <Badge variant="outline" className="shrink-0 font-mono">
              {swt("c2.sessionTabLabel", { id: dto.id })}
            </Badge>
          ) : (
            <span className="truncate text-xs text-muted-foreground">{swt("c2.agentRail")}</span>
          )}
          <Button
            type="button"
            size="sm"
            variant="ghost"
            className="ml-1 h-7 shrink-0 px-1.5 text-[11px]"
            aria-pressed={chatOpen}
            data-testid="c2-phone-chat-toggle"
            onClick={() => {
              if (snap === "peek") onSnapChange("half");
              onToggleChat();
            }}
          >
            <MessageSquareIcon className="size-3.5" />
            {swt("c2.chatTitle")}
          </Button>
          <span className="ml-auto flex shrink-0 items-center gap-1 text-xs text-muted-foreground">
            {snap === "peek" ? <ChevronUpIcon className="size-3.5" /> : <ChevronDownIcon className="size-3.5" />}
            {agentEvents.length > 0 ? agentEvents.length : null}
          </span>
        </div>
      ) : (
        <div className="flex h-10 shrink-0 items-center gap-2 border-b px-2">
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-7 shrink-0"
            aria-label={collapsed ? swt("c2.expandRail") : swt("c2.collapseRail")}
            data-testid="c2-rail-toggle"
            onClick={onToggleCollapse}
          >
            {collapsed ? <ChevronLeftIcon className="size-4" /> : <ChevronRightIcon className="size-4" />}
          </Button>
          {!collapsed ? (
            <>
              <span className={cn("size-2 shrink-0 rounded-full", status.tone)} aria-hidden="true" />
              <span className="truncate text-xs font-semibold">{swt("c2.agentRail")}</span>
              <span className="ml-auto truncate text-[11px] text-muted-foreground" data-testid="c2-rail-status">
                {swt(status.key)}
              </span>
              <Button
                type="button"
                size="sm"
                variant={chatOpen ? "secondary" : "ghost"}
                className="h-7 shrink-0 px-1.5 text-[11px]"
                aria-pressed={chatOpen}
                aria-label={chatOpen ? swt("c2.chatBack") : swt("c2.chatTitle")}
                data-testid="c2-rail-chat-toggle"
                onClick={onToggleChat}
              >
                <MessageSquareIcon className="size-3.5" />
              </Button>
            </>
          ) : null}
        </div>
      )}

      <div
        className="flex min-h-0 min-w-0 flex-1 flex-col gap-3 overflow-hidden"
        style={{ display: bodyDisplay }}
        data-testid="c2-rail-body"
      >
        {chatOpen && chatPane ? (
          <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden" data-testid="c2-rail-chat-view">
            <div className="flex shrink-0 items-center justify-between gap-2 border-b px-2 py-1">
              <span className="truncate text-xs font-semibold">{swt("c2.chatTitle")}</span>
              <Button size="sm" variant="ghost" className="h-6 px-1.5 text-[11px]" onClick={onToggleChat} data-testid="c2-rail-chat-back">
                {swt("c2.chatBack")}
              </Button>
            </div>
            {chatPane}
          </div>
        ) : (
        <>
        <div className="min-h-0 flex-1 overflow-y-auto p-3">
          <div className="flex flex-col gap-3">
            <section aria-label={swt("c2.sessionContext")} className="space-y-1.5">
              <h2 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                {swt("c2.sessionContext")}
              </h2>
              {dto ? (
                <>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="outline" className="font-mono">
                      {swt("c2.sessionTabLabel", { id: dto.id })}
                    </Badge>
                    <Badge variant={live ? "default" : "secondary"}>
                      {live ? swt("c2.liveBadge") : swt("c2.closedBadge")}
                    </Badge>
                    <Badge variant="outline">{swt("c2.taskBadge", { id: dto.task_id })}</Badge>
                    <Badge variant="outline" className="font-mono">
                      {dto.channel}
                    </Badge>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {dto.lease_holder ? swt("c2.leaseValue", { holder: dto.lease_holder }) : swt("c2.leaseNone")}
                  </p>
                </>
              ) : selectedId !== null ? (
                <p className="text-xs text-muted-foreground">{swt("c2.loadingGeneric")}</p>
              ) : (
                <div className="space-y-2 rounded-md border border-dashed p-3 text-xs text-muted-foreground">
                  <p>{swt("c2.noSessionSelected")}</p>
                  {liveSessions.length > 0 ? (
                    <div className="flex flex-col gap-1">
                      {liveSessions.map((session) => (
                        <Button
                          key={session.id}
                          size="sm"
                          variant="outline"
                          className="justify-start font-mono"
                          onClick={() => onSelectSession(session.id)}
                        >
                          {swt("c2.sessionTabLabel", { id: session.id })} · {swt("c2.taskBadge", { id: session.task_id })}
                        </Button>
                      ))}
                    </div>
                  ) : null}
                  <Button size="sm" variant="outline" onClick={onOpenSessions}>
                    {swt("c2.goToSessions")}
                  </Button>
                </div>
              )}
              {!dto && selectedId !== null ? (
                <Badge variant="secondary">{tabState === "deleted" ? swt("c2.deletedBadge") : swt("c2.loadingGeneric")}</Badge>
              ) : null}
            </section>

            {dto ? (
              <section aria-label={swt("c2.operatorActions")} className="space-y-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    size="sm"
                    variant={pausedHint ? "secondary" : "outline"}
                    aria-pressed={pausedHint}
                    onClick={onTogglePause}
                    data-testid="c2-pause-hint"
                  >
                    <PauseIcon />
                    {pausedHint ? swt("c2.unpause") : swt("c2.pause")}
                  </Button>
                  <Button size="sm" variant="outline" onClick={onTakeOver} disabled={!live} data-testid="c2-takeover">
                    <HandIcon />
                    {swt("c2.takeOver")}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={onStopAgent}
                    disabled={!live || dto.agent_stopped}
                    data-testid="c2-stop-agent"
                  >
                    <CircleStopIcon />
                    {swt("c2.stopAgent")}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={onResumeAgent}
                    disabled={!live || !dto.agent_stopped}
                    data-testid="c2-resume-agent"
                  >
                    <PlayIcon />
                    {swt("c2.resumeAgent")}
                  </Button>
                  <Button
                    size="sm"
                    variant="destructive"
                    onClick={() => onKillRequest(dto)}
                    disabled={!live}
                    data-testid="c2-rail-kill"
                  >
                    <PowerOffIcon />
                    {swt("c2.killSession")}
                  </Button>
                  <Button size="sm" variant="ghost" asChild>
                    <Link href="/chat" prefetch={false}>
                      <MessageSquareIcon />
                      {swt("c2.openChat")}
                    </Link>
                  </Button>
                </div>
                <div className="flex items-start gap-1.5 rounded-md bg-muted/60 px-2 py-1.5 text-[11px] text-muted-foreground">
                  <ShieldAlertIcon className="mt-0.5 size-3.5 shrink-0" />
                  <div className="space-y-1">
                    <p>{swt("c2.pauseHint")}</p>
                    <p>{swt("c2.takeoverHint")}</p>
                  </div>
                </div>
              </section>
            ) : null}

            <section aria-label={swt("c2.agentActivity")} className="space-y-1.5">
              <h2 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                {swt("c2.agentActivity")}
              </h2>
              {agentEvents.length === 0 ? (
                <p className="text-xs text-muted-foreground">{swt("c2.agentActivityEmpty")}</p>
              ) : (
                <div
                  ref={activityRef}
                  className="max-h-56 min-h-0 overflow-y-auto rounded-md border bg-muted/30 p-1.5"
                  data-testid="c2-agent-activity"
                >
                  <ul className="flex flex-col gap-1">
                    {agentEvents.map((evt, index) => (
                      <li key={`${evt.at}-${index}`} className="rounded px-1 py-0.5 text-xs">
                        <div className="flex items-center gap-2 text-[10px] text-muted-foreground">
                          <span>{new Date(evt.at).toLocaleTimeString(getIntlLocale())}</span>
                          <span>{swt("c2.agentInputBytes", { bytes: evt.bytes })}</span>
                        </div>
                        <div className="font-mono break-all text-cyan-700 dark:text-cyan-300">{evt.preview || "…"}</div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </section>

            <section aria-label={swt("c2.operatorActions")} className="space-y-1.5">
              <h2 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                {swt("c2.operatorActions")}
              </h2>
              {uiActions.length === 0 ? (
                <p className="text-xs text-muted-foreground">{swt("c2.operatorActionsEmpty")}</p>
              ) : (
                <ul className="flex flex-col gap-0.5 text-xs" data-testid="c2-operator-actions">
                  {uiActions.slice(-20).map((entry) => (
                    <li key={entry.id} className="text-muted-foreground">
                      <span>{new Date(entry.at).toLocaleTimeString(getIntlLocale())}</span>{" "}
                      <span className="font-medium text-foreground">{entry.action}</span>
                      {entry.detail ? <span> · {entry.detail}</span> : null}
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        </div>

        <div className="sr-only" role="status" aria-live="polite" data-testid="c2-rail-live">
          {dto ? swt(status.key) : ""}
          {latestActivity ? ` · ${latestActivity.preview}` : ""}
        </div>
        </>
        )}
      </div>
    </div>
  );
}
