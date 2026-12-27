"use client";

import { useI18n } from "@/i18n";
import * as React from "react";

import {
  AlertCircleIcon,
  ChevronDownIcon,
  RadioTowerIcon,
  RefreshCwIcon,
  Settings2Icon,
  TerminalIcon,
  XIcon,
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { api } from "@/lib/api";
import type { C2AgentInputEvent } from "@/lib/c2-terminal";
import {
  C2_RAIL_STORAGE_KEY,
  C2_TABS_STORAGE_KEY,
  type C2PhoneSnap,
  type C2RailPrefs,
  type C2TabId,
  type C2Tier,
  type C2UiActivityEntry,
  addOpenTab,
  buildUiActivityEntry,
  c2Tier,
  clampRailWidth,
  guardStorageGet,
  nextActiveAfterClose,
  parseRailPrefs,
  parseSessionTabId,
  parseStoredTabs,
  phoneSnapHeight,
  railWidthForTier,
  readTabFromSearch,
  removeOpenTab,
  serializeRailPrefs,
  serializeStoredTabs,
  sessionTabId,
  withTabParam,
} from "@/lib/c2-tabs";
import { apiErrorToField } from "@/lib/c2-settings";
import type { C2MetaResponse, C2SessionDTO, C2SessionSlot } from "@/lib/c2-types";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

import { C2AgentRail } from "./c2-agent-rail";
import { C2ChatPane } from "./c2-chat-pane";
import { C2SessionPane } from "./c2-session-pane";
import { C2SessionsView } from "./c2-sessions-view";
import { C2SettingsView } from "./c2-settings-view";

function tabStatusTone(state: C2SessionSlot["state"], live: boolean): string {
  if (state === "ready") return live ? "bg-emerald-500" : "bg-slate-400";
  if (state === "deleted") return "bg-red-500";
  if (state === "error") return "bg-amber-500";
  return "bg-muted-foreground";
}

export function C2Workspace() {
  "use no memo";
  const { t: swt } = useI18n();
  const [mounted, setMounted] = React.useState(false);
  const [viewport, setViewport] = React.useState({ width: 1440, height: 900 });
  const [activeTab, setActiveTab] = React.useState<C2TabId>("sessions");
  const [openTabs, setOpenTabs] = React.useState<number[]>([]);
  const [slots, setSlots] = React.useState<Record<number, C2SessionSlot>>({});
  const [sessionList, setSessionList] = React.useState<C2SessionDTO[]>([]);
  const [sessionsLoading, setSessionsLoading] = React.useState(true);
  const [sessionsError, setSessionsError] = React.useState("");
  const [meta, setMeta] = React.useState<C2MetaResponse | null>(null);
  const [metaLoading, setMetaLoading] = React.useState(true);
  const [metaError, setMetaError] = React.useState("");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [agentEvents, setAgentEvents] = React.useState<Record<number, C2AgentInputEvent[]>>({});
  const [uiActions, setUiActions] = React.useState<C2UiActivityEntry[]>([]);
  const [pausedHints, setPausedHints] = React.useState<Record<number, boolean>>({});
  const [unreadAgents, setUnreadAgents] = React.useState<Record<number, number>>({});
  const [railPrefs, setRailPrefs] = React.useState<C2RailPrefs>({ collapsed: false, width: 320, phoneSnap: "peek" });
  const [railWidthPreview, setRailWidthPreview] = React.useState<number | null>(null);
  const [killTarget, setKillTarget] = React.useState<C2SessionDTO | null>(null);
  const [killBusy, setKillBusy] = React.useState(false);
  const [railChatOpen, setRailChatOpen] = React.useState(false);

  const openTabsRef = React.useRef<number[]>([]);
  const slotsRef = React.useRef<Record<number, C2SessionSlot>>({});
  const sessionListRef = React.useRef<C2SessionDTO[]>([]);
  const activeTabRef = React.useRef<C2TabId>("sessions");
  const deletedIdsRef = React.useRef<Set<number>>(new Set());
  const actionSeqRef = React.useRef(0);
  const refreshSeqRef = React.useRef(0);
  const rowRef = React.useRef<HTMLDivElement | null>(null);
  const resizerDragRef = React.useRef<{ startX: number; startWidth: number } | null>(null);
  const previewWidthRef = React.useRef<number | null>(null);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const tier: C2Tier = c2Tier(viewport.width);

  const selectedSessionKey = parseSessionTabId(activeTab);
  React.useEffect(() => {
    void selectedSessionKey;
    setRailChatOpen(false);
  }, [selectedSessionKey]);

  const applyTabs = React.useCallback((ids: number[]) => {
    openTabsRef.current = ids;
    setOpenTabs(ids);
  }, []);

  const applySlots = React.useCallback((next: Record<number, C2SessionSlot>) => {
    slotsRef.current = next;
    setSlots(next);
  }, []);

  const updateSlot = React.useCallback(
    (id: number, slot: C2SessionSlot) => {
      const next = { ...slotsRef.current, [id]: slot };
      slotsRef.current = next;
      setSlots(next);
    },
    [],
  );

  const logAction = React.useCallback((action: string, metaInfo?: Record<string, unknown>) => {
    actionSeqRef.current += 1;
    const entry = buildUiActivityEntry(actionSeqRef.current, Date.now(), action, metaInfo);
    setUiActions((current) => [...current, entry].slice(-50));
  }, []);

  const selectTab = React.useCallback((tab: C2TabId) => {
    activeTabRef.current = tab;
    setActiveTab(tab);
    const sessionId = parseSessionTabId(tab);
    if (sessionId !== null) {
      setUnreadAgents((current) => {
        if (!current[sessionId]) return current;
        const next = { ...current };
        delete next[sessionId];
        return next;
      });
    }
    if (typeof window !== "undefined") {
      const nextSearch = withTabParam(window.location.search, tab);
      window.history.replaceState(null, "", `${window.location.pathname}${nextSearch}${window.location.hash}`);
    }
  }, []);

  const refreshAll = React.useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    const stale = () => !mountedRef.current || seq !== refreshSeqRef.current;
    const metaPromise = api.c2
      .meta()
      .then((next) => {
        if (stale()) return;
        setMeta(next);
        setMetaError("");
      })
      .catch((e) => {
        if (stale()) return;
        setMetaError(apiErrorToField(e, []).message);
      })
      .finally(() => {
        if (seq === refreshSeqRef.current && mountedRef.current) setMetaLoading(false);
      });

    const sessionsPromise = (async () => {
      try {
        const res = await api.c2.sessions();
        if (stale()) return;
        sessionListRef.current = res.sessions;
        setSessionList(res.sessions);
        setSessionsError("");
        const present = new Map(res.sessions.map((item) => [item.id, item]));
        const prev = slotsRef.current;
        const next: Record<number, C2SessionSlot> = {};
        for (const id of openTabsRef.current) {
          const dto = present.get(id);
          if (dto) next[id] = { id, state: "ready", session: dto };
          else if (prev[id]?.state === "deleted" || deletedIdsRef.current.has(id)) next[id] = { id, state: "deleted" };
          else next[id] = prev[id] ?? { id, state: "loading" };
        }
        applySlots(next);
        for (const id of openTabsRef.current) {
          if (present.has(id) || deletedIdsRef.current.has(id)) continue;
          try {
            const dto = await api.c2.session(id);
            if (stale()) return;
            updateSlot(id, { id, state: "ready", session: dto });
          } catch (e) {
            if (stale()) return;
            const info = apiErrorToField(e, []);
            if (info.status === 404) {
              deletedIdsRef.current.add(id);
              updateSlot(id, { id, state: "deleted" });
            } else {
              updateSlot(id, { id, state: "error", message: info.message });
            }
          }
        }
      } catch (e) {
        if (stale()) return;
        setSessionsError(apiErrorToField(e, []).message);
      } finally {
        if (seq === refreshSeqRef.current && mountedRef.current) setSessionsLoading(false);
      }
    })();

    await Promise.allSettled([metaPromise, sessionsPromise]);
  }, [applySlots, updateSlot]);

  // Mount-time state restoration from URL + localStorage, then polling.
  React.useEffect(() => {
    const width = window.innerWidth;
    const height = window.innerHeight;
    setViewport({ width, height });
    const nextTier = c2Tier(width);
    setRailPrefs(parseRailPrefs(guardStorageGet(C2_RAIL_STORAGE_KEY), nextTier, width));
    const stored = parseStoredTabs(guardStorageGet(C2_TABS_STORAGE_KEY));
    const urlTab = readTabFromSearch(window.location.search);
    let ids = stored;
    const urlSessionId = parseSessionTabId(urlTab);
    if (urlSessionId !== null) ids = addOpenTab(ids, urlSessionId);
    applyTabs(ids);
    activeTabRef.current = urlTab;
    setActiveTab(urlTab);
    const params = new URLSearchParams(window.location.search);
    if (params.get("tab") !== urlTab) {
      const nextSearch = withTabParam(window.location.search, urlTab);
      window.history.replaceState(null, "", `${window.location.pathname}${nextSearch}${window.location.hash}`);
    }
    setMounted(true);

    const onResize = () => {
      setViewport({ width: window.innerWidth, height: window.innerHeight });
    };
    const onPopState = () => {
      const tab = readTabFromSearch(window.location.search);
      const sessionId = parseSessionTabId(tab);
      if (sessionId !== null && !openTabsRef.current.includes(sessionId)) {
        applyTabs(addOpenTab(openTabsRef.current, sessionId));
        void refreshAll();
      }
      activeTabRef.current = tab;
      setActiveTab(tab);
    };
    window.addEventListener("resize", onResize);
    window.addEventListener("popstate", onPopState);
    return () => {
      window.removeEventListener("resize", onResize);
      window.removeEventListener("popstate", onPopState);
    };
  }, [applyTabs, refreshAll]);

  // Persist the open-tab set under artifex.c2.tabs.v1 (versioned, sanitized).
  React.useEffect(() => {
    openTabsRef.current = openTabs;
    if (!mounted) return;
    try {
      window.localStorage.setItem(C2_TABS_STORAGE_KEY, serializeStoredTabs(openTabs));
    } catch {
      // Storage may be unavailable (private mode); tab state still works in memory.
    }
  }, [openTabs, mounted]);

  React.useEffect(() => {
    if (!mounted) return;
    try {
      window.localStorage.setItem(C2_RAIL_STORAGE_KEY, serializeRailPrefs(railPrefs));
    } catch {
      // Ignore storage failures.
    }
  }, [railPrefs, mounted]);

  React.useEffect(() => {
    if (!mounted) return;
    let active = true;
    api
      .tasks()
      .then((res) => {
        if (active) setTasks(res.tasks);
      })
      .catch(() => {
        // Task names are optional decoration; settings shows its own empty state.
      });
    void refreshAll();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void refreshAll();
    }, 5000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [mounted, refreshAll]);

  // Clamp the stored desktop rail width when the viewport shrinks.
  React.useEffect(() => {
    if (!mounted) return;
    setRailPrefs((current) => {
      if (tier === "phone") return current;
      const clamped = clampRailWidth(viewport.width, current.width);
      return clamped === current.width ? current : { ...current, width: clamped };
    });
  }, [mounted, tier, viewport.width]);

  const openSession = React.useCallback(
    (id: number) => {
      if (!openTabsRef.current.includes(id)) {
        applyTabs(addOpenTab(openTabsRef.current, id));
      }
      if (!slotsRef.current[id]) {
        const found = sessionListRef.current.find((item) => item.id === id);
        updateSlot(id, found ? { id, state: "ready", session: found } : { id, state: "loading" });
        if (!found) {
          api.c2
            .session(id)
            .then((dto) => {
              if (!mountedRef.current) return;
              updateSlot(id, { id, state: "ready", session: dto });
            })
            .catch((e) => {
              if (!mountedRef.current) return;
              const info = apiErrorToField(e, []);
              if (info.status === 404) {
                deletedIdsRef.current.add(id);
                updateSlot(id, { id, state: "deleted" });
              } else {
                updateSlot(id, { id, state: "error", message: info.message });
              }
            });
        }
      }
      selectTab(sessionTabId(id));
    },
    [applyTabs, selectTab, updateSlot],
  );

  const detachTab = React.useCallback(
    (id: number) => {
      const closingTab = sessionTabId(id);
      const nextActive = nextActiveAfterClose(openTabsRef.current, activeTabRef.current, closingTab);
      applyTabs(removeOpenTab(openTabsRef.current, id));
      const nextSlots = { ...slotsRef.current };
      delete nextSlots[id];
      applySlots(nextSlots);
      deletedIdsRef.current.delete(id);
      setUnreadAgents((current) => {
        if (!(id in current)) return current;
        const next = { ...current };
        delete next[id];
        return next;
      });
      setPausedHints((current) => {
        if (!(id in current)) return current;
        const next = { ...current };
        delete next[id];
        return next;
      });
      if (activeTabRef.current === closingTab) selectTab(nextActive);
    },
    [applySlots, applyTabs, selectTab],
  );

  const handleAgentInput = React.useCallback((sessionId: number, evt: { preview: string; bytes: number }) => {
    if (!mountedRef.current) return;
    const event: C2AgentInputEvent = {
      sessionId,
      taskId: null,
      bytes: evt.bytes,
      preview: evt.preview,
      at: Date.now(),
    };
    setAgentEvents((current) => {
      const list = current[sessionId] ? [...current[sessionId], event].slice(-200) : [event];
      return { ...current, [sessionId]: list };
    });
    // Highlight the tab without stealing focus or switching the active canvas object.
    if (activeTabRef.current !== sessionTabId(sessionId)) {
      setUnreadAgents((current) => ({ ...current, [sessionId]: (current[sessionId] ?? 0) + 1 }));
    }
  }, []);

  const handleClosedLocally = React.useCallback(
    (id: number, reason: string) => {
      if (!mountedRef.current) return;
      const slot = slotsRef.current[id];
      if (slot?.state === "ready") {
        const session: C2SessionDTO = {
          ...slot.session,
          live: false,
          status: "closed",
          close_reason: reason || slot.session.close_reason,
        };
        updateSlot(id, { id, state: "ready", session });
        setSessionList((current) => current.map((item) => (item.id === id ? session : item)));
      }
    },
    [updateSlot],
  );

  const updateSessionDto = React.useCallback(
    (dto: C2SessionDTO) => {
      if (!mountedRef.current) return;
      updateSlot(dto.id, { id: dto.id, state: "ready", session: dto });
      setSessionList((current) => current.map((item) => (item.id === dto.id ? dto : item)));
    },
    [updateSlot],
  );

  const setAgentStoppedLocal = React.useCallback(
    (id: number, stopped: boolean) => {
      if (!mountedRef.current) return;
      const slot = slotsRef.current[id];
      if (slot?.state === "ready") {
        const session = { ...slot.session, agent_stopped: stopped };
        updateSlot(id, { id, state: "ready", session });
        setSessionList((current) => current.map((item) => (item.id === id ? session : item)));
      }
    },
    [updateSlot],
  );

  const togglePauseHint = (id: number) => {
    const next = !pausedHints[id];
    setPausedHints((current) => ({ ...current, [id]: next }));
    logAction(next ? "agent_pause_hint" : "agent_unpause_hint", { session_id: id });
    toast.message(next ? swt("c2.pausedToast") : swt("c2.unpausedToast"));
  };

  const takeOver = async (id: number) => {
    try {
      const dto = await api.c2.setLease(id, "browser");
      if (!mountedRef.current) return;
      updateSlot(id, { id, state: "ready", session: dto });
      setSessionList((current) => current.map((item) => (item.id === id ? dto : item)));
      logAction("lease_change", { session_id: id, lease_holder: "browser" });
      toast.success(swt("c2.takeoverToast"));
    } catch (e) {
      if (!mountedRef.current) return;
      const info = apiErrorToField(e, ["lease_holder", "session"]);
      toast.error(`${swt("c2.leaseError")} ${info.message}`);
    }
  };

  const stopAgent = async (id: number) => {
    try {
      const res = await api.c2.stopAgent(id);
      if (!mountedRef.current) return;
      setAgentStoppedLocal(id, res.agent_stopped);
      logAction("agent_stop", { session_id: id });
      toast.success(swt("c2.agentStoppedToast", { id }));
    } catch (e) {
      if (!mountedRef.current) return;
      const info = apiErrorToField(e, ["agent", "session"]);
      toast.error(`${swt("c2.agentActionError")} ${info.message}`);
    }
  };

  const resumeAgent = async (id: number) => {
    try {
      const res = await api.c2.resumeAgent(id);
      if (!mountedRef.current) return;
      setAgentStoppedLocal(id, res.agent_stopped);
      logAction("agent_resume", { session_id: id });
      toast.success(swt("c2.agentResumedToast", { id }));
    } catch (e) {
      if (!mountedRef.current) return;
      const info = apiErrorToField(e, ["agent", "session"]);
      toast.error(`${swt("c2.agentActionError")} ${info.message}`);
    }
  };

  const confirmKill = async () => {
    if (!killTarget || killBusy) return;
    setKillBusy(true);
    try {
      const dto = await api.c2.closeSession(killTarget.id);
      if (!mountedRef.current) return;
      updateSlot(dto.id, { id: dto.id, state: "ready", session: dto });
      setSessionList((current) => current.map((item) => (item.id === dto.id ? dto : item)));
      logAction("session_close", { session_id: dto.id, close_reason: "operator_closed" });
      toast.success(swt("c2.sessionKilledToast", { id: dto.id }));
      setKillTarget(null);
      void refreshAll();
    } catch (e) {
      if (!mountedRef.current) return;
      const info = apiErrorToField(e, ["session"]);
      setKillTarget(null);
      toast.error(`${swt("c2.sessionKilledError")} ${info.message}`);
    } finally {
      if (mountedRef.current) setKillBusy(false);
    }
  };

  const handleReload = React.useCallback(async () => {
    await refreshAll();
  }, [refreshAll]);

  const onResizerPointerDown = (event: React.PointerEvent<HTMLDivElement>) => {
    if (tier !== "desktop" || railPrefs.collapsed) return;
    event.preventDefault();
    event.currentTarget.setPointerCapture?.(event.pointerId);
    resizerDragRef.current = { startX: event.clientX, startWidth: railPrefs.width };
  };
  const onResizerPointerMove = (event: React.PointerEvent<HTMLDivElement>) => {
    const drag = resizerDragRef.current;
    if (!drag) return;
    const width = clampRailWidth(viewport.width, drag.startWidth + (drag.startX - event.clientX));
    previewWidthRef.current = width;
    setRailWidthPreview(width);
  };
  const onResizerPointerUp = () => {
    const drag = resizerDragRef.current;
    resizerDragRef.current = null;
    if (!drag) return;
    const width = previewWidthRef.current;
    previewWidthRef.current = null;
    setRailWidthPreview(null);
    if (width !== null) setRailPrefs((current) => ({ ...current, width: clampRailWidth(viewport.width, width) }));
  };

  if (!mounted) {
    return (
      <div
        className="relative flex h-dvh min-h-0 w-full min-w-0 flex-col overflow-hidden bg-background"
        data-c2-frame="true"
      >
        <div className="flex h-11 shrink-0 items-center gap-2 border-b px-3">
          <Skeleton className="h-5 w-24" />
          <Skeleton className="h-5 w-16" />
        </div>
        <div className="flex min-h-0 flex-1 items-center justify-center">
          <Spinner className="size-5" />
        </div>
      </div>
    );
  }

  const railWidth =
    tier === "phone"
      ? 0
      : railPrefs.collapsed
        ? 48
        : (railWidthPreview ?? railWidthForTier(tier, viewport.width, railPrefs));
  const drawerHeight = tier === "phone" ? phoneSnapHeight(railPrefs.phoneSnap, viewport.height) : 0;
  const selectedId = parseSessionTabId(activeTab);
  const selectedSlot = selectedId !== null ? (slots[selectedId] ?? { id: selectedId, state: "loading" }) : null;
  const selectedEvents = selectedId !== null ? (agentEvents[selectedId] ?? []) : [];
  const liveSessions = sessionList.filter((item) => item.live && item.status === "active");
  const c2Enabled = !!meta?.settings.enabled;
  const railCollapsed = tier !== "phone" && railPrefs.collapsed;

  const renderSessionTab = (id: number) => {
    const slot = slots[id] ?? { id, state: "loading" as const };
    const dto = slot.state === "ready" ? slot.session : null;
    const live = !!dto && dto.live && dto.status === "active";
    const unread = unreadAgents[id] ?? 0;
    return (
      <div
        key={id}
        role="presentation"
        className={cn(
          "flex shrink-0 items-center rounded-md border",
          activeTab === sessionTabId(id) ? "bg-background shadow-sm" : "bg-muted/40",
        )}
        data-testid={`c2-tab-session-${id}`}
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === sessionTabId(id)}
          aria-controls={`c2-pane-${id}`}
          id={`c2-tab-${id}`}
          className="flex h-7 items-center gap-1.5 rounded-l-md px-2 text-xs"
          onClick={() => selectTab(sessionTabId(id))}
        >
          <span className={cn("size-2 shrink-0 rounded-full", tabStatusTone(slot.state, live))} aria-hidden="true" />
          <span className="font-mono">{swt("c2.sessionTabLabel", { id })}</span>
          {slot.state === "deleted" ? <span className="text-destructive">{swt("c2.deletedBadge")}</span> : null}
          {slot.state === "ready" && !live ? <span className="text-muted-foreground">{swt("c2.closedBadge")}</span> : null}
          {dto?.agent_stopped ? <Badge variant="destructive">{swt("c2.agentStoppedBadge")}</Badge> : null}
          {unread > 0 ? (
            <span
              className="ml-0.5 inline-flex min-w-4 items-center justify-center rounded-full bg-cyan-500 px-1 text-[10px] font-semibold text-white"
              data-testid={`c2-tab-unread-${id}`}
              title={`${unread}`}
            >
              {unread > 99 ? "99+" : unread}
            </span>
          ) : null}
        </button>
        <button
          type="button"
          aria-label={`${swt("c2.closeTabDetach")} #${id}`}
          className="flex size-7 items-center justify-center rounded-r-md text-muted-foreground hover:bg-muted"
          data-testid={`c2-tab-close-${id}`}
          onClick={() => detachTab(id)}
        >
          <XIcon className="size-3.5" />
        </button>
      </div>
    );
  };

  return (
    <div
      className="relative flex h-dvh min-h-0 w-full min-w-0 flex-col overflow-hidden bg-background"
      data-c2-frame="true"
      data-c2-tier={tier}
      style={{ "--c2-drawer-height": `${drawerHeight}px` } as React.CSSProperties}
    >
      <header className="flex h-11 shrink-0 items-center gap-2 border-b bg-background px-2">
        <SidebarTrigger className="-ml-1 size-8 shrink-0" />
        <div className="hidden shrink-0 items-center gap-1.5 text-sm font-semibold sm:flex">
          <RadioTowerIcon className="size-4" />
          <span>{swt("c2.title")}</span>
        </div>
        <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">
          <div role="tablist" aria-label={swt("c2.tabsLabel")} className="flex shrink-0 items-center gap-1">
            <button
              type="button"
              role="tab"
              id="c2-main-tab-sessions"
              aria-selected={activeTab === "sessions"}
              aria-controls={activeTab === "sessions" ? "c2-panel-sessions" : undefined}
              className={cn(
                "flex h-7 shrink-0 items-center gap-1.5 rounded-md border px-2 text-xs",
                activeTab === "sessions" ? "bg-background shadow-sm" : "bg-muted/40",
              )}
              data-testid="c2-tab-sessions"
              onClick={() => selectTab("sessions")}
            >
              <TerminalIcon className="size-3.5" />
              {swt("c2.sessionsTab")}
            </button>
            <button
              type="button"
              role="tab"
              id="c2-main-tab-settings"
              aria-selected={activeTab === "settings"}
              aria-controls={activeTab === "settings" ? "c2-panel-settings" : undefined}
              className={cn(
                "flex h-7 shrink-0 items-center gap-1.5 rounded-md border px-2 text-xs",
                activeTab === "settings" ? "bg-background shadow-sm" : "bg-muted/40",
              )}
              data-testid="c2-tab-settings"
              onClick={() => selectTab("settings")}
            >
              <Settings2Icon className="size-3.5" />
              {swt("c2.settingsTab")}
            </button>
          </div>
          {tier === "phone" ? (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button size="sm" variant="outline" className="h-7 shrink-0 px-2 text-xs" data-testid="c2-tabs-pill">
                  {swt("c2.openTabsPill", { count: openTabs.length })}
                  <ChevronDownIcon className="size-3.5" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="start" className="w-56">
                <DropdownMenuLabel>{swt("c2.openSessionTabs")}</DropdownMenuLabel>
                <DropdownMenuGroup>
                  {openTabs.length === 0 ? (
                    <DropdownMenuItem disabled>{swt("c2.noSessionTabs")}</DropdownMenuItem>
                  ) : (
                    openTabs.map((id) => (
                      <DropdownMenuItem
                        key={id}
                        onSelect={() => selectTab(sessionTabId(id))}
                        data-testid={`c2-phone-tab-item-${id}`}
                      >
                        <span className="font-mono">{swt("c2.sessionTabLabel", { id })}</span>
                        {unreadAgents[id] ? <span className="ml-auto text-cyan-600">{unreadAgents[id]}</span> : null}
                      </DropdownMenuItem>
                    ))
                  )}
                </DropdownMenuGroup>
              </DropdownMenuContent>
            </DropdownMenu>
          ) : null}
        </div>
        <Button
          size="icon"
          variant="ghost"
          className="size-8 shrink-0"
          aria-label={swt("c2.refresh")}
          data-testid="c2-refresh-top"
          onClick={() => void refreshAll()}
        >
          <RefreshCwIcon className="size-4" />
        </Button>
      </header>

      {tier !== "phone" ? (
        <div className="flex h-9 shrink-0 items-center border-b bg-muted/20 px-2">
          <div
            role="tablist"
            aria-label={swt("c2.sessionTabsLabel")}
            className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto"
            data-testid="c2-session-tab-strip"
          >
            {openTabs.length === 0 ? (
              <span className="px-1 text-[11px] text-muted-foreground">{swt("c2.noSessionTabs")}</span>
            ) : (
              openTabs.map(renderSessionTab)
            )}
          </div>
        </div>
      ) : null}

      {metaError && !meta ? (
        <div className="flex items-center gap-2 border-b bg-destructive/10 px-3 py-1.5 text-xs" role="alert">
          <AlertCircleIcon className="size-3.5 text-destructive" />
          <span>{swt("c2.metaError")}</span>
          <Button size="sm" variant="outline" className="h-6 px-2 text-xs" onClick={() => void refreshAll()}>
            {swt("c2.retry")}
          </Button>
        </div>
      ) : null}

      <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden" ref={rowRef}>
        <div
          data-region="canvas"
          className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden"
          style={tier === "phone" ? { paddingBottom: `${drawerHeight}px` } : undefined}
        >
          {activeTab === "sessions" ? (
            <div
              id="c2-panel-sessions"
              role="tabpanel"
              aria-labelledby="c2-main-tab-sessions"
              className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden"
            >
              <C2SessionsView
                meta={meta}
                metaLoading={metaLoading}
                metaError={metaError}
                sessionList={sessionList}
                sessionsLoading={sessionsLoading}
                sessionsError={sessionsError}
                tasks={tasks}
                onRetry={() => void refreshAll()}
                onOpenSettings={() => selectTab("settings")}
                onOpenSession={openSession}
                onKillRequest={(session) => setKillTarget(session)}
              />
            </div>
          ) : null}
          {activeTab === "settings" ? (
            <div
              id="c2-panel-settings"
              role="tabpanel"
              aria-labelledby="c2-main-tab-settings"
              className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden"
            >
              <C2SettingsView
                meta={meta}
                metaLoading={metaLoading}
                metaError={metaError}
                tasks={tasks}
                onReload={handleReload}
              />
            </div>
          ) : null}
          {openTabs.map((id) => {
            const slot = slots[id] ?? { id, state: "loading" as const };
            const dto = slot.state === "ready" ? slot.session : null;
            const taskName = dto ? tasks.find((task) => String(task.id) === String(dto.task_id)) : undefined;
            const taskLabel = taskName?.name
              ? `${swt("c2.taskBadge", { id: dto?.task_id ?? "" })} · ${taskName.name}`
              : swt("c2.taskBadge", { id: dto?.task_id ?? "" });
            return (
              <div
                key={id}
                id={`c2-pane-${id}`}
                role="tabpanel"
                aria-labelledby={`c2-tab-${id}`}
                className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden"
                style={{ display: activeTab === sessionTabId(id) ? "flex" : "none" }}
              >
                <C2SessionPane
                  slot={slot}
                  active={activeTab === sessionTabId(id)}
                  c2Enabled={c2Enabled}
                  taskLabel={taskLabel}
                  onKillRequest={(session) => setKillTarget(session)}
                  onDetach={detachTab}
                  onClosedLocally={handleClosedLocally}
                  onAgentInput={handleAgentInput}
                  onSessionUpdate={updateSessionDto}
                  onLog={logAction}
                />
              </div>
            );
          })}
        </div>

        {tier === "desktop" && !railPrefs.collapsed ? (
          // biome-ignore lint/a11y/useSemanticElements: focusable separator supports pointer and arrow-key resizing
          <div
            role="separator"
            aria-orientation="vertical"
            aria-label={swt("c2.resizeRail")}
            aria-valuemin={260}
            aria-valuemax={clampRailWidth(viewport.width, viewport.width)}
            aria-valuenow={Math.round(railWidth)}
            tabIndex={0}
            data-testid="c2-rail-resizer"
            className="w-1.5 shrink-0 cursor-col-resize bg-border/70 outline-none hover:bg-border focus-visible:ring-2 focus-visible:ring-ring"
            onPointerDown={onResizerPointerDown}
            onPointerMove={onResizerPointerMove}
            onPointerUp={onResizerPointerUp}
            onKeyDown={(event) => {
              if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
              event.preventDefault();
              setRailPrefs((current) => ({
                ...current,
                width: clampRailWidth(viewport.width, current.width + (event.key === "ArrowLeft" ? 24 : -24)),
              }));
            }}
          />
        ) : null}

        <aside
          data-region="rail"
          data-tier={tier}
          data-collapsed={railCollapsed ? "true" : "false"}
          aria-label={swt("c2.agentRail")}
          data-testid="c2-agent-rail"
          className={cn(
            "flex min-h-0 min-w-0 shrink-0 flex-col overflow-hidden border-border bg-background",
            tier === "phone"
              ? "absolute inset-x-0 bottom-0 z-20 rounded-t-xl border-t shadow-[0_-4px_16px_rgba(0,0,0,0.08)]"
              : "border-l",
          )}
          style={tier === "phone" ? { height: `${drawerHeight}px` } : { width: `${railWidth}px` }}
        >
          <C2AgentRail
            tier={tier}
            collapsed={railCollapsed}
            snap={railPrefs.phoneSnap}
            selectedId={selectedId}
            selectedSlot={selectedSlot}
            liveSessions={liveSessions}
            agentEvents={selectedEvents}
            uiActions={uiActions}
            pausedHint={selectedId !== null ? !!pausedHints[selectedId] : false}
            viewportHeight={viewport.height}
            onTogglePause={() => {
              if (selectedId !== null) togglePauseHint(selectedId);
            }}
            onTakeOver={() => {
              if (selectedId !== null) void takeOver(selectedId);
            }}
            onStopAgent={() => {
              if (selectedId !== null) void stopAgent(selectedId);
            }}
            onResumeAgent={() => {
              if (selectedId !== null) void resumeAgent(selectedId);
            }}
            onKillRequest={(session) => setKillTarget(session)}
            onSelectSession={openSession}
            onOpenSessions={() => selectTab("sessions")}
            onToggleCollapse={() => setRailPrefs((current) => ({ ...current, collapsed: !current.collapsed }))}
            onSnapChange={(snap: C2PhoneSnap) => setRailPrefs((current) => ({ ...current, phoneSnap: snap }))}
            chatOpen={railChatOpen}
            onToggleChat={() => setRailChatOpen((v) => !v)}
            chatPane={
              selectedSlot?.state === "ready" ? (
                <C2ChatPane
                  key={selectedSlot.session.id}
                  session={selectedSlot.session}
                  c2Enabled={c2Enabled}
                  pausedHint={!!pausedHints[selectedSlot.session.id]}
                  onTogglePause={() => togglePauseHint(selectedSlot.session.id)}
                  onTakeOver={() => {
                    void takeOver(selectedSlot.session.id);
                  }}
                  onAgentStopped={setAgentStoppedLocal}
                  onKillRequest={(session) => setKillTarget(session)}
                  onLog={logAction}
                />
              ) : undefined
            }
          />
        </aside>
      </div>

      <AlertDialog open={!!killTarget} onOpenChange={(next) => { if (!next && !killBusy) setKillTarget(null); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{swt("c2.killConfirmTitle", { id: killTarget?.id ?? "" })}</AlertDialogTitle>
            <AlertDialogDescription>{swt("c2.killConfirmBody")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={killBusy}>{swt("c2.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={killBusy}
              data-testid="c2-confirm-kill"
              onClick={(event) => {
                event.preventDefault();
                void confirmKill();
              }}
            >
              {killBusy ? <Spinner className="size-4" /> : null}
              {swt("c2.killConfirmAction")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
