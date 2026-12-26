"use client";

import "@xterm/xterm/css/xterm.css";

import { useI18n, type MessageKey } from "@/i18n";
import { getIntlLocale } from "@/i18n/runtime";
import * as React from "react";

import type { FitAddon as XTermFitAddon } from "@xterm/addon-fit";
import type { Terminal as XTerm } from "@xterm/xterm";
import { AlertCircleIcon, CircleDotIcon, PowerOffIcon, XIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import {
  C2_MAX_TERMINAL_INPUT_BYTES,
  C2TerminalSession,
  type C2TerminalError,
  type C2TerminalErrorCode,
  type C2TerminalStatus,
  type C2TerminalSocket,
  c2TerminalWsUrl,
} from "@/lib/c2-terminal";
import { formatBytes, formatC2Time, guardStorageGet } from "@/lib/c2-tabs";
import type { C2SessionDTO, C2SessionSlot } from "@/lib/c2-types";

import { C2LinkagePanel } from "./c2-linkage-panel";

const TERMINAL_ERROR_KEYS: Record<C2TerminalErrorCode, MessageKey> = {
  websocket_unavailable: "c2.terminalErrWebsocketUnavailable",
  connection_closed: "c2.terminalErrConnectionClosed",
  socket_error: "c2.terminalErrSocket",
  input_too_large: "c2.terminalErrInputTooLarge",
  send_failed: "c2.terminalErrSendFailed",
  invalid_message: "c2.terminalErrInvalidMessage",
  invalid_payload: "c2.terminalErrInvalidPayload",
  invalid_base64: "c2.terminalErrInvalidBase64",
  server_error: "c2.terminalErrServer",
};

interface C2SessionPaneProps {
  slot: C2SessionSlot;
  active: boolean;
  c2Enabled: boolean;
  taskLabel: string;
  onKillRequest: (session: C2SessionDTO) => void;
  onDetach: (id: number) => void;
  onClosedLocally: (id: number, reason: string) => void;
  onAgentInput: (sessionId: number, evt: { preview: string; bytes: number }) => void;
  onSessionUpdate: (dto: C2SessionDTO) => void;
  onLog?: (action: string, meta?: Record<string, unknown>) => void;
}

// terminalSocket adapts a browser WebSocket to the controller's socket
// interface without exposing the raw socket to React state.
function terminalSocket(url: string): C2TerminalSocket {
  const ws = new WebSocket(url);
  let handlers: Parameters<C2TerminalSocket["setHandlers"]>[0] = {};
  ws.onopen = () => handlers.onOpen?.();
  ws.onmessage = (event) => {
    if (typeof event.data === "string") handlers.onMessage?.(event.data);
  };
  ws.onclose = (event) => {
    handlers.onClose?.({ code: event.code, reason: event.reason, wasClean: event.wasClean });
  };
  ws.onerror = () => handlers.onError?.();
  return {
    send: (data) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(data);
      else throw new Error("websocket is not open");
    },
    close: () => ws.close(),
    setHandlers: (next) => {
      handlers = next;
    },
  };
}

function SessionBadges({ session, taskLabel }: { session: C2SessionDTO; taskLabel: string }) {
  "use no memo";
  const { t: swt } = useI18n();
  const state = session.live && session.status === "active" ? "live" : "closed";
  const originLabel = session.pending_triage ? swt("c2.badgePendingTriage") : session.origin;
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
      <Badge variant="outline" className="font-mono">
        {swt("c2.sessionTabLabel", { id: session.id })}
      </Badge>
      <Badge variant={session.live && session.status === "active" ? "default" : "secondary"} data-testid="c2-tab-status">
        {state === "live" ? swt("c2.liveBadge") : swt("c2.closedBadge")}
      </Badge>
      <Badge variant="outline">{taskLabel}</Badge>
      <Badge variant="outline">
        {session.unlinked_asset || session.asset_id === null
          ? swt("c2.badgeUnlinkedAsset")
          : swt("c2.assetBadge", { id: session.asset_id })}
      </Badge>
      <Badge variant="outline" className="font-mono">
        {session.channel}
      </Badge>
      <Badge variant={session.pending_triage ? "secondary" : "outline"}>{originLabel}</Badge>
      {session.agent_stopped ? <Badge variant="destructive">{swt("c2.agentStoppedBadge")}</Badge> : null}
    </div>
  );
}

function SessionMetaLine({ session }: { session: C2SessionDTO }) {
  "use no memo";
  const { t: swt } = useI18n();
  const lease = session.lease_holder
    ? swt("c2.leaseValue", { holder: session.lease_holder })
    : swt("c2.leaseNone");
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
      <span>{swt("c2.colBytes")}: {formatBytes(session.bytes_in)} / {formatBytes(session.bytes_out)}</span>
      <span>{swt("c2.colCreated")}: {formatC2Time(session.created_at, getIntlLocale())}</span>
      <span>{lease}</span>
    </div>
  );
}

export function C2SessionPane({
  slot,
  active,
  c2Enabled,
  taskLabel,
  onKillRequest,
  onDetach,
  onClosedLocally,
  onAgentInput,
  onSessionUpdate,
  onLog,
}: C2SessionPaneProps) {
  "use no memo";
  const { t: swt } = useI18n();
  const hostRef = React.useRef<HTMLDivElement | null>(null);
  const termRef = React.useRef<XTerm | null>(null);
  const fitRef = React.useRef<XTermFitAddon | null>(null);
  const controllerRef = React.useRef<C2TerminalSession | null>(null);
  const [status, setStatus] = React.useState<C2TerminalStatus | "idle">("idle");
  const [termError, setTermError] = React.useState<C2TerminalError | null>(null);
  const [overlay, setOverlay] = React.useState<{ preview: string; at: number } | null>(null);
  const [linkageOpen, setLinkageOpen] = React.useState(false);
  const reconnectAttempt = React.useRef(0);
  const reconnectTimer = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const closedNotified = React.useRef(false);

  const session = slot.state === "ready" ? slot.session : null;
  const sessionId = slot.id;
  const isLive = !!session && session.live && session.status === "active" && c2Enabled;
  const closedNotifiedRef = React.useRef(onClosedLocally);
  closedNotifiedRef.current = onClosedLocally;
  const agentInputRef = React.useRef(onAgentInput);
  agentInputRef.current = onAgentInput;

  const clearReconnect = React.useCallback(() => {
    if (reconnectTimer.current) {
      clearTimeout(reconnectTimer.current);
      reconnectTimer.current = null;
    }
  }, []);

  // Mount the xterm instance once per live session and attach the full-duplex
  // WebSocket. Closing a tab unmounts only the view; the server session lives.
  React.useEffect(() => {
    if (!isLive) return;
    let disposed = false;
    let pingTimer: ReturnType<typeof setInterval> | null = null;
    let resizeObserver: ResizeObserver | null = null;
    let rafId = 0;
    const retryTimers: number[] = [];
    let onVisibility: (() => void) | null = null;

    const start = async () => {
      const [{ Terminal }, { FitAddon }] = await Promise.all([
        import("@xterm/xterm"),
        import("@xterm/addon-fit"),
      ]);
      if (disposed || !hostRef.current) return;
      const term = new Terminal({
        cursorBlink: false,
        convertEol: false,
        fontFamily: "var(--font-mono), ui-monospace, SFMono-Regular, Menlo, monospace",
        fontSize: 13,
        lineHeight: 1.2,
        scrollback: 5000,
        theme: {
          background: "#0b1220",
          foreground: "#e2e8f0",
          cursor: "#e2e8f0",
          selectionBackground: "#334155",
        },
      });
      const fit = new FitAddon();
      term.loadAddon(fit);
      term.open(hostRef.current);
      termRef.current = term;
      fitRef.current = fit;
      const attemptFit = () => {
        const host = hostRef.current;
        if (!host || host.clientWidth === 0 || host.clientHeight === 0) return;
        try {
          fit.fit();
        } catch {
          // Fitting is best-effort while the pane is hidden or resizing.
        }
      };
      const fitSoon = () => {
        cancelAnimationFrame(rafId);
        rafId = requestAnimationFrame(attemptFit);
      };
      fitSoon();
      // Web fonts and layout can settle after the first frame; retry briefly
      // and whenever the page or host becomes visible again.
      retryTimers.push(window.setTimeout(attemptFit, 80), window.setTimeout(attemptFit, 400));
      if (typeof document !== "undefined" && document.fonts?.ready) {
        void document.fonts.ready.then(() => {
          if (!disposed) fitSoon();
        });
      }
      onVisibility = () => {
        if (document.visibilityState === "visible") fitSoon();
      };
      document.addEventListener("visibilitychange", onVisibility);
      if (typeof ResizeObserver !== "undefined" && hostRef.current) {
        resizeObserver = new ResizeObserver(fitSoon);
        resizeObserver.observe(hostRef.current);
      }

      const token = guardStorageGet("artifex_token");
      const url = c2TerminalWsUrl(sessionId, {
        origin: typeof window !== "undefined" ? window.location.origin : "http://localhost",
        token,
        base: process.env.NEXT_PUBLIC_C2_WS_BASE ?? null,
      });

      const controller = new C2TerminalSession({
        sessionId,
        taskId: session?.task_id ?? null,
        url,
        socketFactory: terminalSocket,
        sink: {
          writeOutput: (bytes) => term.write(bytes),
          writeAgentInput: (bytes, meta) => {
            // Display-only agent typing: distinct color plus a non-modal
            // overlay pill. These bytes are never sent back over the socket.
            term.write("\u001b[36m");
            term.write(bytes);
            term.write("\u001b[0m");
            setOverlay({ preview: meta.preview, at: Date.now() });
          },
        },
        events: {
          onStatus: (next, detail) => {
            if (disposed) return;
            setStatus(next);
            if (next === "live") {
              reconnectAttempt.current = 0;
              setTermError(null);
            }
            if (next === "closed") {
              if (!closedNotified.current) {
                closedNotified.current = true;
                closedNotifiedRef.current(sessionId, detail ?? "");
              }
            }
            if (next === "error") {
              setTermError((current) => {
                if (
                  current &&
                  !detail &&
                  (current.code === "socket_error" || current.code === "websocket_unavailable")
                ) {
                  return current;
                }
                return { code: "connection_closed", detail: detail || undefined };
              });
              if (!disposed && reconnectAttempt.current < 5) {
                const delay = Math.min(10000, 1000 * 2 ** reconnectAttempt.current);
                reconnectAttempt.current += 1;
                clearReconnect();
                reconnectTimer.current = setTimeout(() => {
                  if (disposed) return;
                  try {
                    term.reset();
                  } catch {
                    // Ignore terminal dispose races.
                  }
                  controller.connect();
                }, delay);
              }
            }
          },
          onAgentInput: (evt) => {
            if (disposed) return;
            agentInputRef.current(sessionId, { preview: evt.preview, bytes: evt.bytes });
          },
          onError: (error) => {
            if (!disposed) setTermError(error);
          },
        },
      });
      controllerRef.current = controller;
      term.onData((data) => {
        controller.sendInput(new TextEncoder().encode(data));
      });
      controller.connect();
      pingTimer = setInterval(() => controller.sendPing(), 25000);
    };

    void start();
    return () => {
      disposed = true;
      clearReconnect();
      if (pingTimer) clearInterval(pingTimer);
      for (const timer of retryTimers) window.clearTimeout(timer);
      if (onVisibility) document.removeEventListener("visibilitychange", onVisibility);
      cancelAnimationFrame(rafId);
      resizeObserver?.disconnect();
      controllerRef.current?.disconnect();
      controllerRef.current = null;
      termRef.current?.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, [isLive, sessionId, session?.task_id, clearReconnect]);

  // Refit when a hidden tab becomes visible. No focus call: switching tabs
  // must not steal the reader's typing focus.
  React.useEffect(() => {
    if (!active || !isLive) return;
    const run = () => {
      const host = hostRef.current;
      if (!host || host.clientWidth === 0 || host.clientHeight === 0) return;
      try {
        fitRef.current?.fit();
      } catch {
        // Best-effort fit.
      }
    };
    const id = requestAnimationFrame(run);
    const timer = window.setTimeout(run, 80);
    return () => {
      cancelAnimationFrame(id);
      window.clearTimeout(timer);
    };
  }, [active, isLive]);

  React.useEffect(() => {
    if (!overlay) return;
    const id = setTimeout(() => setOverlay(null), 3200);
    return () => clearTimeout(id);
  }, [overlay]);

  const paneStyle: React.CSSProperties = { display: active ? "flex" : "none" };

  return (
    <div
      data-session-pane={sessionId}
      data-active-session-pane={active ? "true" : "false"}
      style={paneStyle}
      className="min-h-0 min-w-0 flex-1 flex-col overflow-hidden"
    >
      {slot.state === "loading" ? (
        <div className="flex flex-1 flex-col gap-3 p-4" data-testid="c2-session-loading">
          <Skeleton className="h-7 w-56" />
          <Skeleton className="min-h-0 flex-1" />
        </div>
      ) : null}

      {slot.state === "deleted" ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center">
          <Badge variant="destructive">{swt("c2.deletedBadge")}</Badge>
          <h2 className="text-base font-semibold">{swt("c2.sessionDeletedTitle", { id: sessionId })}</h2>
          <p className="max-w-md text-sm text-muted-foreground">{swt("c2.sessionDeletedBody")}</p>
          <Button variant="outline" size="sm" onClick={() => onDetach(sessionId)}>
            <XIcon />
            {swt("c2.closeTabDetach")}
          </Button>
        </div>
      ) : null}

      {slot.state === "error" ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center">
          <AlertCircleIcon className="size-6 text-destructive" />
          <h2 className="text-base font-semibold">{swt("c2.sessionErrorTitle", { id: sessionId })}</h2>
          <p className="max-w-md text-sm text-muted-foreground">{slot.message}</p>
          <Button variant="outline" size="sm" onClick={() => onDetach(sessionId)}>
            <XIcon />
            {swt("c2.closeTabDetach")}
          </Button>
        </div>
      ) : null}

      {slot.state === "ready" && session ? (
        <>
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b px-4 py-2">
            <div className="flex min-w-0 flex-col gap-1">
              <SessionBadges session={session} taskLabel={taskLabel} />
              <SessionMetaLine session={session} />
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                aria-expanded={linkageOpen}
                aria-controls={`c2-linkage-${sessionId}`}
                data-testid="c2-linkage-toggle"
                onClick={() => setLinkageOpen((v) => !v)}
              >
                {swt("c2.linkage")}
              </Button>
              <Button
                variant="ghost"
                size="icon"
                className="size-8"
                aria-label={swt("c2.closeTabDetach")}
                data-testid="c2-detach-tab"
                onClick={() => onDetach(sessionId)}
              >
                <XIcon className="size-4" />
              </Button>
              {session.live && session.status === "active" ? (
                <Button
                  variant="destructive"
                  size="sm"
                  data-testid="c2-kill-session"
                  onClick={() => onKillRequest(session)}
                >
                  <PowerOffIcon />
                  {swt("c2.killSession")}
                </Button>
              ) : null}
            </div>
          </div>

          {linkageOpen ? (
            <div id={`c2-linkage-${sessionId}`} className="max-h-72 shrink-0 overflow-y-auto border-b p-2">
              <C2LinkagePanel
                session={session}
                c2Enabled={c2Enabled}
                onSessionUpdate={onSessionUpdate}
                onLog={onLog}
              />
            </div>
          ) : null}

          {!session.live || session.status !== "active" ? (
            <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 p-6 text-center" data-testid="c2-session-closed">
              <Badge variant="secondary">{swt("c2.closedBadge")}</Badge>
              <h2 className="text-base font-semibold">{swt("c2.sessionClosedTitle", { id: sessionId })}</h2>
              <p className="max-w-md text-sm text-muted-foreground">
                {swt("c2.sessionClosedBody", { reason: session.close_reason || "—" })}
              </p>
              {session.close_reason ? (
                <p className="font-mono text-xs text-muted-foreground">
                  {swt("c2.closeReasonValue", { reason: session.close_reason })}
                </p>
              ) : null}
            </div>
          ) : !c2Enabled ? (
            <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 p-6 text-center">
              <Badge variant="secondary">{swt("c2.listenerDisabled")}</Badge>
              <p className="max-w-md text-sm text-muted-foreground">{swt("c2.sessionDisabled")}</p>
            </div>
          ) : (
            <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden p-2">
              <div className="relative min-h-0 w-full flex-1 overflow-hidden rounded-md border bg-[#0b1220]">
                <div ref={hostRef} className="c2-xterm-host h-full max-h-full w-full max-w-full" data-testid="c2-terminal-host" />
                {overlay ? (
                  <div
                    data-testid="c2-agent-overlay"
                    role="status"
                    aria-live="polite"
                    className="pointer-events-none absolute top-2 right-2 z-10 max-w-[70%] rounded-md border border-cyan-400/40 bg-cyan-950/85 px-2 py-1 font-mono text-[11px] text-cyan-100 shadow-sm"
                  >
                    <span className="font-semibold">{swt("c2.overlayTitle")}</span>
                    <span className="mx-1 opacity-60">▸</span>
                    <span className="break-all">{overlay.preview || "…"}</span>
                  </div>
                ) : null}
                {status === "connecting" || status === "idle" ? (
                  <div
                    className="pointer-events-none absolute inset-x-0 bottom-2 flex items-center justify-center gap-2 text-xs text-slate-300"
                    data-testid="c2-terminal-connecting"
                  >
                    <Spinner className="size-3.5" />
                    <span>{status === "idle" ? swt("c2.terminalLoading") : swt("c2.sessionReconnecting")}</span>
                  </div>
                ) : null}
                {status === "error" ? (
                  <div className="pointer-events-none absolute inset-x-0 bottom-2 flex items-center justify-center">
                    <span className="rounded bg-slate-900/90 px-2 py-1 text-xs text-amber-200">
                      {swt("c2.sessionReconnecting")}
                    </span>
                  </div>
                ) : null}
              </div>
              {termError ? (
                <Alert variant="destructive" className="mt-2 shrink-0 py-1.5">
                  <AlertDescription className="flex items-center gap-1 text-xs">
                    <CircleDotIcon className="size-3" />
                    {termError.code === "input_too_large"
                      ? swt(TERMINAL_ERROR_KEYS[termError.code], {
                          limit: termError.detail ?? String(C2_MAX_TERMINAL_INPUT_BYTES),
                        })
                      : `${swt(TERMINAL_ERROR_KEYS[termError.code])}${termError.detail ? `: ${termError.detail}` : ""}`}
                  </AlertDescription>
                </Alert>
              ) : null}
              <div className="sr-only" role="status" aria-live="polite">
                {status === "live" ? swt("c2.liveBadge") : status === "connecting" ? swt("c2.terminalLoading") : ""}
              </div>
            </div>
          )}
        </>
      ) : null}

      {slot.state !== "ready" && slot.state !== "deleted" && slot.state !== "error" && slot.state !== "loading" ? (
        <Alert variant="destructive" className="m-4">
          <AlertCircleIcon />
          <AlertTitle>{swt("c2.sessionUnavailable")}</AlertTitle>
          <AlertDescription>{swt("c2.terminalLoading")}</AlertDescription>
        </Alert>
      ) : null}
    </div>
  );
}
