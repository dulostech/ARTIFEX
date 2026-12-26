"use client";

import { useI18n } from "@/i18n";
import * as React from "react";

import { toast } from "sonner";

import {
  CircleStopIcon,
  HandIcon,
  PauseIcon,
  PowerOffIcon,
} from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Transcript } from "@/components/transcript";
import { api } from "@/lib/api";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import {
  c2ChatCanSend,
  c2ConversationCreatePayload,
  c2ConversationTitle,
  c2ShouldResumeBeforeSend,
  findC2SessionConversation,
  mergeC2ChatActivities,
  type C2ChatConversationRef,
} from "@/lib/c2-chat";
import { apiErrorToField } from "@/lib/c2-settings";
import type { C2SessionDTO } from "@/lib/c2-types";
import type { Activity, Conversation } from "@/lib/types";

interface C2ChatPaneProps {
  session: C2SessionDTO;
  c2Enabled: boolean;
  pausedHint: boolean;
  onTogglePause: () => void;
  onTakeOver: () => void;
  onAgentStopped: (sessionId: number, stopped: boolean) => void;
  onKillRequest: (session: C2SessionDTO) => void;
  onLog?: (action: string, meta?: Record<string, unknown>) => void;
}

const CHAT_POLL_MS = 1500;

export function C2ChatPane({
  session,
  c2Enabled,
  pausedHint,
  onTogglePause,
  onTakeOver,
  onAgentStopped,
  onKillRequest,
  onLog,
}: C2ChatPaneProps) {
  "use no memo";
  const { t: swt } = useI18n();
  const sendMode = useChatSendMode();
  const [conv, setConv] = React.useState<C2ChatConversationRef | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [loadingConversation, setLoadingConversation] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");
  const [loadSeq, setLoadSeq] = React.useState(0);
  const [starting, setStarting] = React.useState(false);
  const [convError, setConvError] = React.useState("");
  const [activities, setActivities] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [sending, setSending] = React.useState(false);
  const [stoppingTurn, setStoppingTurn] = React.useState(false);
  const [agentBusy, setAgentBusy] = React.useState(false);
  const [text, setText] = React.useState("");
  const [error, setError] = React.useState("");
  const [pollError, setPollError] = React.useState("");
  const cursorRef = React.useRef(0);
  const activitiesRef = React.useRef<Activity[]>([]);
  const mountedRef = React.useRef(true);
  const sessionIdRef = React.useRef(session.id);
  sessionIdRef.current = session.id;
  const live = session.live && session.status === "active";

  const isStale = React.useCallback((sessionId: number) => {
    return !mountedRef.current || sessionIdRef.current !== sessionId;
  }, []);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Find (or report the absence of) the conversation bound to this session.
  // The server binds conversations by c2_session_id; one binding per session is
  // reused across reloads and tabs.
  React.useEffect(() => {
    const sid = session.id;
    void loadSeq;
    let alive = true;
    setLoaded(false);
    setLoadingConversation(true);
    setLoadError("");
    setConvError("");
    setConv(null);
    activitiesRef.current = [];
    setActivities([]);
    setRunning(false);
    setText("");
    setError("");
    setPollError("");
    cursorRef.current = 0;
    api
      .conversations()
      .then((list) => {
        if (!alive || isStale(sid)) return;
        const found = findC2SessionConversation(list as C2ChatConversationRef[], sid);
        setConv(found);
        setLoaded(true);
      })
      .catch((e) => {
        if (!alive || isStale(sid)) return;
        setLoadError(apiErrorToField(e, [], swt("c2.chatLoadError")).message);
        setLoaded(true);
      })
      .finally(() => {
        if (alive && !isStale(sid)) setLoadingConversation(false);
      });
    return () => {
      alive = false;
    };
  }, [session.id, swt, loadSeq, isStale]);

  // Incremental polling of the existing conversation messages endpoint. One
  // tick in flight at a time; responses are dropped if the session switched.
  React.useEffect(() => {
    if (!conv) return;
    const cid = conv.id;
    const sid = session.id;
    let stopped = false;
    let inFlight = false;
    const tick = async () => {
      if (stopped || inFlight) return;
      if (typeof document !== "undefined" && document.visibilityState !== "visible") return;
      inFlight = true;
      const since = cursorRef.current;
      try {
        const res = await api.conversationMessages(cid, since);
        if (stopped || isStale(sid)) return;
        const merged = mergeC2ChatActivities(activitiesRef.current, res.items, since, res.cursor);
        cursorRef.current = merged.cursor;
        if (res.items.length > 0 || merged.items.length !== activitiesRef.current.length) {
          activitiesRef.current = merged.items;
          setActivities(merged.items);
        }
        setRunning(res.running);
        setPollError("");
      } catch (e) {
        if (!stopped && !isStale(sid)) {
          setPollError(apiErrorToField(e, [], swt("c2.chatLoadError")).message);
        }
      } finally {
        inFlight = false;
      }
    };
    void tick();
    const timer = setInterval(() => {
      void tick();
    }, CHAT_POLL_MS);
    return () => {
      stopped = true;
      clearInterval(timer);
    };
  }, [conv, swt, isStale, session.id]);

  const startChat = async () => {
    const sid = session.id;
    if (starting) return;
    setStarting(true);
    setConvError("");
    try {
      const payload = c2ConversationCreatePayload(session);
      const created = await api.createConversation(
        payload.agent_key,
        payload.title,
        null,
        undefined,
        payload.c2_session_id,
      );
      if (isStale(sid)) return;
      setConv(created as C2ChatConversationRef);
      setLoaded(true);
      onLog?.("chat_start", { session_id: session.id, conversation_id: (created as Conversation).id });
    } catch (e) {
      if (isStale(sid)) return;
      setConvError(apiErrorToField(e, ["c2_session_id"], swt("c2.chatStartError")).message);
    } finally {
      if (!isStale(sid)) setStarting(false);
    }
  };

  const send = async () => {
    if (!conv || !live || !c2ChatCanSend(text) || sending) return;
    const sid = session.id;
    const cid = conv.id;
    setSending(true);
    setError("");
    try {
      if (c2ShouldResumeBeforeSend(session)) {
        const res = await api.c2.resumeAgent(session.id);
        if (isStale(sid)) return;
        onAgentStopped(session.id, !!res.agent_stopped);
        onLog?.("agent_resume", { session_id: session.id, reason: "new_agent_turn" });
      }
      await api.sendConversationMessage(cid, text.trim());
      if (isStale(sid)) return;
      setText("");
      onLog?.("chat_send", { session_id: session.id, conversation_id: conv.id });
    } catch (e) {
      if (isStale(sid)) return;
      const msg = apiErrorToField(e, [], swt("c2.chatSendError")).message;
      setError(msg);
      toast.error(`${swt("c2.chatSendError")} ${msg}`);
    } finally {
      if (!isStale(sid)) setSending(false);
    }
  };

  const stopTurn = async () => {
    if (!conv || stoppingTurn) return;
    const sid = session.id;
    const cid = conv.id;
    setStoppingTurn(true);
    setError("");
    try {
      await api.stopConversation(cid);
      if (isStale(sid)) return;
      toast.message(swt("c2.chatTurnStoppedToast"));
      onLog?.("chat_stop_turn", { session_id: session.id, conversation_id: conv.id });
    } catch (e) {
      if (isStale(sid)) return;
      setError(apiErrorToField(e, [], swt("c2.chatStopError")).message);
    } finally {
      if (!isStale(sid)) setStoppingTurn(false);
    }
  };

  const toggleAgentStop = async () => {
    if (agentBusy) return;
    const sid = session.id;
    setAgentBusy(true);
    setError("");
    const wasStopped = !!session.agent_stopped;
    try {
      const res = wasStopped ? await api.c2.resumeAgent(session.id) : await api.c2.stopAgent(session.id);
      if (isStale(sid)) return;
      onAgentStopped(session.id, !!res.agent_stopped);
      onLog?.(wasStopped ? "agent_resume" : "agent_stop", { session_id: session.id });
      toast.success(
        wasStopped ? swt("c2.agentResumedToast", { id: session.id }) : swt("c2.agentStoppedToast", { id: session.id }),
      );
    } catch (e) {
      if (isStale(sid)) return;
      const msg = apiErrorToField(e, ["agent", "session"], swt("c2.agentActionError")).message;
      setError(`${swt("c2.agentActionError")} ${msg}`);
    } finally {
      if (!isStale(sid)) setAgentBusy(false);
    }
  };

  const caveatKeys = [
    "c2.chatCaveatUnTrusted",
    "c2.chatCaveatConcurrency",
    "c2.chatCaveatStop",
  ] as const;

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-2 overflow-hidden p-2" data-testid="c2-chat-pane">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge variant="outline" className="font-mono">
          {swt("c2.chatBound", { id: session.id, task: session.task_id })}
        </Badge>
        <Badge variant={running ? "default" : "secondary"}>{running ? swt("c2.liveBadge") : swt("c2.chatTitle")}</Badge>
        {session.agent_stopped ? <Badge variant="destructive">{swt("c2.agentStoppedBadge")}</Badge> : null}
        {!live ? <Badge variant="secondary">{swt("c2.closedBadge")}</Badge> : null}
      </div>
      <p className="text-[11px] text-muted-foreground">{swt("c2.chatInto")}</p>
      <div className="rounded-md bg-muted/50 px-2 py-1.5 text-[10px] text-muted-foreground" data-testid="c2-chat-caveats">
        <ul className="list-disc space-y-0.5 pl-4">
          {caveatKeys.map((key) => (
            <li key={key}>{swt(key)}</li>
          ))}
        </ul>
      </div>

      {!c2Enabled ? <p className="text-[11px] text-muted-foreground">{swt("c2.sessionDisabled")}</p> : null}
      {!live ? (
        <p
          className="rounded-md bg-muted/60 px-2 py-1 text-[11px] text-muted-foreground"
          data-testid="c2-chat-closed-note"
        >
          {swt("c2.chatClosedNote")}
        </p>
      ) : null}
      {convError ? (
        <Alert variant="destructive" className="py-1.5" data-testid="c2-chat-error">
          <AlertDescription className="text-xs">{convError}</AlertDescription>
        </Alert>
      ) : null}
      {error || pollError ? (
        <Alert variant="destructive" className="py-1.5" data-testid="c2-chat-error">
          <AlertDescription className="text-xs">{error || pollError}</AlertDescription>
        </Alert>
      ) : null}

      <div className="flex flex-wrap items-center gap-1.5">
        <Button
          size="sm"
          variant="outline"
          onClick={() => void toggleAgentStop()}
          disabled={agentBusy || !live}
          data-testid={session.agent_stopped ? "c2-chat-resume-agent" : "c2-chat-stop-agent"}
        >
          <CircleStopIcon className="size-3.5" />
          {session.agent_stopped ? swt("c2.resumeAgent") : swt("c2.stopAgent")}
        </Button>
        <Button
          size="sm"
          variant={pausedHint ? "secondary" : "outline"}
          aria-pressed={pausedHint}
          onClick={onTogglePause}
          disabled={!c2Enabled || !live}
          data-testid="c2-pause-hint"
        >
          <PauseIcon className="size-3.5" />
          {pausedHint ? swt("c2.unpause") : swt("c2.pause")}
        </Button>
        <Button size="sm" variant="outline" onClick={onTakeOver} disabled={!live} data-testid="c2-takeover">
          <HandIcon className="size-3.5" />
          {swt("c2.takeOver")}
        </Button>
        <Button
          size="sm"
          variant="destructive"
          onClick={() => onKillRequest(session)}
          disabled={!live}
          data-testid="c2-rail-kill"
        >
          <PowerOffIcon className="size-3.5" />
          {swt("c2.killSession")}
        </Button>
      </div>

      {loadingConversation || !loaded ? (
        <p className="text-xs text-muted-foreground" data-testid="c2-chat-loading">
          {swt("c2.chatLoading")}
        </p>
      ) : loadError ? (
        <div className="flex flex-col gap-2 rounded-md border border-destructive/40 p-3 text-xs">
          <Alert variant="destructive" className="border-0 p-0" data-testid="c2-chat-error">
            <AlertDescription className="text-xs">{loadError || swt("c2.chatLoadError")}</AlertDescription>
          </Alert>
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() => setLoadSeq((n) => n + 1)}
              data-testid="c2-chat-retry"
            >
              {swt("c2.chatRetry")}
            </Button>
          </div>
        </div>
      ) : !conv ? (
        <div className="flex flex-col gap-2 rounded-md border border-dashed p-3 text-xs text-muted-foreground">
          <p>{swt("c2.chatEmpty")}</p>
          <Button
            size="sm"
            variant="outline"
            onClick={startChat}
            disabled={starting || !c2Enabled || !live}
            data-testid="c2-chat-start"
          >
            {starting ? swt("c2.chatStarting") : swt("c2.chatStart")}
          </Button>
        </div>
      ) : (
        <>
          <div className="flex items-center justify-between gap-2">
            <span className="min-w-0 truncate text-[11px] font-medium" data-testid="c2-chat-conv-title">
              {conv.title || c2ConversationTitle(session)}
            </span>
            <span className="text-[10px] text-muted-foreground">
              {swt("c2.chatReuseNote")}
            </span>
          </div>
          <div
            className="min-h-0 flex-1 overflow-y-auto rounded-md border bg-background/40 p-1.5"
            data-testid="c2-chat-transcript"
          >
            {activities.length === 0 ? (
              <p className="p-2 text-xs text-muted-foreground">{swt("c2.chatEmpty")}</p>
            ) : (
              <Transcript
                activity={activities}
                chat
                live={running}
                conversationId={conv.id}
                fetchDetail={(seq: number) => api.conversationMsgDetail(conv.id, seq)}
              />
            )}
          </div>
          {session.agent_stopped ? (
            <p className="rounded-md bg-amber-100/60 px-2 py-1 text-[11px] text-amber-800 dark:bg-amber-950/40 dark:text-amber-200" data-testid="c2-chat-stopped-note">
              {swt("c2.chatStoppedNote")}
            </p>
          ) : null}
          <textarea
            className="min-h-14 w-full shrink-0 rounded-md border bg-background px-2 py-1.5 text-xs disabled:opacity-60"
            value={text}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (!shouldSubmitOnKey(e, sendMode)) return;
              e.preventDefault?.();
              void send();
            }}
            placeholder={swt("c2.chatPlaceholder")}
            data-testid="c2-chat-input"
            disabled={!live}
          />
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              onClick={() => void send()}
              disabled={!live || sending || !c2ChatCanSend(text)}
              data-testid="c2-chat-send"
            >
              {sending ? swt("c2.chatSending") : swt("c2.chatSend")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => void stopTurn()}
              disabled={stoppingTurn || !running}
              data-testid="c2-chat-stop-turn"
            >
              {swt("c2.chatStopTurn")}
            </Button>
          </div>
        </>
      )}
    </div>
  );
}
