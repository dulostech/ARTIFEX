// Pure helpers for the C2 operator chat / watch-mode pane. The pane reuses the
// existing conversation + chat-agent runtime (no separate C2 chat-job backend):
// it binds one conversation to the selected session via c2_session_id, polls
// the existing conversation message endpoint, and clears the control-plane
// agent-stop flag before sending a new turn.

import type { Activity } from "./types";

export interface C2ChatConversationRef {
  id: number;
  title?: string;
  c2_session_id?: number | null;
  c2_task_id?: number | null;
}

/** Find the conversation bound to a session (newest binding wins). */
export function findC2SessionConversation<T extends C2ChatConversationRef>(
  conversations: T[],
  sessionId: number,
): T | null {
  let best: T | null = null;
  for (const c of conversations) {
    if (c.c2_session_id !== sessionId) continue;
    if (!best || c.id > best.id) best = c;
  }
  return best;
}

/** Conversation title for a session-bound watch-mode thread. */
export function c2ConversationTitle(session: { id: number; task_id: number }): string {
  return `C2 session #${session.id} · task #${session.task_id}`;
}

/** Fields posted to POST /api/conversations for a session-bound chat. */
export function c2ConversationCreatePayload(
  session: { id: number; task_id: number },
  agentKey = "pentest",
): {
  agent_key: string;
  title: string;
  c2_session_id: number;
  participants?: string[];
} {
  return {
    agent_key: agentKey,
    title: c2ConversationTitle(session),
    c2_session_id: session.id,
  };
}

/** A stopped session's stop flag is cleared before the next agent turn. */
export function c2ShouldResumeBeforeSend(session: { agent_stopped: boolean }): boolean {
  return !!session.agent_stopped;
}

/** Merge incremental poll results by seq, keeping ascending unique activities. */
export function mergeC2ChatActivities(
  current: Activity[],
  incoming: Activity[],
  currentCursor: number,
  incomingCursor: number,
): { items: Activity[]; cursor: number } {
  const bySeq = new Map<number, Activity>();
  for (const item of current) bySeq.set(item.seq, item);
  for (const item of incoming) bySeq.set(item.seq, item);
  const items = [...bySeq.values()].sort((a, b) => a.seq - b.seq);
  return { items, cursor: Math.max(currentCursor, incomingCursor) };
}

/** True when the chat input can be submitted (non-empty after trim). */
export function c2ChatCanSend(text: string): boolean {
  return text.trim().length > 0;
}
