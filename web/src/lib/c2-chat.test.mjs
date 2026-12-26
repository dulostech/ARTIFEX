import assert from "node:assert/strict";
import test from "node:test";
import {
  c2ChatCanSend,
  c2ConversationCreatePayload,
  c2ConversationTitle,
  c2ShouldResumeBeforeSend,
  findC2SessionConversation,
  mergeC2ChatActivities,
} from "./c2-chat.ts";

test("findC2SessionConversation picks the newest conversation bound to the session", () => {
  const list = [
    { id: 3, c2_session_id: null },
    { id: 8, c2_session_id: 7 },
    { id: 12, c2_session_id: 7 },
    { id: 20, c2_session_id: 9 },
  ];
  assert.equal(findC2SessionConversation(list, 7).id, 12);
  assert.equal(findC2SessionConversation(list, 9).id, 20);
  assert.equal(findC2SessionConversation(list, 5), null);
  assert.equal(findC2SessionConversation([], 7), null);
});

test("conversation create payload binds the session and uses the built-in pentest agent", () => {
  const session = { id: 7, task_id: 5 };
  assert.equal(c2ConversationTitle(session), "C2 session #7 · task #5");
  assert.equal(
    JSON.stringify(c2ConversationCreatePayload(session)),
    JSON.stringify({ agent_key: "pentest", title: "C2 session #7 · task #5", c2_session_id: 7 }),
  );
});

test("a stopped session resumes before the next agent turn", () => {
  assert.equal(c2ShouldResumeBeforeSend({ agent_stopped: true }), true);
  assert.equal(c2ShouldResumeBeforeSend({ agent_stopped: false }), false);
});

test("mergeC2ChatActivities dedupes by seq and advances the cursor monotonically", () => {
  const first = mergeC2ChatActivities([], [{ seq: 2, summary: "b" }], 0, 2);
  assert.deepEqual(first.items.map((i) => i.seq), [2]);
  assert.equal(first.cursor, 2);
  const second = mergeC2ChatActivities(
    first.items,
    [
      { seq: 2, summary: "b-updated" },
      { seq: 3, summary: "c" },
      { seq: 1, summary: "a" },
    ],
    2,
    3,
  );
  assert.deepEqual(second.items.map((i) => i.seq), [1, 2, 3]);
  assert.equal(second.items.find((i) => i.seq === 2).summary, "b-updated");
  assert.equal(second.cursor, 3);
  // A stale cursor never moves backwards.
  const stale = mergeC2ChatActivities(second.items, [], 3, 1);
  assert.equal(stale.cursor, 3);
});

test("chat send gating rejects whitespace-only input", () => {
  assert.equal(c2ChatCanSend("  hello  "), true);
  assert.equal(c2ChatCanSend("   "), false);
});
