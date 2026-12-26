import assert from "node:assert/strict";
import test from "node:test";
import {
  C2_PHONE_PEEK_HEIGHT,
  addOpenTab,
  buildUiActivityEntry,
  c2Tier,
  clampRailWidth,
  formatBytes,
  guardStorageGet,
  nextActiveAfterClose,
  nextPhoneSnap,
  parseRailPrefs,
  parseSessionTabId,
  parseStoredTabs,
  parseTabId,
  phoneSnapHeight,
  railWidthForTier,
  readTabFromSearch,
  redactTokensInText,
  removeOpenTab,
  sanitizeActivityMeta,
  serializeRailPrefs,
  serializeStoredTabs,
  sessionTabId,
  sessionTabState,
  withTabParam,
} from "./c2-tabs.ts";

test("stored tab state round-trips and sanitizes untrusted browser storage", () => {
  assert.deepEqual(parseStoredTabs(serializeStoredTabs([4, 9, 4])), [4, 9]);
  assert.deepEqual(parseStoredTabs(null), []);
  assert.deepEqual(parseStoredTabs("not json"), []);
  assert.deepEqual(parseStoredTabs(JSON.stringify({ version: 2, sessionIds: [1] })), []);
  assert.deepEqual(parseStoredTabs(JSON.stringify({ version: 1, sessionIds: "x" })), []);
  assert.deepEqual(parseStoredTabs(JSON.stringify({ version: 1, sessionIds: [0, -1, 2.5, "3", 7, 7, null] })), [7]);
});

test("open tab set dedupes and keeps every opened tab without silent eviction", () => {
  let ids = [];
  for (let i = 1; i <= 15; i++) ids = addOpenTab(ids, i);
  assert.equal(ids.length, 15);
  assert.equal(ids[0], 1);
  assert.equal(ids.at(-1), 15);
  const round = parseStoredTabs(serializeStoredTabs(ids));
  assert.deepEqual(round, ids);
  assert.deepEqual(addOpenTab([5, 6], 5), [5, 6]);
  assert.deepEqual(addOpenTab([5, 6], -2), [5, 6]);
  assert.deepEqual(removeOpenTab([5, 6, 7], 6), [5, 7]);
});

test("guarded storage reads return null instead of throwing on blocked localStorage", () => {
  const previous = globalThis.window;
  try {
    delete globalThis.window;
    assert.equal(guardStorageGet("artifex.c2.tabs.v1"), null);
    globalThis.window = {
      localStorage: {
        getItem() {
          throw new Error("storage blocked");
        },
      },
    };
    assert.equal(guardStorageGet("artifex.c2.tabs.v1"), null);
    globalThis.window = {
      localStorage: {
        getItem: (key) => (key === "artifex.c2.tabs.v1" ? "stored" : null),
      },
    };
    assert.equal(guardStorageGet("artifex.c2.tabs.v1"), "stored");
  } finally {
    if (previous === undefined) delete globalThis.window;
    else globalThis.window = previous;
  }
});

test("URL tab query is deterministic and preserves unrelated query params", () => {
  assert.equal(readTabFromSearch(""), "sessions");
  assert.equal(readTabFromSearch("?tab=settings"), "settings");
  assert.equal(readTabFromSearch("?tab=session:42"), "session:42");
  assert.equal(readTabFromSearch("?tab=bogus"), "sessions");
  assert.equal(readTabFromSearch("?tab=session:0"), "sessions");
  assert.equal(parseTabId("session:12"), "session:12");
  assert.equal(parseTabId("session:12x"), null);
  assert.equal(parseSessionTabId(sessionTabId(77)), 77);
  assert.equal(parseSessionTabId("settings"), null);
  const next = withTabParam("?finding=9&tab=sessions", "session:42");
  const params = new URLSearchParams(next.slice(1));
  assert.equal(params.get("tab"), "session:42");
  assert.equal(params.get("finding"), "9");
});

test("closing the active session tab selects a neighbour; closing background keeps active", () => {
  assert.equal(nextActiveAfterClose([3, 5, 8], "session:5", "session:5"), "session:8");
  assert.equal(nextActiveAfterClose([3, 5, 8], "session:8", "session:8"), "session:5");
  assert.equal(nextActiveAfterClose([3], "session:3", "session:3"), "sessions");
  assert.equal(nextActiveAfterClose([3, 5], "session:3", "session:5"), "session:3");
  assert.equal(nextActiveAfterClose([3, 5], "settings", "session:5"), "settings");
});

test("session tab state derives live, closed, and deleted badges", () => {
  const live = { live: true, status: "active" };
  const closed = { live: false, status: "closed" };
  assert.equal(sessionTabState(live, "found"), "live");
  assert.equal(sessionTabState(closed, "found"), "closed");
  assert.equal(sessionTabState({ live: true, status: "closed" }, "found"), "closed");
  assert.equal(sessionTabState(null, "missing"), "deleted");
  assert.equal(sessionTabState(null, "error"), "error");
  assert.equal(sessionTabState(undefined, null), "error");
});

test("responsive tiers follow the <600 / 600-1023 / >=1024 contract", () => {
  assert.equal(c2Tier(390), "phone");
  assert.equal(c2Tier(599), "phone");
  assert.equal(c2Tier(600), "foldable");
  assert.equal(c2Tier(700), "foldable");
  assert.equal(c2Tier(1023), "foldable");
  assert.equal(c2Tier(1024), "desktop");
  assert.equal(c2Tier(1440), "desktop");
});

test("rail width is capped at half the viewport and keeps the canvas usable", () => {
  assert.equal(clampRailWidth(1440, 320), 320);
  assert.equal(clampRailWidth(1440, 5000), 720);
  assert.equal(clampRailWidth(1024, 5000), 512);
  assert.equal(clampRailWidth(700, 999), 280);
  assert.equal(clampRailWidth(700, 100), 260);
  assert.equal(railWidthForTier("phone", 390, { collapsed: false, width: 320 }), 0);
  assert.equal(railWidthForTier("foldable", 700, { collapsed: true, width: 320 }), 48);
  assert.equal(railWidthForTier("foldable", 700, { collapsed: false, width: 999 }), 315);
  assert.equal(railWidthForTier("desktop", 1440, { collapsed: false, width: 420 }), 420);
  assert.equal(railWidthForTier("desktop", 1440, { collapsed: true, width: 420 }), 48);
});

test("phone drawer snap heights and cycling are bounded", () => {
  assert.equal(phoneSnapHeight("peek", 844), C2_PHONE_PEEK_HEIGHT);
  assert.equal(phoneSnapHeight("half", 844), 380);
  assert.equal(phoneSnapHeight("full", 844), 717);
  assert.equal(nextPhoneSnap("peek"), "half");
  assert.equal(nextPhoneSnap("half"), "full");
  assert.equal(nextPhoneSnap("full"), "peek");
});

test("rail preferences validate fallback values and clamp stored widths", () => {
  const defaults = parseRailPrefs(null, "foldable", 700);
  assert.deepEqual(defaults, { collapsed: true, width: 320, phoneSnap: "peek" });
  const desktopDefault = parseRailPrefs(null, "desktop", 1440);
  assert.equal(desktopDefault.collapsed, false);
  const parsed = parseRailPrefs(
    JSON.stringify({ version: 1, collapsed: "yes", width: 9999, phoneSnap: "giant" }),
    "desktop",
    1440,
  );
  assert.deepEqual(parsed, { collapsed: false, width: 720, phoneSnap: "peek" });
  assert.deepEqual(parseRailPrefs("broken", "phone", 390).phoneSnap, "peek");
  const round = parseRailPrefs(serializeRailPrefs({ collapsed: true, width: 333.7, phoneSnap: "half" }), "desktop", 1440);
  assert.deepEqual(round, { collapsed: true, width: 334, phoneSnap: "half" });
});

test("activity log entries never carry task tokens or secret-named fields", () => {
  const token = "c2t_abcdefghijklmnopqrstuvwxyz0123456789";
  const clean = sanitizeActivityMeta({ action: "token_retrieve", token, nested: { token }, note: `used ${token} ok`, status: 200 });
  assert.equal("token" in clean, false);
  assert.equal(clean.note, "used c2t_*** ok");
  assert.equal(clean.status, 200);
  const entry = buildUiActivityEntry(1, 100, "token_retrieve", { token, task_id: 7, detail: `tok=${token}` });
  assert.equal(JSON.stringify(entry).includes(token), false);
  assert.equal(entry.detail.includes(token), false);
  assert.equal(redactTokensInText(`a ${token} b`), "a c2t_*** b");
});

test("byte formatting is stable for UI badges", () => {
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(1023), "1023 B");
  assert.equal(formatBytes(2048), "2.0 KB");
  assert.equal(formatBytes(3 * 1024 * 1024), "3.0 MB");
});
