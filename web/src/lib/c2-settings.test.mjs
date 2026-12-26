import assert from "node:assert/strict";
import test from "node:test";
import {
  apiErrorToField,
  draftFromGlobalSettings,
  parseC2GlobalDraft,
  parseC2MaxSessions,
  tokenErrorHint,
  validateC2TargetHost,
} from "./c2-settings.ts";

const validSettings = {
  enabled: false,
  listen_port: 9001,
  target_host: "127.0.0.1",
  target_port: 9001,
  global_max_sessions: 512,
  idle_timeout_seconds: 10800,
};

test("valid global drafts parse into typed settings", () => {
  const draft = draftFromGlobalSettings(validSettings);
  assert.deepEqual(parseC2GlobalDraft(draft), { ok: true, errors: {}, value: validSettings });
  const renamed = parseC2GlobalDraft({ ...draft, target_host: "  shell.example.com " });
  assert.equal(renamed.ok, true);
  assert.equal(renamed.value.target_host, "shell.example.com");
});

test("invalid global fields carry field-level error keys", () => {
  const base = draftFromGlobalSettings(validSettings);
  const portRange = parseC2GlobalDraft({ ...base, listen_port: "70000", target_port: "0" });
  assert.equal(portRange.errors.listen_port, "c2.errListenPortRange");
  assert.equal(portRange.errors.target_port, "c2.errTargetPortRange");
  assert.equal(parseC2GlobalDraft({ ...base, listen_port: "8787" }).errors.listen_port, "c2.errListenPortReserved");
  assert.equal(parseC2GlobalDraft({ ...base, listen_port: "8788" }).errors.listen_port, "c2.errListenPortReserved");
  assert.equal(parseC2GlobalDraft({ ...base, listen_port: "abc" }).errors.listen_port, "c2.invalidNumber");
  assert.equal(parseC2GlobalDraft({ ...base, global_max_sessions: "0" }).errors.global_max_sessions, "c2.errGlobalMaxRange");
  assert.equal(parseC2GlobalDraft({ ...base, global_max_sessions: "4097" }).errors.global_max_sessions, "c2.errGlobalMaxRange");
  assert.equal(parseC2GlobalDraft({ ...base, idle_timeout_seconds: "59" }).errors.idle_timeout_seconds, "c2.errIdleTimeoutRange");
  assert.equal(parseC2GlobalDraft({ ...base, idle_timeout_seconds: "604801" }).errors.idle_timeout_seconds, "c2.errIdleTimeoutRange");
  assert.equal(parseC2GlobalDraft({ ...base, target_host: "" }).errors.target_host, "c2.errTargetHostInvalid");
});

test("target host validation mirrors the backend hostname/IP rules", () => {
  for (const host of ["127.0.0.1", "10.0.0.5", "shell.example.com", "localhost", "my-host-1.internal", "::1", "fe80::1", "::ffff:127.0.0.1"]) {
    assert.equal(validateC2TargetHost(host), true, host);
  }
  for (const host of ["", " ", "http://example.com", "example.com/path", "a b", "999.999.999.999", "1.2.3.4.5", "-bad.example", "bad-.example", "bad_host", "01.2.3.4", "a".repeat(64) + ".com"]) {
    assert.equal(validateC2TargetHost(host), false, host);
  }
});

test("per-task max_sessions parses within 1..16", () => {
  assert.deepEqual(parseC2MaxSessions("4"), { ok: true, value: 4 });
  assert.deepEqual(parseC2MaxSessions(16), { ok: true, value: 16 });
  assert.equal(parseC2MaxSessions("0").error, "c2.errMaxSessionsRange");
  assert.equal(parseC2MaxSessions("17").error, "c2.errMaxSessionsRange");
  assert.equal(parseC2MaxSessions("1.5").error, "c2.invalidNumber");
});

test("backend field errors map onto known form fields", () => {
  const err = Object.assign(new Error("port 9001 is already in use by nginx"), { field: "listen_port", status: 409 });
  assert.deepEqual(apiErrorToField(err, ["listen_port", "target_host"]), {
    field: "listen_port",
    message: "port 9001 is already in use by nginx",
    status: 409,
  });
  assert.deepEqual(apiErrorToField(Object.assign(new Error("bad"), { field: "other", status: 400 }), ["listen_port"]), {
    field: null,
    message: "bad",
    status: 400,
  });
  assert.deepEqual(apiErrorToField(new Error(""), ["listen_port"]), { field: null, message: "request failed", status: null });
  assert.deepEqual(apiErrorToField(new Error(""), ["listen_port"], "localized fallback"), {
    field: null,
    message: "localized fallback",
    status: null,
  });
  assert.equal(tokenErrorHint(503, "token"), "c2.tokenMasterKeyHint");
  assert.equal(tokenErrorHint(409, "token"), "c2.tokenRevokedHint");
  assert.equal(tokenErrorHint(500, null), null);
});
