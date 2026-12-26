import assert from "node:assert/strict";
import test from "node:test";
import {
  C2_MAX_TERMINAL_INPUT_BYTES,
  C2_TERMINAL_INPUT_CHUNK_BYTES,
  C2_WS_FRAME_LIMIT_BYTES,
  C2TerminalSession,
  base64ToBytes,
  bytesToBase64,
  c2TerminalWsUrl,
  sanitizeTerminalPreview,
} from "./c2-terminal.ts";

function memorySocket() {
  return {
    sent: [],
    closed: false,
    handlers: {},
    send(data) {
      this.sent.push(data);
    },
    close() {
      this.closed = true;
    },
    setHandlers(handlers) {
      this.handlers = handlers;
    },
  };
}

function memorySink() {
  return {
    output: [],
    agent: [],
    writeOutput(bytes) {
      this.output.push(bytes);
    },
    writeAgentInput(bytes, meta) {
      this.agent.push({ bytes, meta });
    },
  };
}

function makeSession(overrides = {}) {
  const socket = memorySocket();
  const sink = memorySink();
  const statuses = [];
  const agentEvents = [];
  const errors = [];
  const session = new C2TerminalSession({
    sessionId: 12,
    taskId: 3,
    url: "ws://example.test/api/c2/sessions/12/terminal",
    socketFactory: () => socket,
    sink,
    events: {
      onStatus: (status, detail) => statuses.push({ status, detail }),
      onAgentInput: (evt) => agentEvents.push(evt),
      onError: (msg) => errors.push(msg),
    },
    ...overrides,
  });
  return { session, socket, sink, statuses, agentEvents, errors };
}

const enc = (s) => bytesToBase64(new TextEncoder().encode(s));
const text = (bytes) => new TextDecoder().decode(bytes);

test("base64 helpers preserve arbitrary binary bytes", () => {
  const bytes = new Uint8Array(256);
  for (let i = 0; i < 256; i++) bytes[i] = i;
  const round = base64ToBytes(bytesToBase64(bytes));
  assert.deepEqual(Array.from(round), Array.from(bytes));
  assert.throws(() => base64ToBytes("!!!not-base64"));
});

test("terminal WebSocket URL uses wss for https and ws for http with token fallback", () => {
  const secure = new URL(c2TerminalWsUrl(42, { origin: "https://artifex.example", token: "jwt-token" }));
  assert.equal(secure.protocol, "wss:");
  assert.equal(secure.pathname, "/api/c2/sessions/42/terminal");
  assert.equal(secure.searchParams.get("token"), "jwt-token");
  const dev = new URL(c2TerminalWsUrl(7, { origin: "http://localhost:3000" }));
  assert.equal(dev.protocol, "ws:");
  assert.equal(dev.host, "localhost:3000");
  const base = new URL(c2TerminalWsUrl(9, { origin: "http://localhost:3000", base: "ws://127.0.0.1:8787" }));
  assert.equal(base.href, "ws://127.0.0.1:8787/api/c2/sessions/9/terminal");
  const pathBase = new URL(c2TerminalWsUrl(9, { origin: "http://x", base: "wss://host/prefix/" }));
  assert.equal(pathBase.pathname, "/prefix/api/c2/sessions/9/terminal");
});

test("terminal frames flow into the sink with ready/output/status handling", () => {
  const { session, socket, sink, statuses, errors } = makeSession();
  session.connect();
  assert.equal(statuses.at(-1).status, "connecting");
  assert.ok(socket.handlers.onMessage);
  socket.handlers.onMessage(JSON.stringify({ type: "ready", session_id: 12, task_id: 3, status: "active" }));
  assert.equal(session.getStatus(), "live");
  socket.handlers.onMessage(JSON.stringify({ type: "output", data: enc("hello\n") }));
  socket.handlers.onMessage(JSON.stringify({ type: "pong" }));
  assert.equal(text(sink.output[0]), "hello\n");
  assert.equal(sock_sent(socket), 0);
  socket.handlers.onMessage(JSON.stringify({ type: "error", error: "boom" }));
  assert.deepEqual(errors.at(-1), { code: "server_error", detail: "boom" });
  socket.handlers.onMessage(JSON.stringify({ type: "status", status: "closed", close_reason: "remote_eof" }));
  assert.equal(session.getStatus(), "closed");
  assert.equal(session.getCloseDetail(), "remote_eof");
  assert.equal(socket.closed, true);
  assert.equal(sock_sent(socket), 0);
});

function sock_sent(socket) {
  return socket.sent.length;
}

test("agent terminal_input is display-only: rendered locally, never re-sent as input", () => {
  const { session, socket, sink, agentEvents } = makeSession();
  session.connect();
  socket.handlers.onMessage(JSON.stringify({ type: "ready", session_id: 12, status: "active" }));
  socket.handlers.onMessage(
    JSON.stringify({
      type: "terminal_input",
      source: "agent",
      session_id: 12,
      task_id: 3,
      data: enc("\u001b[32mid\u001b[0m\n"),
    }),
  );
  assert.equal(sock_sent(socket), 0, "display event must not be echoed back to the socket");
  assert.equal(sink.output.length, 0);
  assert.equal(sink.agent.length, 1);
  assert.equal(text(sink.agent[0].bytes), "\u001b[32mid\u001b[0m\n");
  assert.equal(sink.agent[0].meta.sessionId, 12);
  assert.equal(sink.agent[0].meta.taskId, 3);
  assert.equal(sink.agent[0].meta.preview, "id");
  assert.equal(agentEvents.length, 1);
  assert.equal(agentEvents[0].preview, "id");
  assert.equal(agentEvents[0].bytes, 12);
});

test("user input sends base64 input frames; closed sessions reject input", () => {
  const { session, socket } = makeSession();
  session.connect();
  socket.handlers.onMessage(JSON.stringify({ type: "ready", session_id: 12, status: "active" }));
  assert.equal(session.sendInput(new TextEncoder().encode("ls -la\n")), true);
  assert.equal(socket.sent.length, 1);
  const frame = JSON.parse(socket.sent[0]);
  assert.equal(frame.type, "input");
  assert.equal(text(base64ToBytes(frame.data)), "ls -la\n");
  assert.equal(session.sendInput(new Uint8Array()), true);
  assert.equal(socket.sent.length, 1);
  socket.handlers.onMessage(JSON.stringify({ type: "status", status: "closed", close_reason: "operator_closed" }));
  assert.equal(session.sendInput(new TextEncoder().encode("still there\n")), false);
  assert.equal(socket.sent.length, 1);
});

test("oversized input and malformed payloads surface error codes without corrupting state", () => {
  const { session, socket, sink, errors } = makeSession({ maxInputBytes: 8 });
  session.connect();
  socket.handlers.onMessage(JSON.stringify({ type: "ready", session_id: 12, status: "active" }));
  assert.equal(session.sendInput(new Uint8Array(9)), false);
  assert.deepEqual(errors.at(-1), { code: "input_too_large", detail: "8" });
  socket.handlers.onMessage("{not json");
  assert.deepEqual(errors.at(-1), { code: "invalid_message" });
  socket.handlers.onMessage(JSON.stringify({ type: "output", data: "***" }));
  assert.deepEqual(errors.at(-1), { code: "invalid_base64" });
  socket.handlers.onMessage(JSON.stringify({ type: "output", data: 42 }));
  assert.deepEqual(errors.at(-1), { code: "invalid_payload" });
  assert.equal(sink.output.length, 0);
});

test("messages for another session id are ignored to prevent cross-session leakage", () => {
  const { session, socket, sink, agentEvents } = makeSession();
  session.connect();
  socket.handlers.onMessage(JSON.stringify({ type: "ready", session_id: 99, status: "active" }));
  assert.equal(session.getStatus(), "connecting");
  socket.handlers.onMessage(JSON.stringify({ type: "output", session_id: 99, data: enc("other") }));
  socket.handlers.onMessage(JSON.stringify({ type: "terminal_input", source: "agent", session_id: 99, data: enc("x") }));
  socket.handlers.onMessage(JSON.stringify({ type: "output", session_id: 12, data: enc("mine") }));
  assert.equal(sink.output.length, 1);
  assert.equal(text(sink.output[0]), "mine");
  assert.equal(sink.agent.length, 0);
  assert.equal(agentEvents.length, 0);
});

test("socket close marks error status without a hard-coded English detail and disconnect suppresses it", () => {
  const { session, socket, statuses } = makeSession();
  session.connect();
  socket.handlers.onClose({ code: 1006, reason: "network" });
  assert.equal(statuses.at(-1).status, "error");
  assert.equal(statuses.at(-1).detail, "network");
  const bare = makeSession();
  bare.session.connect();
  bare.socket.handlers.onClose({ code: 1006, reason: "" });
  assert.equal(bare.statuses.at(-1).detail, "");
  const second = makeSession();
  second.session.connect();
  second.session.disconnect();
  second.socket.handlers.onClose({ code: 1000, reason: "" });
  assert.equal(second.statuses.at(-1).status, "connecting");
});

test("websocket factory failure and socket errors use error codes", () => {
  const sink = memorySink();
  const errors = [];
  const statuses = [];
  const session = new C2TerminalSession({
    sessionId: 1,
    url: "ws://example.test/api/c2/sessions/1/terminal",
    socketFactory: () => {
      throw new Error("no socket");
    },
    sink,
    events: {
      onStatus: (status) => statuses.push(status),
      onError: (error) => errors.push(error),
    },
  });
  session.connect();
  assert.deepEqual(errors.at(-1), { code: "websocket_unavailable" });
  assert.equal(statuses.at(-1), "error");

  const second = makeSession();
  second.session.connect();
  second.socket.handlers.onError();
  assert.deepEqual(second.errors.at(-1), { code: "socket_error" });
});

test("64 KiB input round-trips through multiple frames whose JSON byte length stays under the 64 KiB server limit", () => {
  const { session, socket, errors } = makeSession();
  session.connect();
  socket.handlers.onMessage(JSON.stringify({ type: "ready", session_id: 12, status: "active" }));
  const raw = new Uint8Array(C2_MAX_TERMINAL_INPUT_BYTES);
  for (let i = 0; i < raw.length; i++) raw[i] = i % 251;
  assert.equal(session.sendInput(raw), true);
  assert.equal(errors.length, 0);
  assert.ok(socket.sent.length > 1, "64 KiB input must be split across multiple frames");
  assert.equal(socket.sent.length, Math.ceil(raw.length / C2_TERMINAL_INPUT_CHUNK_BYTES));
  const decoded = [];
  for (const frame of socket.sent) {
    const byteLength = Buffer.byteLength(frame, "utf8");
    assert.ok(
      byteLength <= C2_WS_FRAME_LIMIT_BYTES,
      `frame ${byteLength} bytes exceeds ${C2_WS_FRAME_LIMIT_BYTES}`,
    );
    const parsed = JSON.parse(frame);
    assert.equal(parsed.type, "input");
    const bytes = base64ToBytes(parsed.data);
    assert.ok(bytes.length <= C2_TERMINAL_INPUT_CHUNK_BYTES);
    decoded.push(...bytes);
  }
  assert.equal(decoded.length, raw.length);
  assert.deepEqual(Uint8Array.from(decoded), raw);
  // The largest raw chunk allowed per frame must also fit in a single JSON frame.
  const maxChunk = bytesToBase64(new Uint8Array(C2_TERMINAL_INPUT_CHUNK_BYTES));
  const worstFrame = JSON.stringify({ type: "input", data: maxChunk });
  assert.ok(Buffer.byteLength(worstFrame, "utf8") <= C2_WS_FRAME_LIMIT_BYTES);
  // Inputs above the per-call limit are rejected and reported with the actual limit.
  assert.equal(session.sendInput(new Uint8Array(C2_MAX_TERMINAL_INPUT_BYTES + 1)), false);
  assert.deepEqual(errors.at(-1), { code: "input_too_large", detail: String(C2_MAX_TERMINAL_INPUT_BYTES) });
});

test("terminal preview strips ANSI, control characters, and truncates", () => {
  const bytes = new Uint8Array([0x1b, 0x5b, 0x33, 0x31, 0x6d, 0x77, 0x68, 0x6f, 0x1b, 0x5b, 0x30, 0x6d, 0x00, 0x0a, 0x61, 0x6d, 0x20, 0x69]);
  assert.equal(sanitizeTerminalPreview(bytes), "who am i");
  const long = new TextEncoder().encode("a".repeat(200));
  assert.equal(sanitizeTerminalPreview(long, 10).length, 11);
  assert.equal(sanitizeTerminalPreview(long, 10).endsWith("…"), true);
});
