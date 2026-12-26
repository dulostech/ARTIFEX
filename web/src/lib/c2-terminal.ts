// Full-duplex terminal WebSocket client state machine for one C2 session.
// Server frames are JSON text messages: ready, output, display-only
// terminal_input (agent writes), status, error, pong. This controller never
// re-sends terminal_input bytes as input; only explicit user input sends
// `{type:"input", data:<base64>}`.

export type C2TerminalStatus = "connecting" | "live" | "closed" | "unavailable" | "error";

export interface C2AgentInputEvent {
  sessionId: number;
  taskId: number | null;
  bytes: number;
  preview: string;
  at: number;
}

export interface C2TerminalAgentMeta {
  sessionId: number;
  taskId: number | null;
  preview: string;
}

export interface C2TerminalSink {
  writeOutput(bytes: Uint8Array): void;
  writeAgentInput(bytes: Uint8Array, meta: C2TerminalAgentMeta): void;
}

// Error codes let the terminal pane translate failures through the c2 i18n
// catalog instead of displaying hard-coded English strings.
export type C2TerminalErrorCode =
  | "websocket_unavailable"
  | "connection_closed"
  | "socket_error"
  | "input_too_large"
  | "send_failed"
  | "invalid_message"
  | "invalid_payload"
  | "invalid_base64"
  | "server_error";

export interface C2TerminalError {
  code: C2TerminalErrorCode;
  detail?: string;
}

export interface C2TerminalEvents {
  onStatus?: (status: C2TerminalStatus, detail?: string) => void;
  onAgentInput?: (event: C2AgentInputEvent) => void;
  onError?: (error: C2TerminalError) => void;
}

export interface C2TerminalSocketHandlers {
  onOpen?: () => void;
  onMessage?: (data: string) => void;
  onClose?: (info: { code?: number; reason?: string; wasClean?: boolean }) => void;
  onError?: () => void;
}

export interface C2TerminalSocket {
  send(data: string): void;
  close(): void;
  setHandlers(handlers: C2TerminalSocketHandlers): void;
}

export type C2TerminalSocketFactory = (url: string) => C2TerminalSocket;

export interface C2TerminalConnectOptions {
  sessionId: number;
  taskId?: number | null;
  url: string;
  socketFactory: C2TerminalSocketFactory;
  sink: C2TerminalSink;
  events?: C2TerminalEvents;
  maxInputBytes?: number;
}

// Server WebSocket read limit (SetReadLimit(65536)); every emitted JSON frame
// must stay at or below this byte length.
export const C2_WS_FRAME_LIMIT_BYTES = 64 * 1024;
// Raw bytes per emitted input frame: 32 KiB raw encodes to ~43.7 KiB JSON,
// safely below the 64 KiB server frame limit even after base64 expansion.
export const C2_TERMINAL_INPUT_CHUNK_BYTES = 32 * 1024;
export const C2_MAX_TERMINAL_INPUT_BYTES = 64 * 1024;

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    const slice = bytes.subarray(i, Math.min(i + chunk, bytes.length));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function base64ToBytes(input: string): Uint8Array {
  const binary = atob(input);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

// sanitizeTerminalPreview makes untrusted terminal input safe for a one-line
// React text preview: drops ANSI escapes and control characters, collapses
// whitespace, and truncates.
export function sanitizeTerminalPreview(bytes: Uint8Array, maxLen = 160): string {
  const raw = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  let text = "";
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code === 0x1b) {
      const next = raw.charCodeAt(i + 1);
      if (next === 0x5b) {
        // CSI sequence: ESC [ params final byte.
        i += 2;
        while (i < raw.length) {
          const c = raw.charCodeAt(i);
          if (c >= 0x40 && c <= 0x7e) break;
          i++;
        }
        continue;
      }
      if (next === 0x5d) {
        // OSC sequence: ESC ] ... BEL or ST.
        i += 2;
        while (i < raw.length) {
          const c = raw.charCodeAt(i);
          if (c === 0x07) break;
          if (c === 0x1b && raw.charCodeAt(i + 1) === 0x5c) {
            i++;
            break;
          }
          i++;
        }
        continue;
      }
      if (next === 0x28 || next === 0x29) {
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }
    if (code === 0x09 || code === 0x0a || code === 0x0d) {
      text += " ";
      continue;
    }
    if (code < 0x20 || code === 0x7f) continue;
    text += raw[i];
  }
  const cleaned = text.replace(/\s+/g, " ").trim();
  if (cleaned.length > maxLen) return `${cleaned.slice(0, maxLen)}…`;
  return cleaned;
}

// c2TerminalWsUrl builds the authenticated WebSocket URL. Production uses the
// page origin; NEXT_PUBLIC_C2_WS_BASE can point at an explicit base (for
// example a dev backend). The JWT token is passed as ?token= fallback when
// present; cookies are sent automatically on same-origin connections.
export function c2TerminalWsUrl(
  sessionId: number,
  opts: { origin: string; token?: string | null; base?: string | null },
): string {
  const requestedBase = (opts.base ?? "").trim() || opts.origin;
  let url: URL;
  if (/^wss?:\/\//i.test(requestedBase)) {
    url = new URL(`${requestedBase.replace(/\/+$/, "")}/api/c2/sessions/${sessionId}/terminal`);
  } else {
    url = new URL(`/api/c2/sessions/${sessionId}/terminal`, requestedBase || "http://localhost");
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  }
  if (opts.token) url.searchParams.set("token", opts.token);
  return url.toString();
}

interface ServerMessage {
  type?: unknown;
  data?: unknown;
  status?: unknown;
  close_reason?: unknown;
  error?: unknown;
  source?: unknown;
  session_id?: unknown;
  task_id?: unknown;
}

export class C2TerminalSession {
  private readonly sessionId: number;
  private readonly requestedTaskId: number | null;
  private readonly url: string;
  private readonly socketFactory: C2TerminalSocketFactory;
  private readonly sink: C2TerminalSink;
  private readonly events: C2TerminalEvents;
  private readonly maxInputBytes: number;
  private socket: C2TerminalSocket | null = null;
  private status: C2TerminalStatus = "connecting";
  private closeDetail = "";
  private disconnected = false;

  constructor(opts: C2TerminalConnectOptions) {
    this.sessionId = opts.sessionId;
    this.requestedTaskId = opts.taskId ?? null;
    this.url = opts.url;
    this.socketFactory = opts.socketFactory;
    this.sink = opts.sink;
    this.events = opts.events ?? {};
    this.maxInputBytes = opts.maxInputBytes ?? C2_MAX_TERMINAL_INPUT_BYTES;
  }

  connect(): void {
    if (this.socket || this.disconnected) return;
    this.status = "connecting";
    this.events.onStatus?.("connecting");
    let socket: C2TerminalSocket;
    try {
      socket = this.socketFactory(this.url);
    } catch {
      this.emitError({ code: "websocket_unavailable" });
      this.setStatus("error");
      return;
    }
    this.socket = socket;
    socket.setHandlers({
      onOpen: () => {
        // The server sends `ready` after attaching and replaying scrollback.
      },
      onMessage: (data) => {
        if (this.socket === socket) this.handleMessage(data);
      },
      onClose: (info) => {
        if (this.socket === socket) this.socket = null;
        if (this.disconnected || this.status === "closed") return;
        this.setStatus("error", info?.reason || "");
      },
      onError: () => {
        this.emitError({ code: "socket_error" });
      },
    });
  }

  disconnect(): void {
    this.disconnected = true;
    const socket = this.socket;
    this.socket = null;
    if (socket) {
      try {
        socket.close();
      } catch {
        // Closing an already-closed socket is harmless.
      }
    }
  }

  getStatus(): C2TerminalStatus {
    return this.status;
  }

  getCloseDetail(): string {
    return this.closeDetail;
  }

  sendInput(bytes: Uint8Array): boolean {
    if (this.status === "closed") return false;
    if (!this.socket) return false;
    if (bytes.length === 0) return true;
    if (bytes.length > this.maxInputBytes) {
      this.emitError({ code: "input_too_large", detail: String(this.maxInputBytes) });
      return false;
    }
    try {
      for (let offset = 0; offset < bytes.length; offset += C2_TERMINAL_INPUT_CHUNK_BYTES) {
        const chunk = bytes.subarray(offset, Math.min(offset + C2_TERMINAL_INPUT_CHUNK_BYTES, bytes.length));
        this.socket.send(JSON.stringify({ type: "input", data: bytesToBase64(chunk) }));
      }
      return true;
    } catch {
      this.emitError({ code: "send_failed" });
      return false;
    }
  }

  sendPing(): void {
    if (!this.socket || this.status !== "live") return;
    try {
      this.socket.send(JSON.stringify({ type: "ping" }));
    } catch {
      // A failed ping surfaces through the socket close handler.
    }
  }

  handleMessage(raw: string): void {
    let msg: ServerMessage;
    try {
      const parsed: unknown = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object") return;
      msg = parsed as ServerMessage;
    } catch {
      this.emitError({ code: "invalid_message" });
      return;
    }
    const type = typeof msg.type === "string" ? msg.type : "";
    switch (type) {
      case "ready": {
        if (this.mismatchedSession(msg)) return;
        this.setStatus("live");
        break;
      }
      case "output": {
        if (this.mismatchedSession(msg)) return;
        const bytes = this.decodePayload(msg.data);
        if (!bytes) return;
        this.sink.writeOutput(bytes);
        break;
      }
      case "terminal_input": {
        if (this.mismatchedSession(msg)) return;
        if (msg.source !== "agent") return;
        const bytes = this.decodePayload(msg.data);
        if (!bytes) return;
        const taskId = typeof msg.task_id === "number" ? msg.task_id : this.requestedTaskId;
        const preview = sanitizeTerminalPreview(bytes);
        // Display-only: render agent typing locally and never echo it back as
        // terminal input (the backend remains the single executor).
        this.sink.writeAgentInput(bytes, { sessionId: this.sessionId, taskId, preview });
        this.events.onAgentInput?.({
          sessionId: this.sessionId,
          taskId,
          bytes: bytes.length,
          preview,
          at: Date.now(),
        });
        break;
      }
      case "status": {
        if (msg.status === "closed") {
          this.closeDetail = typeof msg.close_reason === "string" ? msg.close_reason : "";
          this.setStatus("closed", this.closeDetail);
          this.closeSocket();
        }
        break;
      }
      case "error": {
        this.emitError({
          code: "server_error",
          detail: typeof msg.error === "string" ? msg.error : undefined,
        });
        break;
      }
      case "pong":
      default:
        break;
    }
  }

  private mismatchedSession(msg: ServerMessage): boolean {
    return typeof msg.session_id === "number" && msg.session_id !== this.sessionId;
  }

  private decodePayload(data: unknown): Uint8Array | null {
    if (typeof data !== "string") {
      this.emitError({ code: "invalid_payload" });
      return null;
    }
    try {
      return base64ToBytes(data);
    } catch {
      this.emitError({ code: "invalid_base64" });
      return null;
    }
  }

  private closeSocket(): void {
    const socket = this.socket;
    this.socket = null;
    if (!socket) return;
    try {
      socket.close();
    } catch {
      // Ignore close races after a server-side close status.
    }
  }

  private setStatus(status: C2TerminalStatus, detail?: string): void {
    if (this.status === status) return;
    this.status = status;
    this.events.onStatus?.(status, detail);
  }

  private emitError(error: C2TerminalError): void {
    this.events.onError?.(error);
  }
}
