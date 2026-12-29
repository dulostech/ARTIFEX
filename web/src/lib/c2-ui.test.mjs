import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";
import ts from "typescript";
import { en } from "../i18n/messages/c2.ts";

// Component-level coverage for the C2 workspace using the repo's
// fake-React/TS-transpile/vm harness pattern. No browser or extra test deps.

function translate(key, values = {}) {
  const short = key.startsWith("c2.") ? key.slice(3) : key;
  const template = en[short] ?? key;
  return template.replace(/\{(\w+)\}/g, (_, name) => String(values[name]));
}

const defaultSettings = {
  enabled: false,
  listen_port: 9001,
  target_host: "127.0.0.1",
  target_port: 9001,
  global_max_sessions: 512,
  idle_timeout_seconds: 10800,
};

function makeSettings(overrides = {}) {
  return { ...defaultSettings, ...overrides };
}

function makeMeta(overrides = {}) {
  return {
    settings: makeSettings(overrides.settings),
    listener: overrides.listener ?? { running: false },
    limits: {
      global_max_sessions: 512,
      global_active_sessions: 0,
      idle_timeout_seconds: 10800,
      max_sessions_limit: 16,
      scrollback_bytes: 262144,
      transcript_bytes: 67108864,
      handshake_deadline_secs: 5,
      ...(overrides.limits ?? {}),
    },
    sessions: { active: 0, ...(overrides.sessions ?? {}) },
    ...(overrides.task ? { task: overrides.task } : {}),
  };
}

function makeTaskSummary(taskId, overrides = {}) {
  return {
    task_id: taskId,
    max_sessions: 4,
    active_sessions: 0,
    token_status: "active",
    ...overrides,
  };
}

function makeSession(overrides = {}) {
  return {
    id: 7,
    task_id: 5,
    asset_id: null,
    foothold_id: null,
    channel: "shell.raw",
    origin: "unknown",
    status: "active",
    close_reason: "",
    peer_addr: "10.0.0.5",
    peer_hostname_hint: "",
    lease_holder: "",
    bytes_in: 0,
    bytes_out: 0,
    created_at: 1790000000,
    last_active_at: 1790000000,
    closed_at: null,
    finding_ids: [],
    unlinked_asset: true,
    pending_triage: true,
    live: true,
    agent_stopped: false,
    ...overrides,
  };
}

function makeTask(id = 5, name = "Task Five") {
  return { id, name, description: "" };
}

function transpile(relPath) {
  const source = readFileSync(new URL(`../../${relPath}`, import.meta.url), "utf8");
  return ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.ReactJSX,
      target: ts.ScriptTarget.ES2022,
    },
    fileName: relPath,
  }).outputText;
}

function createEnv(opts = {}) {
  const calls = [];
  const toasts = [];
  const consoleLines = [];
  const historyUrls = [];
  const timers = [];
  const sockets = [];
  const terminals = [];
  const storageData = new Map(Object.entries(opts.storage ?? {}));
  const storageWrites = [];

  const storage = {
    getItem(key) {
      if (opts.blockedStorage) throw new Error("storage blocked");
      return storageData.has(key) ? storageData.get(key) : null;
    },
    setItem(key, value) {
      if (opts.blockedStorage) throw new Error("storage blocked");
      storageData.set(key, String(value));
      storageWrites.push([key, String(value)]);
    },
    removeItem(key) {
      storageData.delete(key);
    },
    clear() {
      storageData.clear();
    },
  };

  const toastsApi = {
    success: (msg) => toasts.push({ type: "success", msg }),
    error: (msg) => toasts.push({ type: "error", msg }),
    message: (msg) => toasts.push({ type: "message", msg }),
    warning: (msg) => toasts.push({ type: "warning", msg }),
  };

  const consoleObj = {
    log: (...args) => consoleLines.push(["log", ...args].map(String).join(" ")),
    info: (...args) => consoleLines.push(["info", ...args].map(String).join(" ")),
    warn: (...args) => consoleLines.push(["warn", ...args].map(String).join(" ")),
    error: (...args) => consoleLines.push(["error", ...args].map(String).join(" ")),
    debug: (...args) => consoleLines.push(["debug", ...args].map(String).join(" ")),
  };

  let timerSeq = 0;
  function fakeSetTimeout(fn, ms) {
    const id = { seq: ++timerSeq, fn, ms, cleared: false, interval: false };
    timers.push(id);
    return id;
  }
  function fakeClearTimeout(id) {
    if (id && typeof id === "object") id.cleared = true;
  }
  function fakeSetInterval(fn, ms) {
    const id = { seq: ++timerSeq, fn, ms, cleared: false, interval: true };
    timers.push(id);
    return id;
  }
  function fakeClearInterval(id) {
    fakeClearTimeout(id);
  }

  class FakeWebSocket {
    static OPEN = 1;
    static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.readyState = FakeWebSocket.OPEN;
      this.sent = [];
      this.closed = false;
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      sockets.push(this);
    }
    send(data) {
      this.sent.push(data);
    }
    close() {
      this.closed = true;
      this.readyState = FakeWebSocket.CLOSED;
      this.onclose?.({ code: 1000, reason: "", wasClean: true });
    }
    emitOpen() {
      this.onopen?.();
    }
    emitMessage(message) {
      const data = typeof message === "string" ? message : JSON.stringify(message);
      this.onmessage?.({ data });
    }
    emitError() {
      this.onerror?.();
    }
    emitClose(info = {}) {
      this.readyState = FakeWebSocket.CLOSED;
      this.onclose?.({ code: info.code ?? 1006, reason: info.reason ?? "", wasClean: !!info.wasClean });
    }
  }

  class FakeTerminal {
    constructor(options) {
      this.options = options;
      this.writes = [];
      this.dataHandlers = [];
      this.disposed = false;
      terminals.push(this);
    }
    loadAddon(addon) {
      this.addon = addon;
    }
    open(host) {
      this.host = host;
    }
    write(data) {
      this.writes.push(data);
    }
    reset() {
      this.resetCount = (this.resetCount ?? 0) + 1;
    }
    dispose() {
      this.disposed = true;
    }
    onData(handler) {
      this.dataHandlers.push(handler);
    }
    emitData(data) {
      for (const handler of this.dataHandlers) handler(data);
    }
  }

  class FakeFitAddon {
    constructor() {
      this.fitCalls = 0;
    }
    fit() {
      this.fitCalls += 1;
    }
  }

  const location = {
    origin: "http://localhost:3000",
    pathname: opts.pathname ?? "/c2",
    search: opts.search ?? "",
    hash: "",
  };
  const history = {
    replaceState: (_state, _title, url) => {
      historyUrls.push(url);
      try {
        const parsed = new URL(url, "http://localhost:3000");
        location.search = parsed.search;
        location.hash = parsed.hash;
      } catch {
        // Keep the recorded URL for assertions even when it cannot be parsed.
      }
    },
  };
  const windowObj = {
    innerWidth: opts.width ?? 1440,
    innerHeight: opts.height ?? 900,
    location,
    history,
    localStorage: storage,
    addEventListener() {},
    removeEventListener() {},
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
  };
  const documentObj = {
    visibilityState: "visible",
    cookie: "",
    fonts: { ready: Promise.resolve() },
    addEventListener() {},
    removeEventListener() {},
    createElement: () => ({
      style: {},
      href: "",
      click() {},
      setAttribute() {},
      appendChild() {},
    }),
  };

  // ---- fake React hook host -------------------------------------------------
  const hookStore = new Map();
  let hookContext = null;
  let stateDirty = false;
  let effectQueue = [];

  function depsEqual(a, b) {
    if (!Array.isArray(a) || !Array.isArray(b)) return false;
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!Object.is(a[i], b[i])) return false;
    }
    return true;
  }

  function hookSlot() {
    const key = hookContext.key;
    let rec = hookStore.get(key);
    if (!rec) {
      rec = { hooks: [], cleanups: {} };
      hookStore.set(key, rec);
    }
    const index = hookContext.cursor++;
    return { rec, index };
  }

  const React = {
    __esModule: true,
    useState(initial) {
      const { rec, index } = hookSlot();
      if (!(index in rec.hooks)) rec.hooks[index] = typeof initial === "function" ? initial() : initial;
      const setState = (next) => {
        const previous = rec.hooks[index];
        const value = typeof next === "function" ? next(previous) : next;
        if (!Object.is(value, previous)) {
          rec.hooks[index] = value;
          stateDirty = true;
        }
      };
      return [rec.hooks[index], setState];
    },
    useRef(initial) {
      const { rec, index } = hookSlot();
      if (!(index in rec.hooks)) rec.hooks[index] = { current: initial };
      return rec.hooks[index];
    },
    useCallback(fn, deps) {
      const { rec, index } = hookSlot();
      const previous = rec.hooks[index];
      if (previous && depsEqual(previous.deps, deps)) return previous.fn;
      rec.hooks[index] = { fn, deps };
      return fn;
    },
    useMemo(factory, deps) {
      const { rec, index } = hookSlot();
      const previous = rec.hooks[index];
      if (previous && depsEqual(previous.deps, deps)) return previous.value;
      const value = factory();
      rec.hooks[index] = { value, deps };
      return value;
    },
    useEffect(fn, deps) {
      const { rec, index } = hookSlot();
      const previous = rec.hooks[index];
      const changed = !previous || !Array.isArray(deps) || !depsEqual(previous.deps, deps);
      if (changed) {
        rec.hooks[index] = { deps: Array.isArray(deps) ? deps : null };
        effectQueue.push({ rec, index, fn });
      }
    },
  };
  const jsx = (type, props) => ({ type, props: props ?? {} });
  const jsxRuntime = { jsx, jsxs: jsx, Fragment: "Fragment" };

  const i18n = {
    t: (key, values = {}) => translate(key, values),
    fmt: { dateTime: (value) => String(value) },
  };

  // ---- API mock -------------------------------------------------------------
  const record = (method, args) => calls.push({ method, args });
  function apiMethod(name, fallback) {
    return async (...args) => {
      record(name, args);
      const custom = opts.api?.[name];
      if (typeof custom === "function") return custom(...args);
      return fallback(...args);
    };
  }

  const defaultMeta = opts.meta ?? makeMeta(opts.metaOverrides ?? {});
  const api = {
    calls,
    tasks: async () => {
      record("tasks", []);
      if (typeof opts.api?.tasks === "function") return opts.api.tasks();
      return { tasks: opts.tasks ?? [] };
    },
    c2: {
      meta: apiMethod("meta", async (taskId) => {
        if (taskId) return { ...defaultMeta, task: makeTaskSummary(taskId) };
        return defaultMeta;
      }),
      saveSettings: apiMethod("saveSettings", async (patch) => ({
        settings: makeSettings(patch),
        listener: { running: false },
      })),
      startListener: apiMethod("startListener", async () => opts.startSnapshot ?? { running: true, listen_port: 9001 }),
      stopListener: apiMethod("stopListener", async () => ({ running: false })),
      saveTaskSettings: apiMethod("saveTaskSettings", async (taskId, maxSessions) => ({
        task_id: taskId,
        max_sessions: maxSessions,
      })),
      getToken: apiMethod("getToken", async (taskId) => ({
        task_id: taskId,
        token: opts.token ?? "c2t_fixturetoken1234567890",
        token_status: "active",
      })),
      regenerateToken: apiMethod("regenerateToken", async (taskId) => ({
        task_id: taskId,
        token: opts.regeneratedToken ?? "c2t_fixturetoken9876543210",
        token_status: "active",
      })),
      revokeToken: apiMethod("revokeToken", async (taskId) => ({
        task_id: taskId,
        token_status: "revoked",
      })),
      sessions: apiMethod("sessions", async () => {
        const sessions = opts.sessionList ?? [];
        return { sessions, count: sessions.length };
      }),
      session: apiMethod("session", async (id) => opts.sessionMap?.[id] ?? makeSession({ id })),
      setLease: apiMethod("setLease", async (id, leaseHolder) =>
        makeSession({ id, lease_holder: leaseHolder }),
      ),
      stopAgent: apiMethod("stopAgent", async (id) => ({ session_id: id, agent_stopped: true })),
      resumeAgent: apiMethod("resumeAgent", async (id) => ({ session_id: id, agent_stopped: false })),
      closeSession: apiMethod("closeSession", async (id) =>
        makeSession({ id, live: false, status: "closed", close_reason: "operator_closed" }),
      ),
      setOrigin: apiMethod("setOrigin", async (id, origin) => ({ ...(opts.sessionMap?.[id] ?? makeSession({ id })), origin })),
      setAsset: apiMethod("setAsset", async (id, assetId) => ({
        ...(opts.sessionMap?.[id] ?? makeSession({ id })),
        asset_id: assetId,
        unlinked_asset: assetId === null,
      })),
      setFoothold: apiMethod("setFoothold", async (id, footholdId) => ({
        ...(opts.sessionMap?.[id] ?? makeSession({ id })),
        foothold_id: footholdId,
      })),
      setFindings: apiMethod("setFindings", async (id, attach, detach = []) => {
        const base = opts.sessionMap?.[id] ?? makeSession({ id });
        const next = base.finding_ids.filter((fid) => !detach.includes(fid));
        for (const fid of attach) if (!next.includes(fid)) next.push(fid);
        return { ...base, finding_ids: next };
      }),
      createFinding: apiMethod("createFinding", async (id, input) => ({
        session_id: id,
        finding_id: 501,
        status: "pending",
        linked: true,
      })),
      setHints: apiMethod("setHints", async (id, hint) => ({
        ...(opts.sessionMap?.[id] ?? makeSession({ id })),
        peer_hostname_hint: hint,
      })),
    },
    taskAssets: apiMethod("taskAssets", async (taskId) => {
      const assets = opts.assets ?? [];
      return { assets, total: assets.length, count: assets.length };
    }),
    footholds: apiMethod("footholds", async (taskId, opts2) => opts.footholds ?? []),
    findings: apiMethod("findings", async (taskId) => opts.findings ?? []),
    findingsPage: apiMethod("findingsPage", async (q) => {
      const items = opts.findings ?? [];
      return { items, total: items.length, page: q.page, page_size: q.pageSize };
    }),
    conversations: apiMethod("conversations", async () => opts.conversations ?? []),
    createConversation: apiMethod("createConversation", async (agent_key, title, _llm, _participants, c2_session_id) => ({
      id: 88,
      agent_key,
      title,
      c2_session_id: c2_session_id ?? null,
      c2_task_id: 5,
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
    })),
    conversationMessages: apiMethod("conversationMessages", async () => opts.conversationMessages ?? { items: [], cursor: 0, running: false }),
    sendConversationMessage: apiMethod("sendConversationMessage", async () => ({ status: "queued" })),
    stopConversation: apiMethod("stopConversation", async () => ({ status: "stopped" })),
    conversationMsgDetail: apiMethod("conversationMsgDetail", async () => ""),
  };

  // ---- module loader --------------------------------------------------------
  const loadedModules = new Map();
  const relativeModuleMap = {
    "./c2-agent-rail": "src/components/c2/c2-agent-rail.tsx",
    "./c2-session-pane": "src/components/c2/c2-session-pane.tsx",
    "./c2-sessions-view": "src/components/c2/c2-sessions-view.tsx",
    "./c2-settings-view": "src/components/c2/c2-settings-view.tsx",
    "./c2-linkage-panel": "src/components/c2/c2-linkage-panel.tsx",
    "./c2-chat-pane": "src/components/c2/c2-chat-pane.tsx",
  };

  let context = null;
  function resolveRequire(spec, overrides) {
    if (Object.prototype.hasOwnProperty.call(overrides, spec)) return overrides[spec];
    if (spec === "react") return React;
    if (spec === "react/jsx-runtime") return jsxRuntime;
    if (spec === "@/lib/api") return { api };
    if (spec === "@/i18n") return { useI18n: () => i18n };
    if (spec === "@/i18n/runtime") {
      return { getIntlLocale: () => "en-US", translate: (key) => key, localizedUrl: (url) => url };
    }
    if (spec === "@/lib/utils") {
      return { cn: (...parts) => parts.filter(Boolean).join(" "), copyText: async () => true };
    }
    if (spec === "@/lib/c2-tabs") return loadModule("src/lib/c2-tabs.ts");
    if (spec === "@/lib/c2-settings") return loadModule("src/lib/c2-settings.ts");
    if (spec === "@/lib/c2-terminal") return loadModule("src/lib/c2-terminal.ts");
    if (spec === "@/lib/c2-linkage") return loadModule("src/lib/c2-linkage.ts");
    if (spec === "@/lib/c2-chat") return loadModule("src/lib/c2-chat.ts");
    if (spec === "@/lib/chat-send-mode") {
      return {
        useChatSendMode: () => "enter",
        shouldSubmitOnKey: (e, mode) => {
          if (e.key !== "Enter") return false;
          const ne = e.nativeEvent ?? {};
          if (ne.isComposing || ne.keyCode === 229) return false;
          if (mode === "ctrl-enter") return !!(e.ctrlKey || e.metaKey);
          return !e.shiftKey;
        },
      };
    }
    if (spec === "@/components/transcript") {
      return {
        Transcript: (props) => ({
          type: "div",
          props: {
            "data-testid": "c2-chat-transcript-stub",
            "data-count": String((props.activity ?? []).length),
            "data-conversation": String(props.conversationId ?? ""),
            "data-live": props.live ? "true" : "false",
            children: `messages=${(props.activity ?? []).length}`,
          },
        }),
      };
    }
    if (spec === "@/lib/types" || spec === "@/lib/c2-types") return {};
    if (spec === "sonner") return { toast: toastsApi };
    if (spec === "lucide-react") return new Proxy({}, { get: (_, key) => String(key) });
    if (spec.startsWith("@/components/ui/")) return new Proxy({}, { get: (_, key) => String(key) });
    if (spec === "next/link") return { __esModule: true, default: "Link" };
    if (spec === "@xterm/xterm") return { Terminal: FakeTerminal, __esModule: true };
    if (spec === "@xterm/addon-fit") return { FitAddon: FakeFitAddon, __esModule: true };
    if (spec === "@xterm/xterm/css/xterm.css") return {};
    if (spec.startsWith("./") && relativeModuleMap[spec]) return loadModule(relativeModuleMap[spec]);
    return new Proxy({}, { get: (_, key) => String(key) });
  }

  function loadModule(relPath, overrides = {}) {
    const cacheKey = `${relPath}|${Object.keys(overrides).sort().join(",")}`;
    if (loadedModules.has(cacheKey)) return loadedModules.get(cacheKey);
    const module = { exports: {} };
    const code = transpile(relPath);
    const wrapper = vm.runInContext(
      `(function (module, exports, require, __filename, __dirname) {\n${code}\n})`,
      context,
      { filename: relPath },
    );
    wrapper(
      module,
      module.exports,
      (spec) => resolveRequire(spec, overrides),
      relPath,
      relPath.replace(/[^/]+$/, ""),
    );
    loadedModules.set(cacheKey, module.exports);
    return module.exports;
  }

  const sandbox = {
    console: consoleObj,
    window: windowObj,
    document: documentObj,
    localStorage: storage,
    navigator: { clipboard: { writeText: async () => undefined } },
    WebSocket: FakeWebSocket,
    btoa: globalThis.btoa,
    atob: globalThis.atob,
    TextEncoder: globalThis.TextEncoder,
    TextDecoder: globalThis.TextDecoder,
    URL: globalThis.URL,
    URLSearchParams: globalThis.URLSearchParams,
    setImmediate: globalThis.setImmediate,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    setInterval: fakeSetInterval,
    clearInterval: fakeClearInterval,
    requestAnimationFrame: (cb) => {
      const id = ++timerSeq;
      cb(0);
      return id;
    },
    cancelAnimationFrame: () => {},
    process: { env: {} },
  };
  sandbox.console = consoleObj;
  context = vm.createContext(sandbox);

  // ---- tree expansion -------------------------------------------------------
  function makeFakeElement() {
    return {
      nodeType: 1,
      clientWidth: 800,
      clientHeight: 600,
      scrollHeight: 1200,
      scrollTop: 0,
      style: {},
      setPointerCapture() {},
      addEventListener() {},
      removeEventListener() {},
      getBoundingClientRect: () => ({ top: 0, left: 0, width: 800, height: 600, bottom: 600, right: 800 }),
    };
  }

  function expand(node, path) {
    if (node === null || node === undefined || typeof node !== "object") return node;
    if (Array.isArray(node)) return node.map((child, index) => expand(child, `${path}[${index}]`));
    if (node.type === undefined) return node;
    const { type, props } = node;
    if (typeof type === "function") {
      const previous = hookContext;
      hookContext = { key: `${path}/${type.name || "Anonymous"}`, cursor: 0 };
      let rendered;
      try {
        rendered = type(props ?? {});
      } finally {
        hookContext = previous;
      }
      return {
        type,
        props: { ...(props ?? {}) },
        rendered: expand(rendered, `${path}/${type.name || "Anonymous"}/out`),
      };
    }
    const outProps = { ...(props ?? {}) };
    if (outProps.ref && typeof outProps.ref === "object" && "current" in outProps.ref) {
      outProps.ref.current = makeFakeElement();
    }
    if ("children" in outProps) {
      outProps.children = expand(outProps.children, `${path}/${String(type)}`);
    }
    return { type, props: outProps };
  }

  let rootComponent = null;
  let rootProps = {};
  let rootTree = null;

  function renderNow() {
    let iterations = 0;
    for (;;) {
      stateDirty = false;
      effectQueue = [];
      rootTree = expand({ type: rootComponent, props: rootProps }, "root");
      const queued = effectQueue.splice(0);
      for (const effect of queued) {
        const rec = effect.rec;
        const previousCleanup = rec.cleanups?.[effect.index];
        if (typeof previousCleanup === "function") {
          rec.cleanups[effect.index] = undefined;
          previousCleanup();
        }
        const cleanup = effect.fn();
        if (typeof cleanup === "function") {
          rec.cleanups = rec.cleanups ?? {};
          rec.cleanups[effect.index] = cleanup;
        }
      }
      iterations += 1;
      if ((!stateDirty && effectQueue.length === 0) || iterations > 40) break;
    }
    return rootTree;
  }

  function mount(Component, props = {}) {
    rootComponent = Component;
    rootProps = props;
    return renderNow();
  }

  function setProps(patch) {
    rootProps = { ...rootProps, ...patch };
    return renderNow();
  }

  async function flush(rounds = 4) {
    for (let i = 0; i < rounds; i++) {
      await new Promise((resolve) => setImmediate(resolve));
      renderNow();
    }
  }

  function collect(node, out = []) {
    if (node === null || node === undefined || typeof node !== "object") return out;
    if (Array.isArray(node)) {
      for (const child of node) collect(child, out);
      return out;
    }
    if (node.type !== undefined) out.push(node);
    if (typeof node.type === "string" && node.props && "children" in node.props) {
      collect(node.props.children, out);
    }
    if ("rendered" in node) collect(node.rendered, out);
    return out;
  }

  function textOf(node) {
    if (node === null || node === undefined) return "";
    if (typeof node === "string" || typeof node === "number") return String(node);
    if (Array.isArray(node)) return node.map(textOf).join(" ");
    if (typeof node === "object") {
      let out = "";
      if (!("rendered" in node) && node.props && "children" in node.props) {
        out += ` ${textOf(node.props.children)}`;
      }
      if ("rendered" in node) out += ` ${textOf(node.rendered)}`;
      return out;
    }
    return "";
  }

  const nodes = () => collect(rootTree);
  const byTestId = (id) =>
    nodes().find((node) => !("rendered" in node) && node.props && node.props["data-testid"] === id) ??
    nodes().find((node) => node.props && node.props["data-testid"] === id);
  const allByTestId = (id) => nodes().filter((node) => node.props && node.props["data-testid"] === id);
  const byId = (id) =>
    nodes().find((node) => !("rendered" in node) && node.props && node.props.id === id) ??
    nodes().find((node) => node.props && node.props.id === id);
  const byType = (type) =>
    nodes().find((node) =>
      typeof type === "string"
        ? node.type === type || (typeof node.type === "function" && node.type.name === type)
        : node.type === type,
    );
  const allByType = (type) =>
    nodes().filter((node) =>
      typeof type === "string"
        ? node.type === type || (typeof node.type === "function" && node.type.name === type)
        : node.type === type,
    );

  return {
    api,
    calls,
    toasts,
    consoleLines,
    historyUrls,
    timers,
    sockets,
    terminals,
    storageData,
    storageWrites,
    sandbox,
    loadModule,
    mount,
    setProps,
    render: renderNow,
    flush,
    getTree: () => rootTree,
    nodes,
    byTestId,
    allByTestId,
    byId,
    byType,
    allByType,
    text: () => textOf(rootTree),
  };
}

function mountWorkspace(options = {}) {
  const env = createEnv(options);
  function C2AgentRail() {
    return null;
  }
  function C2SessionPane() {
    return null;
  }
  function C2SessionsView() {
    return null;
  }
  function C2SettingsView() {
    return null;
  }
  const mod = env.loadModule("src/components/c2/c2-workspace.tsx", {
    "./c2-agent-rail": { C2AgentRail },
    "./c2-session-pane": { C2SessionPane },
    "./c2-sessions-view": { C2SessionsView },
    "./c2-settings-view": { C2SettingsView },
  });
  env.mount(mod.C2Workspace, {});
  return env;
}

function mountSettings(props = {}, options = {}) {
  const env = createEnv(options);
  const mod = env.loadModule("src/components/c2/c2-settings-view.tsx");
  const onReloadCalls = [];
  const onReload =
    typeof props.onReload === "function"
      ? props.onReload
      : async () => {
          onReloadCalls.push(1);
        };
  env.mount(mod.C2SettingsView, {
    meta: options.meta ?? makeMeta(),
    metaLoading: false,
    metaError: "",
    tasks: options.tasks ?? [makeTask()],
    ...props,
    onReload,
  });
  return { ...env, onReloadCalls };
}

function mountRail(props = {}, options = {}) {
  const env = createEnv(options);
  const mod = env.loadModule("src/components/c2/c2-agent-rail.tsx");
  env.mount(mod.C2AgentRail, {
    tier: "desktop",
    collapsed: false,
    snap: "peek",
    selectedId: null,
    selectedSlot: null,
    liveSessions: [],
    agentEvents: [],
    uiActions: [],
    pausedHint: false,
    viewportHeight: 900,
    onTogglePause() {},
    onTakeOver() {},
    onStopAgent() {},
    onResumeAgent() {},
    onKillRequest() {},
    onSelectSession() {},
    onOpenSessions() {},
    onToggleCollapse() {},
    onSnapChange() {},
    chatOpen: false,
    onToggleChat() {},
    ...props,
  });
  return env;
}

function mountSessionsView(props = {}, options = {}) {
  const env = createEnv(options);
  const mod = env.loadModule("src/components/c2/c2-sessions-view.tsx");
  env.mount(mod.C2SessionsView, {
    meta: null,
    metaLoading: false,
    metaError: "",
    sessionList: [],
    sessionsLoading: false,
    sessionsError: "",
    tasks: [],
    onRetry() {},
    onOpenSettings() {},
    onOpenSession() {},
    onKillRequest() {},
    ...props,
  });
  return env;
}

function mountSessionPane(props = {}, options = {}) {
  const env = createEnv(options);
  const mod = env.loadModule("src/components/c2/c2-session-pane.tsx");
  env.mount(mod.C2SessionPane, {
    slot: { id: 7, state: "loading" },
    active: true,
    c2Enabled: true,
    taskLabel: "Task #5",
    onKillRequest() {},
    onDetach() {},
    onClosedLocally() {},
    onAgentInput() {},
    onSessionUpdate() {},
    ...props,
  });
  return env;
}

function mountLinkagePanel(props = {}, options = {}) {
  const env = createEnv(options);
  const mod = env.loadModule("src/components/c2/c2-linkage-panel.tsx");
  const updates = [];
  const logs = [];
  env.mount(mod.C2LinkagePanel, {
    session: options.session ?? makeSession(),
    c2Enabled: true,
    onSessionUpdate: (dto) => updates.push(dto),
    onLog: (action, meta) => logs.push({ action, meta }),
    ...props,
  });
  return { ...env, updates, logs };
}

function mountChatPane(props = {}, options = {}) {
  const env = createEnv(options);
  const mod = env.loadModule("src/components/c2/c2-chat-pane.tsx");
  const stoppedCalls = [];
  const logs = [];
  env.mount(mod.C2ChatPane, {
    session: options.session ?? makeSession(),
    c2Enabled: true,
    pausedHint: false,
    onTogglePause() {},
    onTakeOver() {},
    onAgentStopped: (id, stopped) => stoppedCalls.push([id, stopped]),
    onKillRequest() {},
    onLog: (action, meta) => logs.push({ action, meta }),
    ...props,
  });
  return { ...env, stoppedCalls, logs };
}

function callsOf(env, method) {
  return env.calls.filter((call) => call.method === method);
}

// ---------------------------------------------------------------------------
// Workspace behaviors
// ---------------------------------------------------------------------------

test("stored tabs plus ?tab= reattach live sessions through api.c2.session and render them", async () => {
  const env = mountWorkspace({
    storage: { "artifex.c2.tabs.v1": JSON.stringify({ version: 1, sessionIds: [5] }) },
    search: "?tab=session:7",
  });
  await env.flush();
  const sessionCalls = callsOf(env, "session").map((call) => call.args[0]);
  assert.deepEqual(sessionCalls, [5, 7]);
  const panes = env.allByType("C2SessionPane");
  assert.deepEqual(panes.map((pane) => pane.props.slot.id), [5, 7]);
  assert.equal(panes[1].props.slot.state, "ready");
  assert.equal(panes[1].props.slot.session.id, 7);
  assert.match(env.text(), /Session #7/);
  const stored = JSON.parse(env.storageData.get("artifex.c2.tabs.v1"));
  assert.deepEqual(stored.sessionIds, [5, 7]);
});

test("detach removes a tab without closing the session; Kill confirms and calls closeSession", async () => {
  let closed = false;
  const closedDto = makeSession({ id: 7, live: false, status: "closed", close_reason: "operator_closed" });
  const env = mountWorkspace({
    storage: { "artifex.c2.tabs.v1": JSON.stringify({ version: 1, sessionIds: [7] }) },
    search: "?tab=session:7",
    api: {
      closeSession: async () => {
        closed = true;
        return closedDto;
      },
      session: async (id) => (closed ? closedDto : makeSession({ id })),
    },
  });
  await env.flush();
  let pane = env.byType("C2SessionPane");
  pane.props.onDetach(7);
  env.render();
  assert.equal(env.allByType("C2SessionPane").length, 0);
  assert.equal(callsOf(env, "closeSession").length, 0);
  assert.deepEqual(JSON.parse(env.storageData.get("artifex.c2.tabs.v1")).sessionIds, []);

  // Re-open the session tab and kill it.
  await env.flush();
  env.byTestId("c2-tab-sessions").props.onClick();
  env.render();
  // Open session from the sessions list callback is not exposed in this stub-only
  // tree; restore via ?tab= link by navigating popstate is unnecessary: call the
  // sessions view open handler.
  const sessionsView = env.byType("C2SessionsView");
  sessionsView.props.onOpenSession(7);
  env.render();
  await env.flush();
  pane = env.byType("C2SessionPane");
  assert.equal(pane.props.slot.session.id, 7);
  pane.props.onKillRequest(pane.props.slot.session);
  env.render();
  const killButton = env.byTestId("c2-confirm-kill");
  assert.ok(killButton, "kill confirmation action is rendered");
  await killButton.props.onClick({ preventDefault() {} });
  await env.flush();
  assert.deepEqual(callsOf(env, "closeSession").map((call) => call.args[0]), [7]);
  const closedPane = env.byType("C2SessionPane");
  assert.equal(closedPane.props.slot.session.status, "closed");
  assert.equal(closedPane.props.slot.session.close_reason, "operator_closed");
});

test("Stop/Resume agent hit /agent endpoints; Pause is only a hint and Take over posts browser lease", async () => {
  const env = mountWorkspace({
    storage: { "artifex.c2.tabs.v1": JSON.stringify({ version: 1, sessionIds: [7] }) },
    search: "?tab=session:7",
  });
  await env.flush();
  let rail = env.byType("C2AgentRail");
  assert.equal(rail.props.selectedId, 7);
  rail.props.onStopAgent();
  await env.flush();
  assert.deepEqual(callsOf(env, "stopAgent").map((call) => call.args[0]), [7]);
  rail = env.byType("C2AgentRail");
  assert.equal(env.byType("C2SessionPane").props.slot.session.agent_stopped, true);
  rail.props.onResumeAgent();
  await env.flush();
  assert.deepEqual(callsOf(env, "resumeAgent").map((call) => call.args[0]), [7]);
  assert.equal(env.byType("C2SessionPane").props.slot.session.agent_stopped, false);

  const beforeLease = callsOf(env, "setLease").length;
  env.byType("C2AgentRail").props.onTogglePause();
  env.render();
  assert.equal(callsOf(env, "setLease").length, beforeLease);
  assert.equal(env.byType("C2AgentRail").props.pausedHint, true);
  assert.ok(env.byType("C2AgentRail").props.uiActions.some((entry) => entry.action === "agent_pause_hint"));

  env.byType("C2AgentRail").props.onTakeOver();
  await env.flush();
  const leaseCalls = callsOf(env, "setLease");
  assert.equal(leaseCalls.length, beforeLease + 1);
  assert.deepEqual(leaseCalls.at(-1).args, [7, "browser"]);
  assert.equal(env.byType("C2SessionPane").props.slot.session.lease_holder, "browser");

  // Operator-actions log does not carry any task token.
  const actions = env.byType("C2AgentRail").props.uiActions;
  assert.ok(actions.length >= 3);
  assert.doesNotMatch(JSON.stringify(actions), /c2t_/);
});

test("inactive main tab drops aria-controls and active tab points at its mounted panel", () => {
  const env = mountWorkspace();
  let sessionsTab = env.byTestId("c2-tab-sessions");
  let settingsTab = env.byTestId("c2-tab-settings");
  assert.equal(sessionsTab.props["aria-controls"], "c2-panel-sessions");
  assert.equal(settingsTab.props["aria-controls"], undefined);
  assert.ok(env.byId("c2-panel-sessions"));
  assert.equal(env.byId("c2-panel-settings"), undefined);

  settingsTab.props.onClick();
  env.render();
  sessionsTab = env.byTestId("c2-tab-sessions");
  settingsTab = env.byTestId("c2-tab-settings");
  assert.equal(sessionsTab.props["aria-controls"], undefined);
  assert.equal(settingsTab.props["aria-controls"], "c2-panel-settings");
  assert.ok(env.byId("c2-panel-settings"));
  assert.equal(env.byId("c2-panel-sessions"), undefined);
});

test("blocked localStorage still mounts the workspace instead of hanging on the skeleton", async () => {
  const env = mountWorkspace({ blockedStorage: true });
  await env.flush();
  assert.ok(env.byTestId("c2-tab-sessions"), "workspace mounted after guarded storage read");
  assert.ok(env.byTestId("c2-tab-settings"));
});

// ---------------------------------------------------------------------------
// Settings behaviors
// ---------------------------------------------------------------------------

test("settings client validation places errors under listen_port, target_host, target_port and max_sessions", async () => {
  const env = mountSettings();
  await env.flush();
  env.byId("c2-listen-port").props.onChange({ target: { value: "70000" } });
  env.render();
  env.byId("c2-target-host").props.onChange({ target: { value: "http://bad host" } });
  env.render();
  env.byId("c2-target-port").props.onChange({ target: { value: "0" } });
  env.render();
  env.byTestId("c2-save-settings").props.onClick();
  env.render();
  assert.equal(callsOf(env, "saveSettings").length, 0);
  assert.match(String(env.byTestId("c2-error-c2-listen-port").props.children), /listen_port must be between 1 and 65535/);
  assert.match(env.byTestId("c2-error-c2-target-host").props.children, /target_host must be a valid hostname or IP address/);
  assert.match(env.byTestId("c2-error-c2-target-port").props.children, /target_port must be between 1 and 65535/);

  const select = env.byType("Select");
  select.props.onValueChange("5");
  env.render();
  await env.flush();
  env.byId("c2-task-max-sessions").props.onChange({ target: { value: "17" } });
  env.render();
  env.byTestId("c2-save-task-settings").props.onClick();
  env.render();
  assert.equal(callsOf(env, "saveTaskSettings").length, 0);
  assert.match(env.byTestId("c2-error-c2-task-max-sessions").props.children, /max_sessions must be between 1 and 16/);
});

test("server field errors land under the matching field and unknown field errors surface as a form alert", async () => {
  for (const [field, testId] of [
    ["listen_port", "c2-error-c2-listen-port"],
    ["target_host", "c2-error-c2-target-host"],
    ["target_port", "c2-error-c2-target-port"],
  ]) {
    const env = mountSettings(
      { meta: makeMeta() },
      {
        api: {
          saveSettings: async () => {
            throw Object.assign(new Error(`bad ${field}`), { status: 400, field });
          },
        },
      },
    );
    await env.flush();
    env.byTestId("c2-save-settings").props.onClick();
    await env.flush();
    assert.match(String(env.byTestId(testId).props.children), new RegExp(`bad ${field}`));
    assert.equal(env.byTestId("c2-settings-form-error"), undefined);
  }

  const env = mountSettings(
    { meta: makeMeta() },
    {
      api: {
        saveSettings: async () => {
          throw Object.assign(new Error("unexpected failure"), { status: 500, field: "unknown_field" });
        },
      },
    },
  );
  await env.flush();
  env.byTestId("c2-save-settings").props.onClick();
  await env.flush();
  assert.ok(env.byTestId("c2-settings-form-error"));
  assert.match(env.text(), /unexpected failure/);

  const taskEnv = mountSettings(
    { meta: makeMeta() },
    {
      api: {
        saveTaskSettings: async () => {
          throw Object.assign(new Error("task settings failed"), { status: 400, field: "weird" });
        },
      },
    },
  );
  await taskEnv.flush();
  taskEnv.byType("Select").props.onValueChange("5");
  taskEnv.render();
  await taskEnv.flush();
  taskEnv.byTestId("c2-save-task-settings").props.onClick();
  await taskEnv.flush();
  assert.ok(taskEnv.byTestId("c2-task-settings-form-error"));
  assert.match(taskEnv.text(), /task settings failed/);

  const maxEnv = mountSettings(
    { meta: makeMeta() },
    {
      api: {
        saveTaskSettings: async () => {
          throw Object.assign(new Error("max too large"), { status: 400, field: "max_sessions" });
        },
      },
    },
  );
  await maxEnv.flush();
  maxEnv.byType("Select").props.onValueChange("5");
  maxEnv.render();
  await maxEnv.flush();
  maxEnv.byTestId("c2-save-task-settings").props.onClick();
  await maxEnv.flush();
  assert.match(String(maxEnv.byTestId("c2-error-c2-task-max-sessions").props.children), /max too large/);
});

test("task max_sessions input is disabled while a save is in flight", async () => {
  let resolveSave;
  const env = mountSettings(
    { meta: makeMeta() },
    {
      api: {
        saveTaskSettings: (taskId, max) =>
          new Promise((resolve) => {
            resolveSave = () => resolve({ task_id: taskId, max_sessions: max });
          }),
      },
    },
  );
  await env.flush();
  env.byType("Select").props.onValueChange("5");
  env.render();
  await env.flush();
  const pending = env.byTestId("c2-save-task-settings").props.onClick();
  env.render();
  assert.equal(env.byId("c2-task-max-sessions").props.disabled, true);
  resolveSave();
  await pending;
  await env.flush();
});

test("token show, regenerate, and revoke dialogs call the right endpoints and never log the token", async () => {
  const env = mountSettings({ meta: makeMeta() }, { token: "c2t_showtoken1234567890" });
  await env.flush();
  env.byType("Select").props.onValueChange("5");
  env.render();
  await env.flush();
  env.byTestId("c2-token-toggle").props.onClick();
  await env.flush();
  assert.deepEqual(callsOf(env, "getToken").map((call) => call.args[0]), [5]);
  assert.equal(env.byId("c2-token-value").props.value, "c2t_showtoken1234567890");

  env.byTestId("c2-token-regenerate").props.onClick();
  env.render();
  const regenDialogs = env
    .nodes()
    .filter((node) => node.type === "AlertDialog" && node.props.open === true);
  assert.ok(regenDialogs.length >= 1);
  assert.match(env.text(), /Regenerate token for task #5\?/);
  await env.byTestId("c2-confirm-regenerate").props.onClick({ preventDefault() {} });
  await env.flush();
  assert.deepEqual(callsOf(env, "regenerateToken").map((call) => call.args[0]), [5]);
  assert.equal(env.byId("c2-token-value").props.value, "c2t_fixturetoken9876543210");

  env.byTestId("c2-token-revoke").props.onClick();
  env.render();
  assert.match(env.text(), /Revoke token for task #5\?/);
  await env.byTestId("c2-confirm-revoke").props.onClick({ preventDefault() {} });
  await env.flush();
  assert.deepEqual(callsOf(env, "revokeToken").map((call) => call.args[0]), [5]);
  assert.equal(env.byId("c2-token-value"), undefined);
  assert.match(env.text(), /Token is hidden/);

  const logs = env.consoleLines.join("\n");
  assert.equal(logs.includes("c2t_showtoken1234567890"), false);
  assert.equal(logs.includes("c2t_fixturetoken9876543210"), false);
  assert.doesNotMatch(env.text(), /operator-actions.*c2t_/s);
});

test("token 409 and 503 errors map to revoked and master-key hints", async () => {
  for (const [status, hint] of [
    [409, en.tokenRevokedHint],
    [503, en.tokenMasterKeyHint],
  ]) {
    const env = mountSettings(
      { meta: makeMeta() },
      {
        api: {
          getToken: async () => {
            throw Object.assign(new Error("token unavailable"), { status, field: "token" });
          },
        },
      },
    );
    await env.flush();
    env.byType("Select").props.onValueChange("5");
    env.render();
    await env.flush();
    env.byTestId("c2-token-toggle").props.onClick();
    await env.flush();
    assert.ok(env.byTestId("c2-token-error"));
    assert.ok(env.text().includes(hint), `expected hint ${hint}`);
  }

  const env = mountSettings(
    { meta: makeMeta() },
    {
      api: {
        regenerateToken: async () => {
          throw Object.assign(new Error("master key missing"), { status: 503, field: "token" });
        },
      },
    },
  );
  await env.flush();
  env.byType("Select").props.onValueChange("5");
  env.render();
  await env.flush();
  env.byTestId("c2-token-regenerate").props.onClick();
  env.render();
  await env.byTestId("c2-confirm-regenerate").props.onClick({ preventDefault() {} });
  await env.flush();
  assert.ok(env.text().includes(en.tokenMasterKeyHint));
});

test("Start Listener validates the draft, saves dirty edits before starting, and binds the shown port", async () => {
  const env = mountSettings(
    { meta: makeMeta() },
    {
      startSnapshot: { running: true, listen_port: 9100 },
      api: {
        startListener: async () => ({ running: true, listen_port: 9100 }),
      },
    },
  );
  await env.flush();
  env.byId("c2-listen-port").props.onChange({ target: { value: "9100" } });
  env.render();
  env.byTestId("c2-start-listener").props.onClick();
  env.render();
  assert.match(env.text(), /binds 0\.0\.0\.0:9100/);
  assert.ok(env.text().includes(en.startConfirmSaveDraft));
  await env.byTestId("c2-confirm-start").props.onClick({ preventDefault() {} });
  await env.flush();
  assert.deepEqual(
    env.calls.filter((call) => ["saveSettings", "startListener"].includes(call.method)).map((call) => call.method),
    ["saveSettings", "startListener"],
  );
  assert.equal(callsOf(env, "saveSettings")[0].args[0].listen_port, 9100);
  assert.equal(env.byId("c2-enabled").props.checked, true);
  assert.ok(env.onReloadCalls.length >= 1);

  // Invalid drafts never open the confirmation or reach the API.
  const invalid = mountSettings({ meta: makeMeta() });
  await invalid.flush();
  invalid.byId("c2-listen-port").props.onChange({ target: { value: "70000" } });
  invalid.render();
  invalid.byTestId("c2-start-listener").props.onClick();
  invalid.render();
  assert.equal(callsOf(invalid, "saveSettings").length, 0);
  assert.equal(callsOf(invalid, "startListener").length, 0);
  assert.match(String(invalid.byTestId("c2-error-c2-listen-port").props.children), /listen_port must be between 1 and 65535/);

  // Clean drafts start without an extra save request.
  const clean = mountSettings({ meta: makeMeta() });
  await clean.flush();
  clean.byTestId("c2-start-listener").props.onClick();
  clean.render();
  assert.match(clean.text(), /binds 0\.0\.0\.0:9001/);
  await clean.byTestId("c2-confirm-start").props.onClick({ preventDefault() {} });
  await clean.flush();
  assert.equal(callsOf(clean, "saveSettings").length, 0);
  assert.equal(callsOf(clean, "startListener").length, 1);
});

test("pristine settings resync after external meta updates; dirty drafts are preserved", async () => {
  const env = mountSettings({ meta: makeMeta() });
  await env.flush();
  env.setProps({
    meta: makeMeta({ settings: { enabled: true, listen_port: 9200 }, listener: { running: true, listen_port: 9200 } }),
  });
  assert.equal(env.byId("c2-enabled").props.checked, true);
  assert.equal(env.byId("c2-listen-port").props.value, "9200");
  env.byTestId("c2-save-settings").props.onClick();
  await env.flush();
  assert.equal(callsOf(env, "saveSettings")[0].args[0].enabled, true);
  assert.equal(callsOf(env, "saveSettings")[0].args[0].listen_port, 9200);

  const dirty = mountSettings({ meta: makeMeta() });
  await dirty.flush();
  dirty.byId("c2-listen-port").props.onChange({ target: { value: "9100" } });
  dirty.render();
  dirty.setProps({
    meta: makeMeta({ settings: { enabled: true, listen_port: 9200 }, listener: { running: true, listen_port: 9200 } }),
  });
  assert.equal(dirty.byId("c2-listen-port").props.value, "9100");
  assert.equal(dirty.byId("c2-enabled").props.checked, false);

  // Editing the dirty draft back to the stale baseline value must still count
  // as dirty against the new server truth, so Start saves 9001 before starting.
  dirty.byId("c2-listen-port").props.onChange({ target: { value: "9001" } });
  dirty.render();
  dirty.byTestId("c2-start-listener").props.onClick();
  dirty.render();
  assert.match(dirty.text(), /binds 0\.0\.0\.0:9001/);
  assert.ok(dirty.text().includes(en.startConfirmSaveDraft));
  await dirty.byTestId("c2-confirm-start").props.onClick({ preventDefault() {} });
  await dirty.flush();
  assert.deepEqual(
    dirty.calls.filter((call) => ["saveSettings", "startListener"].includes(call.method)).map((call) => call.method),
    ["saveSettings", "startListener"],
  );
  assert.equal(callsOf(dirty, "saveSettings")[0].args[0].listen_port, 9001);
});

test("settings loading and meta error states render explicitly", async () => {
  const loading = mountSettings({ meta: null, metaLoading: true });
  assert.ok(loading.byTestId("c2-settings-loading"));
  const failed = mountSettings({ meta: null, metaError: "meta offline", metaLoading: false });
  assert.match(failed.text(), /meta offline/);
  assert.match(failed.text(), /Could not load C2 status/);
});

// ---------------------------------------------------------------------------
// Sessions / rail / pane states
// ---------------------------------------------------------------------------

test("sessions view renders loading, error, empty, and populated states", () => {
  const loading = mountSessionsView({ meta: null, metaLoading: true, sessionsLoading: true });
  assert.ok(loading.byTestId("c2-meta-loading"));
  assert.ok(loading.byTestId("c2-sessions-loading"));

  const metaError = mountSessionsView({ metaLoading: false, metaError: "meta failed" });
  assert.ok(metaError.byTestId("c2-meta-error"));
  assert.match(metaError.text(), /meta failed/);

  const sessionsError = mountSessionsView({
    meta: makeMeta(),
    sessionsLoading: false,
    sessionsError: "sessions failed",
  });
  assert.ok(sessionsError.byTestId("c2-sessions-error"));
  assert.match(sessionsError.text(), /sessions failed/);

  const empty = mountSessionsView({ meta: makeMeta(), sessionsLoading: false });
  assert.ok(empty.byTestId("c2-sessions-empty"));

  const opened = [];
  const killed = [];
  const populated = mountSessionsView({
    meta: makeMeta(),
    sessionList: [
      makeSession({ id: 9 }),
      makeSession({ id: 10, live: false, status: "closed" }),
    ],
    onOpenSession: (id) => opened.push(id),
    onKillRequest: (session) => killed.push(session.id),
  });
  assert.ok(populated.byTestId("c2-session-row-9"));
  assert.match(populated.text(), /Live/);
  populated.byTestId("c2-open-session-9").props.onClick();
  populated.byTestId("c2-kill-session-9").props.onClick();
  assert.deepEqual(opened, [9]);
  assert.deepEqual(killed, [9]);
  assert.equal(populated.byTestId("c2-kill-session-10"), undefined);
});

test("session pane renders loading, deleted, error, closed, and unavailable states", () => {
  const loading = mountSessionPane({ slot: { id: 7, state: "loading" } });
  assert.ok(loading.byTestId("c2-session-loading"));

  const deleted = mountSessionPane({ slot: { id: 7, state: "deleted" } });
  assert.match(deleted.text(), /Session #7 was deleted/);

  const errored = mountSessionPane({ slot: { id: 7, state: "error", message: "lookup failed" } });
  assert.match(errored.text(), /lookup failed/);

  const closed = mountSessionPane({
    slot: {
      id: 7,
      state: "ready",
      session: makeSession({ live: false, status: "closed", close_reason: "remote_eof" }),
    },
  });
  assert.ok(closed.byTestId("c2-session-closed"));
  assert.match(closed.text(), /remote_eof/);
  assert.equal(closed.byTestId("c2-kill-session"), undefined);

  const unavailable = mountSessionPane({
    slot: { id: 7, state: "ready", session: makeSession() },
    c2Enabled: false,
  });
  assert.ok(unavailable.text().includes(en.listenerDisabled));
  assert.ok(unavailable.text().includes(en.sessionDisabled));
  assert.equal(unavailable.byTestId("c2-terminal-host"), undefined);
});

test("live session pane uses xterm, chunks 64 KiB input, renders agent input display-only, and translates terminal errors", async () => {
  const env = mountSessionPane(
    { slot: { id: 7, state: "ready", session: makeSession() }, active: true, c2Enabled: true },
    { storage: { artifex_token: "fixture-jwt" } },
  );
  await env.flush();
  assert.equal(env.sockets.length, 1);
  const socket = env.sockets[0];
  assert.match(socket.url, /\/api\/c2\/sessions\/7\/terminal/);
  assert.match(socket.url, /token=fixture-jwt/);
  assert.equal(env.terminals.length, 1);
  const terminal = env.terminals[0];
  assert.equal(terminal.options.convertEol, true, "raw LF output renders as a proper newline");

  socket.emitMessage({ type: "ready", session_id: 7, task_id: 5, status: "active" });
  env.render();
  socket.emitMessage({
    type: "output",
    session_id: 7,
    data: Buffer.from("hello\n").toString("base64"),
  });
  env.render();
  assert.ok(
    terminal.writes.some((chunk) => typeof chunk !== "string" && Buffer.from(chunk).toString() === "hello\n"),
  );

  socket.emitMessage({
    type: "terminal_input",
    source: "agent",
    session_id: 7,
    task_id: 5,
    data: Buffer.from("id\n").toString("base64"),
  });
  env.render();
  assert.ok(terminal.writes.includes("\u001b[36m"));
  assert.ok(
    terminal.writes.some((chunk) => typeof chunk !== "string" && Buffer.from(chunk).toString() === "id\n"),
  );
  assert.ok(env.byTestId("c2-agent-overlay"));
  assert.equal(socket.sent.length, 0, "agent input display event is never re-sent");

  terminal.emitData("ls -la\n");
  assert.equal(socket.sent.length, 1);
  let frame = JSON.parse(socket.sent.at(-1));
  assert.equal(Buffer.from(frame.data, "base64").toString(), "ls -la\n");

  const big = "a".repeat(64 * 1024);
  const before = socket.sent.length;
  terminal.emitData(big);
  const bigFrames = socket.sent.slice(before);
  assert.ok(bigFrames.length > 1);
  let total = 0;
  for (const raw of bigFrames) {
    assert.ok(Buffer.byteLength(raw, "utf8") <= 64 * 1024);
    const parsed = JSON.parse(raw);
    const bytes = Buffer.from(parsed.data, "base64");
    total += bytes.length;
    assert.equal(bytes.toString(), "a".repeat(bytes.length));
  }
  assert.equal(total, big.length);

  socket.emitError();
  env.render();
  assert.ok(env.text().includes(en.terminalErrSocket));
  assert.equal(env.text().includes("terminal websocket error"), false);

  // A later disconnect replaces any earlier non-socket error instead of being masked.
  terminal.emitData("b".repeat(70 * 1024));
  env.render();
  assert.ok(env.text().includes("Input exceeds the 65536-byte limit."));
  socket.emitClose({ code: 1009, reason: "killed", wasClean: false });
  env.render();
  assert.ok(env.text().includes(en.terminalErrConnectionClosed));
  assert.ok(env.text().includes("killed"));
  assert.equal(env.text().includes("Input exceeds the 65536-byte limit."), false);

  // A blocked localStorage read must not stop the live terminal from mounting.
  const blocked = mountSessionPane(
    { slot: { id: 7, state: "ready", session: makeSession() }, active: true, c2Enabled: true },
    { blockedStorage: true },
  );
  await blocked.flush();
  assert.equal(blocked.sockets.length, 1);
  assert.match(blocked.sockets[0].url, /\/api\/c2\/sessions\/7\/terminal/);
  assert.equal(blocked.sockets[0].url.includes("token="), false);
});

test("rail status is neutral without agent activity and reflects lease/stop/paused hints", () => {
  const idle = mountRail({
    selectedId: 7,
    selectedSlot: { id: 7, state: "ready", session: makeSession() },
  });
  assert.equal(idle.byTestId("c2-rail-status").props.children, en.agentIdle);

  const activeLease = mountRail({
    selectedId: 7,
    selectedSlot: { id: 7, state: "ready", session: makeSession({ lease_holder: "agent" }) },
  });
  assert.equal(activeLease.byTestId("c2-rail-status").props.children, en.agentActive);

  const activeEvents = mountRail({
    selectedId: 7,
    selectedSlot: { id: 7, state: "ready", session: makeSession() },
    agentEvents: [{ sessionId: 7, taskId: 5, bytes: 2, preview: "id", at: 1 }],
  });
  assert.equal(activeEvents.byTestId("c2-rail-status").props.children, en.agentActive);

  const closedWithAgentHistory = mountRail({
    selectedId: 7,
    selectedSlot: {
      id: 7,
      state: "ready",
      session: makeSession({ live: false, status: "closed", lease_holder: "agent" }),
    },
    agentEvents: [{ sessionId: 7, taskId: 5, bytes: 2, preview: "id", at: 1 }],
  });
  assert.equal(closedWithAgentHistory.byTestId("c2-rail-status").props.children, en.agentIdle);

  const stopped = mountRail({
    selectedId: 7,
    selectedSlot: { id: 7, state: "ready", session: makeSession({ agent_stopped: true }) },
  });
  assert.equal(stopped.byTestId("c2-rail-status").props.children, en.agentStopped);
  assert.equal(stopped.byTestId("c2-stop-agent").props.disabled, true);
  assert.equal(stopped.byTestId("c2-resume-agent").props.disabled, false);

  const paused = mountRail({
    selectedId: 7,
    selectedSlot: { id: 7, state: "ready", session: makeSession() },
    pausedHint: true,
  });
  assert.equal(paused.byTestId("c2-rail-status").props.children, en.agentPausedHint);
  assert.equal(paused.byTestId("c2-pause-hint").props["aria-pressed"], true);
});

// ---------------------------------------------------------------------------
// API request contract for the C2 endpoints used by the tested flows
// ---------------------------------------------------------------------------

test("C2 API helpers target the documented endpoints and token GET stays no-store", async () => {
  const requests = [];
  const module = { exports: {} };
  const source = readFileSync(new URL("./api.ts", import.meta.url), "utf8");
  vm.runInNewContext(
    ts.transpileModule(source, {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
    }).outputText,
    {
      module,
      exports: module.exports,
      window: {},
      localStorage: { getItem: () => "fixture-jwt" },
      URLSearchParams,
      require(name) {
        if (name === "@/i18n/request") {
          return {
            localizedFetch: async (url, init) => {
              requests.push({ url, init });
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  settings: makeSettings(),
                  listener: { running: false },
                  sessions: [],
                  count: 0,
                  token: "c2t_fixturetoken1234567890",
                  token_status: "active",
                  task_id: 5,
                  max_sessions: 4,
                  session_id: 5,
                  agent_stopped: true,
                  id: 5,
                }),
              };
            },
          };
        }
        if (name === "@/i18n/runtime") return { translate: (key) => key, localizedUrl: (url) => url };
        if (name === "@/lib/mock/enabled") return { MOCK: false };
        return {};
      },
    },
  );
  const { api } = module.exports;
  await api.c2.getToken(5);
  await api.c2.regenerateToken(5);
  await api.c2.revokeToken(5);
  await api.c2.stopAgent(5);
  await api.c2.resumeAgent(5);
  await api.c2.setLease(5, "browser");
  await api.c2.closeSession(5);
  await api.c2.saveTaskSettings(5, 4);
  await api.c2.saveSettings(makeSettings({ enabled: true }));
  await api.c2.startListener();
  await api.c2.stopListener();
  await api.c2.session(5);
  // Phase 2 helpers
  await api.c2.setOrigin(5, "manual");
  await api.c2.setAsset(5, 11);
  await api.c2.setFoothold(5, 21);
  await api.c2.setFindings(5, [77], [88]);
  await api.c2.createFinding(5, {
    name: "C2 RCE",
    vulnclass: "rce",
    severity: "medium",
    summary: "reverse shell",
    evidence: "id output",
  });
  await api.c2.setHints(5, "host-1");
  await api.footholds(5, { includeClosed: true, includeDetached: true, limit: 500 });
  await api.findingsPage({ page: 1, pageSize: 200, task: "5" });
  await api.taskAssets("5", "", 200, 0);
  await api.createConversation("pentest", "C2 session #7 · task #5", null, undefined, 7);

  const seen = requests.map((request) => ({
    url: request.url,
    method: (request.init?.method ?? "GET").toUpperCase(),
    body: request.init?.body ? JSON.parse(request.init.body) : null,
    cache: request.init?.cache,
  }));
  assert.deepEqual(
    seen.map((entry) => `${entry.method} ${entry.url}`),
    [
      "GET /api/c2/tasks/5/token",
      "POST /api/c2/tasks/5/token/regenerate",
      "POST /api/c2/tasks/5/token/revoke",
      "POST /api/c2/sessions/5/agent/stop",
      "POST /api/c2/sessions/5/agent/resume",
      "POST /api/c2/sessions/5/lease",
      "POST /api/c2/sessions/5/close",
      "PUT /api/c2/tasks/5/settings",
      "PUT /api/c2/settings",
      "POST /api/c2/listeners/start",
      "POST /api/c2/listeners/stop",
      "GET /api/c2/sessions/5",
      "POST /api/c2/sessions/5/origin",
      "POST /api/c2/sessions/5/asset",
      "POST /api/c2/sessions/5/foothold",
      "POST /api/c2/sessions/5/findings",
      "POST /api/c2/sessions/5/create-finding",
      "POST /api/c2/sessions/5/hints",
      "GET /api/footholds?task_id=5&include_closed=1&include_detached=1&limit=500",
      "GET /api/exploration/findings?task_id=5&page=1&limit=200",
      "GET /api/assets?task_id=5&type=&limit=200&offset=0",
      "POST /api/conversations",
    ],
  );
  assert.equal(seen[0].cache, "no-store");
  assert.deepEqual(seen[5].body, { lease_holder: "browser" });
  assert.deepEqual(seen[7].body, { max_sessions: 4 });
  assert.equal(seen[8].body.enabled, true);
  assert.deepEqual(seen[12].body, { origin: "manual" });
  assert.deepEqual(seen[13].body, { asset_id: 11 });
  assert.deepEqual(seen[14].body, { foothold_id: 21 });
  assert.deepEqual(seen[15].body, { attach: [77], detach: [88] });
  assert.deepEqual(seen[16].body, {
    name: "C2 RCE",
    vulnclass: "rce",
    severity: "medium",
    summary: "reverse shell",
    evidence: "id output",
  });
  assert.deepEqual(seen[17].body, { peer_hostname_hint: "host-1" });
  assert.deepEqual(seen[21].body, {
    agent_key: "pentest",
    title: "C2 session #7 · task #5",
    llm_profile_id: null,
    c2_session_id: 7,
  });
});

// ---------------------------------------------------------------------------
// Phase 2: linkage/triage panel + operator chat watch mode
// ---------------------------------------------------------------------------

const LINKAGE_ASSETS = [
  { id: 11, type: "ip", ip: "10.0.0.9", task_ids: [5] },
  { id: 12, type: "ip", ip: "10.0.0.8", task_ids: [6] },
];
const LINKAGE_FOOTHOLDS = [
  { id: 21, task_id: 5, asset_id: 11, label: "fh-a", ip: "10.0.0.9", status: "active" },
  { id: 22, task_id: 6, asset_id: null, label: "fh-b", ip: "10.0.0.10", status: "active" },
];
const LINKAGE_FINDINGS = [
  { id: "77", finding_id: "77", vulnclass: "rce", name: "Web RCE", severity: "high", status: "pending", assets: [] },
];

test("linkage panel loads task-scoped pools and shows pending/unlinked warnings", async () => {
  const envRec = mountLinkagePanel(
    {},
    {
      session: makeSession({ id: 7, task_id: 5, origin: "unknown", asset_id: null, finding_ids: [] }),
      assets: LINKAGE_ASSETS,
      footholds: LINKAGE_FOOTHOLDS,
      findings: LINKAGE_FINDINGS,
    },
  );
  const env = envRec;
  await env.flush();
  assert.equal(callsOf(env, "taskAssets")[0].args[0], "5");
  assert.equal(callsOf(env, "footholds")[0].args[0], 5);
  assert.deepEqual(
    {
      includeClosed: callsOf(env, "footholds")[0].args[1].includeClosed,
      includeDetached: callsOf(env, "footholds")[0].args[1].includeDetached,
      limit: callsOf(env, "footholds")[0].args[1].limit,
    },
    { includeClosed: true, includeDetached: true, limit: 500 },
  );
  const findingsCall = callsOf(env, "findingsPage")[0];
  assert.equal(findingsCall.args[0].task, "5");
  assert.equal(findingsCall.args[0].page, 1);
  assert.equal(findingsCall.args[0].pageSize, 200);
  const warnings = env.byTestId("c2-linkage-warnings");
  assert.ok(warnings, "warnings block renders");
  const text = env.text();
  assert.match(text, /Pending triage/);
  assert.match(text, /unlinked_asset/);
  assert.match(text, /10\.0\.0\.9/);
  assert.doesNotMatch(text, /10\.0\.0\.8/); // asset 12 belongs to task 6
  assert.match(text, /fh-a/);
  assert.doesNotMatch(text, /fh-b/); // foothold 22 belongs to task 6
  assert.match(text, /Web RCE/);
});

test("linkage origin validates rce finding requirement, attach enables rce and logs origin_change", async () => {
  const envRec = mountLinkagePanel(
    {},
    {
      session: makeSession({ id: 7, task_id: 5, origin: "unknown", asset_id: null, finding_ids: [] }),
      assets: LINKAGE_ASSETS,
      footholds: LINKAGE_FOOTHOLDS,
      findings: LINKAGE_FINDINGS,
    },
  );
  const env = envRec;
  await env.flush();

  env.byTestId("c2-linkage-origin-select").props.onChange({ target: { value: "rce" } });
  env.render();
  env.byTestId("c2-linkage-origin-save").props.onClick();
  await env.flush();
  assert.match(env.text(), /origin=rce requires at least one linked same-task finding/);
  assert.equal(callsOf(env, "setOrigin").length, 0);

  env.byTestId("c2-linkage-finding-select").props.onChange({ target: { value: "77" } });
  env.render();
  env.byTestId("c2-linkage-finding-attach").props.onClick();
  await env.flush();
  const attach = callsOf(env, "setFindings");
  assert.equal(attach.length, 1);
  assert.equal(JSON.stringify(attach[0].args), JSON.stringify([7, [77], []]));
  assert.equal(
    JSON.stringify(envRec.logs[0]),
    JSON.stringify({ action: "findings_change", meta: { session_id: 7, attach: [77], detach: [] } }),
  );
  assert.equal(envRec.updates.at(-1).finding_ids[0], 77);

  // Parent re-renders with the updated session DTO; rce now validates.
  env.setProps({ session: envRec.updates.at(-1) });
  env.byTestId("c2-linkage-origin-select").props.onChange({ target: { value: "rce" } });
  env.render();
  env.byTestId("c2-linkage-origin-save").props.onClick();
  await env.flush();
  const originCalls = callsOf(env, "setOrigin");
  assert.equal(originCalls.length, 1);
  assert.deepEqual(originCalls[0].args, [7, "rce"]);
  assert.equal(envRec.logs.at(-1).action, "origin_change");
});

test("linkage foothold mismatch warning, hint validation, and create-finding flow", async () => {
  const envRec = mountLinkagePanel(
    {},
    {
      session: makeSession({ id: 7, task_id: 5, asset_id: 99, foothold_id: 21, origin: "foothold", finding_ids: [] }),
      assets: LINKAGE_ASSETS,
      footholds: LINKAGE_FOOTHOLDS,
      findings: LINKAGE_FINDINGS,
    },
  );
  const env = envRec;
  await env.flush();
  assert.match(env.text(), /Linked foothold points at a different asset/);

  env.byTestId("c2-linkage-hint-input").props.onChange({ target: { value: "x".repeat(256) } });
  env.render();
  env.byTestId("c2-linkage-hint-save").props.onClick();
  await env.flush();
  assert.match(env.text(), /peer_hostname_hint exceeds 255 characters/);
  assert.equal(callsOf(env, "setHints").length, 0);

  env.byTestId("c2-linkage-hint-input").props.onChange({ target: { value: "bad\tname" } });
  env.render();
  env.byTestId("c2-linkage-hint-save").props.onClick();
  await env.flush();
  assert.match(env.text(), /peer_hostname_hint contains control characters/);
  assert.equal(callsOf(env, "setHints").length, 0);

  env.byTestId("c2-linkage-hint-input").props.onChange({ target: { value: "  host-1  " } });
  env.render();
  env.byTestId("c2-linkage-hint-save").props.onClick();
  await env.flush();
  assert.deepEqual(callsOf(env, "setHints")[0].args, [7, "host-1"]);

  env.byTestId("c2-linkage-create-name").props.onChange({ target: { value: "C2 RCE" } });
  env.byTestId("c2-linkage-create-class").props.onChange({ target: { value: "rce" } });
  env.byTestId("c2-linkage-create-summary").props.onChange({ target: { value: "reverse shell" } });
  env.byTestId("c2-linkage-create-evidence").props.onChange({ target: { value: "id output" } });
  env.render();
  env.byTestId("c2-linkage-create-submit").props.onClick();
  await env.flush();
  const created = callsOf(env, "createFinding");
  assert.equal(created.length, 1);
  assert.deepEqual(created[0].args[0], 7);
  assert.equal(
    JSON.stringify(created[0].args[1]),
    JSON.stringify({
      name: "C2 RCE",
      vulnclass: "rce",
      severity: "medium",
      summary: "reverse shell",
      evidence: "id output",
    }),
  );
  assert.ok(callsOf(env, "session").length >= 1, "reloads session after create-finding");
  assert.match(env.text(), /Finding #501 created and linked/);
  // The new finding is appended to the attach pool instead of forcing a full refetch.
  assert.match(env.text(), /C2 RCE/);
  const createLog = envRec.logs.find((l) => l.action === "finding_create");
  assert.ok(createLog, "finding_create activity logged");
  assert.equal(createLog.meta.session_id, 7);
  assert.equal(createLog.meta.finding_id, 501);
  assert.equal(createLog.meta.status, "pending");
});

test("linkage panel treats a wire foothold asset_id of 0 as no linked asset", async () => {
  const env = mountLinkagePanel(
    {},
    {
      session: makeSession({ id: 7, task_id: 5, asset_id: 99, foothold_id: 23, origin: "foothold", finding_ids: [] }),
      assets: LINKAGE_ASSETS,
      footholds: [{ id: 23, task_id: 5, asset_id: 0, label: "fh-noasset", ip: "10.0.0.10", status: "active" }],
      findings: [],
    },
  );
  await env.flush();
  assert.doesNotMatch(env.text(), /Linked foothold points at a different asset/);
  assert.match(env.text(), /fh-noasset/);
});

test("chat pane starts a session-bound conversation with the pentest agent", async () => {
  const env = mountChatPane({}, { session: makeSession({ id: 7, task_id: 5 }), conversations: [] });
  await env.flush();
  const start = env.byTestId("c2-chat-start");
  assert.ok(start, "Start chat shown when no bound conversation exists");
  start.props.onClick();
  await env.flush();
  const created = callsOf(env, "createConversation");
  assert.equal(created.length, 1);
  assert.deepEqual(created[0].args, ["pentest", "C2 session #7 · task #5", null, undefined, 7]);
  assert.ok(env.byTestId("c2-chat-input"), "composer renders after conversation creation");
  assert.match(env.text(), /Bound to session #7 · task #5/);
});

test("chat pane reuses a bound conversation, polls messages, and resumes a stopped agent before sending", async () => {
  const order = [];
  const env = mountChatPane(
    {},
    {
      session: makeSession({ id: 7, task_id: 5, agent_stopped: true }),
      conversations: [
        { id: 3, title: "unrelated", c2_session_id: null },
        { id: 88, title: "C2 session #7 · task #5", c2_session_id: 7, c2_task_id: 5 },
      ],
      conversationMessages: {
        items: [{ seq: 1, worker: "mainagent", ts: "2026-01-01T00:00:00Z", kind: "assistant", summary: "watching" }],
        cursor: 1,
        running: false,
      },
      api: {
        resumeAgent: async (id) => {
          order.push(["resume", id]);
          return { session_id: id, agent_stopped: false };
        },
        sendConversationMessage: async (id, message) => {
          order.push(["send", id, message]);
          return { status: "queued" };
        },
        stopAgent: async (id) => {
          order.push(["stop", id]);
          return { session_id: id, agent_stopped: true };
        },
      },
    },
  );
  await env.flush();
  assert.equal(callsOf(env, "createConversation").length, 0);
  const stub = env.byTestId("c2-chat-transcript-stub");
  assert.ok(stub, "Transcript component is reused for conversation rendering");
  assert.equal(stub.props["data-count"], "1");
  assert.equal(stub.props["data-conversation"], "88");
  assert.match(env.text(), /Agent is stopped for this session/);

  env.byTestId("c2-chat-input").props.onChange({ target: { value: "  run id  " } });
  env.render();
  env.byTestId("c2-chat-send").props.onClick();
  await env.flush();
  assert.deepEqual(order[0], ["resume", 7]);
  assert.deepEqual(order[1], ["send", 88, "run id"]);
  assert.deepEqual(env.stoppedCalls.at(-1), [7, false]);

  // Parent re-renders with the resumed DTO; stop-agent is available again.
  env.setProps({ session: makeSession({ id: 7, task_id: 5, agent_stopped: false }) });
  const stopBtn = env.byTestId("c2-chat-stop-agent");
  stopBtn.props.onClick();
  await env.flush();
  assert.deepEqual(order[2], ["stop", 7]);
  assert.deepEqual(env.stoppedCalls.at(-1), [7, true]);
  env.setProps({ session: makeSession({ id: 7, task_id: 5, agent_stopped: true }) });
  assert.ok(env.byTestId("c2-chat-resume-agent"), "button switches to Resume agent after stop");
});

test("chat pane exposes session controls while open and avoids double-submit from IME/Shift+Enter", async () => {
  const actions = [];
  let sends = 0;
  const env = mountChatPane(
    {
      onTogglePause: () => actions.push("pause"),
      onTakeOver: () => actions.push("takeover"),
      onKillRequest: () => actions.push("kill"),
    },
    {
      session: makeSession({ id: 7, task_id: 5 }),
      conversations: [{ id: 88, title: "C2 session #7 · task #5", c2_session_id: 7, c2_task_id: 5 }],
      api: {
        sendConversationMessage: async () => {
          sends += 1;
          return { status: "queued" };
        },
      },
    },
  );
  await env.flush();
  // Controls are available in the chat pane before any message is sent.
  assert.ok(env.byTestId("c2-chat-stop-agent"));
  env.byTestId("c2-pause-hint").props.onClick();
  env.byTestId("c2-takeover").props.onClick();
  env.byTestId("c2-rail-kill").props.onClick();
  assert.deepEqual(actions, ["pause", "takeover", "kill"]);

  const input = env.byTestId("c2-chat-input");
  input.props.onChange({ target: { value: "hello" } });
  env.render();
  let prevented = 0;
  const key = (extra) => ({
    key: "Enter",
    shiftKey: false,
    ctrlKey: false,
    metaKey: false,
    nativeEvent: {},
    preventDefault: () => {
      prevented += 1;
    },
    ...extra,
  });
  // IME composition and Shift+Enter must not submit.
  env.byTestId("c2-chat-input").props.onKeyDown(key({ nativeEvent: { isComposing: true } }));
  env.byTestId("c2-chat-input").props.onKeyDown(key({ nativeEvent: { keyCode: 229 } }));
  env.byTestId("c2-chat-input").props.onKeyDown(key({ shiftKey: true }));
  await env.flush();
  assert.equal(sends, 0);
  env.byTestId("c2-chat-input").props.onKeyDown(key({}));
  await env.flush();
  assert.equal(sends, 1);
  assert.ok(prevented >= 1);
});

test("chat pane shows load error with retry and no empty start card", async () => {
  let fail = true;
  const env = mountChatPane(
    {},
    {
      session: makeSession({ id: 7, task_id: 5 }),
      api: {
        conversations: async () => {
          if (fail) throw new Error("");
          return [{ id: 88, title: "C2 session #7 · task #5", c2_session_id: 7, c2_task_id: 5 }];
        },
      },
    },
  );
  await env.flush();
  assert.ok(env.byTestId("c2-chat-error"));
  assert.equal(env.byTestId("c2-chat-start"), undefined);
  const retry = env.byTestId("c2-chat-retry");
  assert.ok(retry, "retry button rendered");
  fail = false;
  retry.props.onClick();
  await env.flush();
  assert.ok(env.byTestId("c2-chat-conv-title"));
  assert.equal(env.byTestId("c2-chat-retry"), undefined);
});

test("chat pane disables composer and actions for a closed session", async () => {
  const env = mountChatPane(
    {},
    {
      session: makeSession({ id: 7, task_id: 5, live: false, status: "closed" }),
      conversations: [{ id: 88, title: "C2 session #7 · task #5", c2_session_id: 7, c2_task_id: 5 }],
    },
  );
  await env.flush();
  assert.ok(env.byTestId("c2-chat-closed-note"));
  assert.equal(env.byTestId("c2-chat-input").props.disabled, true);
  assert.equal(env.byTestId("c2-chat-send").props.disabled, true);
  assert.equal(env.byTestId("c2-takeover").props.disabled, true);
  assert.equal(env.byTestId("c2-rail-kill").props.disabled, true);
  assert.equal(env.byTestId("c2-chat-stop-agent").props.disabled, true);
  assert.equal(env.byTestId("c2-pause-hint").props.disabled, true);
});

test("chat pane clears a transient polling error after a successful tick", async () => {
  let fail = true;
  const env = mountChatPane(
    {},
    {
      session: makeSession({ id: 7, task_id: 5 }),
      conversations: [{ id: 88, title: "C2 session #7 · task #5", c2_session_id: 7, c2_task_id: 5 }],
      api: {
        conversationMessages: async () => {
          if (fail) throw new Error("");
          return { items: [], cursor: 0, running: false };
        },
      },
    },
  );
  await env.flush();
  assert.ok(env.byTestId("c2-chat-error"));
  fail = false;
  const poll = env.timers.find((t) => t.interval && !t.cleared);
  assert.ok(poll, "poll interval scheduled");
  poll.fn();
  await env.flush();
  assert.equal(env.byTestId("c2-chat-error"), undefined);
});

test("phone peek chat toggle expands the drawer and toggles chat", async () => {
  let snaps = 0;
  let toggles = 0;
  const env = mountRail({
    tier: "phone",
    snap: "peek",
    viewportHeight: 844,
    onSnapChange: (snap) => {
      if (snap === "half") snaps += 1;
    },
    onToggleChat: () => {
      toggles += 1;
    },
  });
  env.byTestId("c2-phone-chat-toggle").props.onClick();
  assert.equal(snaps, 1);
  assert.equal(toggles, 1);
});

test("chat pane rejects stale conversations response after switching session", async () => {
  const resolvers = [];
  const env = mountChatPane(
    {},
    {
      session: makeSession({ id: 7, task_id: 5 }),
      api: {
        conversations: () => new Promise((resolve) => resolvers.push(resolve)),
      },
    },
  );
  env.render();
  assert.equal(resolvers.length, 1);
  env.setProps({ session: makeSession({ id: 8, task_id: 5 }) });
  env.render();
  assert.equal(resolvers.length, 2);
  // Old session response arrives after the switch and must be dropped.
  resolvers[0]([{ id: 88, title: "old", c2_session_id: 7, c2_task_id: 5 }]);
  await env.flush();
  assert.equal(env.byTestId("c2-chat-conv-title"), undefined);
  resolvers[1]([]);
  await env.flush();
  assert.ok(env.byTestId("c2-chat-start"));
});

test("rail chat toggle shows the embedded chat pane and a back control", async () => {
  let toggled = 0;
  const env = mountRail(
    {
      selectedId: 7,
      selectedSlot: { id: 7, state: "ready", session: makeSession({ id: 7 }) },
      chatPane: { type: "div", props: { "data-testid": "c2-chat-slot" } },
      onToggleChat: () => {
        toggled += 1;
      },
    },
    {},
  );
  env.byTestId("c2-rail-chat-toggle").props.onClick();
  assert.equal(toggled, 1);
  env.setProps({ chatOpen: true });
  assert.ok(env.byTestId("c2-rail-chat-view"));
  assert.ok(env.byTestId("c2-chat-slot"));
  assert.ok(env.byTestId("c2-rail-chat-back"));
});

test("linkage panel ignores findings without finding_id and honours detached footholds", async () => {
  const env = mountLinkagePanel(
    {},
    {
      session: makeSession({ id: 7, task_id: 5, asset_id: 11, foothold_id: 21, origin: "foothold", finding_ids: [] }),
      assets: LINKAGE_ASSETS,
      footholds: [
        ...LINKAGE_FOOTHOLDS,
        { id: 24, task_id: 0, asset_id: null, label: "fh-detached", ip: "10.0.0.20", status: "active" },
      ],
      findings: [
        { id: "9001", vulnclass: "node-only", severity: "high", status: "open", assets: [{ id: "11" }] },
        { id: "77", finding_id: "77", name: "Real RCE", vulnclass: "rce", severity: "high", status: "pending", assets: [{ id: "11" }] },
      ],
    },
  );
  await env.flush();
  assert.doesNotMatch(env.text(), /node-only/);
  assert.match(env.text(), /Real RCE/);
  assert.match(env.text(), /fh-detached/);
  assert.doesNotMatch(env.text(), /A linked finding's assets do not include the session asset/);
});

test("linkage warnings flag a linked finding whose assets omit the session asset", async () => {
  const env = mountLinkagePanel(
    {},
    {
      session: makeSession({ id: 7, task_id: 5, asset_id: 11, foothold_id: 21, origin: "foothold", finding_ids: [77] }),
      assets: LINKAGE_ASSETS,
      footholds: LINKAGE_FOOTHOLDS,
      findings: [{ ...LINKAGE_FINDINGS[0], assets: [{ id: "99" }] }],
    },
  );
  await env.flush();
  assert.match(env.text(), /A linked finding's assets do not include the session asset/);
});
