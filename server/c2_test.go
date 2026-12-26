package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sebastianmkk/artifex/c2listener"
	"github.com/sebastianmkk/artifex/db"
	"github.com/sebastianmkk/artifex/sandbox"
	"github.com/sebastianmkk/artifex/sandbox/egress"
)

type c2LockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *c2LockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *c2LockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fakeC2Sandbox struct {
	cancel    context.CancelFunc
	appLn     net.Listener
	addr      string
	closed    chan struct{}
	closeOnce sync.Once
}

func (f *fakeC2Sandbox) Close(ctx context.Context) error {
	f.closeOnce.Do(func() {
		f.cancel()
		_ = f.appLn.Close()
		close(f.closed)
	})
	return nil
}

type fakeC2SandboxCtl struct {
	mu               sync.Mutex
	starts           int
	failErr          error
	handles          []*fakeC2Sandbox
	handshakeTimeout time.Duration
}

func (c *fakeC2SandboxCtl) setHandshakeTimeout(d time.Duration) {
	c.mu.Lock()
	c.handshakeTimeout = d
	c.mu.Unlock()
}

func (c *fakeC2SandboxCtl) setFail(err error) {
	c.mu.Lock()
	c.failErr = err
	c.mu.Unlock()
}

func (c *fakeC2SandboxCtl) startCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.starts
}

func (c *fakeC2SandboxCtl) last() *fakeC2Sandbox {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.handles) == 0 {
		return nil
	}
	return c.handles[len(c.handles)-1]
}

func installFakeC2Sandbox(t *testing.T, m *c2Manager) *fakeC2SandboxCtl {
	t.Helper()
	ctl := &fakeC2SandboxCtl{}
	m.listenerAuthTimeout = 5 * time.Second
	m.idleCheckInterval = time.Hour
	m.pingInterval = time.Hour
	m.sandboxConfig = func() sandbox.Config {
		return sandbox.Config{Mode: sandbox.ModeDocker, Image: "fake-image"}
	}
	m.sandboxStart = func(ctx context.Context, cfg sandbox.Config, opts sandbox.C2ListenerOptions) (c2SandboxHandle, error) {
		ctl.mu.Lock()
		ctl.starts++
		fail := ctl.failErr
		hsTimeout := ctl.handshakeTimeout
		ctl.mu.Unlock()
		if fail != nil {
			return nil, fail
		}
		secretRaw, err := os.ReadFile(filepath.Join(opts.RuntimeDir, "secret"))
		if err != nil {
			return nil, err
		}
		secret := strings.TrimSpace(string(secretRaw))
		lctx, cancel := context.WithCancel(context.Background())
		addrCh := make(chan string, 1)
		runDone := make(chan error, 1)
		go func() {
			runDone <- c2listener.Run(lctx, c2listener.Config{
				ControlNetwork:   "unix",
				ControlAddr:      filepath.Join(opts.RuntimeDir, "control.sock"),
				Secret:           secret,
				ListenAddr:       "127.0.0.1:0",
				HandshakeTimeout: hsTimeout,
				OnAddress:        func(a net.Addr) { addrCh <- a.String() },
			})
		}()
		var laddr string
		select {
		case laddr = <-addrCh:
		case err := <-runDone:
			cancel()
			return nil, err
		case <-time.After(5 * time.Second):
			cancel()
			return nil, errors.New("fake c2 listener startup timeout")
		}
		fs := &fakeC2Sandbox{cancel: cancel, appLn: opts.AppListener, addr: laddr, closed: make(chan struct{})}
		go func() { _ = egress.RelayListener(opts.AppListener, laddr) }()
		go func() { <-runDone }()
		ctl.mu.Lock()
		ctl.handles = append(ctl.handles, fs)
		ctl.mu.Unlock()
		return fs, nil
	}
	return ctl
}

type c2TestEnv struct {
	t   *testing.T
	s   *Server
	h   http.Handler
	jwt string
	m   *c2Manager
	ctl *fakeC2SandboxCtl
}

func newC2TestEnv(t *testing.T) *c2TestEnv {
	t.Helper()
	s := keyTestServer(t)
	m := s.ensureC2()
	ctl := installFakeC2Sandbox(t, m)
	t.Cleanup(func() {
		if s.c2 != nil {
			s.c2.Close()
		}
	})
	jwt, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return &c2TestEnv{t: t, s: s, h: s.Handler(), jwt: jwt, m: m, ctl: ctl}
}

func (e *c2TestEnv) req(method, path, body string, opts ...func(*http.Request)) *httptest.ResponseRecorder {
	return e.reqToken(method, path, body, e.jwt, opts...)
}

func (e *c2TestEnv) reqToken(method, path, body, token string, opts ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for _, opt := range opts {
		opt(r)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *c2TestEnv) mustJSON(w *httptest.ResponseRecorder, want int, out any) {
	e.t.Helper()
	if w.Code != want {
		e.t.Fatalf("status = %d want %d body=%s", w.Code, want, w.Body.String())
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			e.t.Fatalf("decode response: %v body=%s", err, w.Body.String())
		}
	}
}

func c2FreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func (e *c2TestEnv) configureAndStart(t *testing.T) int {
	t.Helper()
	port := c2FreePort(t)
	w := e.req("PUT", "/api/c2/settings", fmt.Sprintf(`{"listen_port":%d}`, port))
	e.mustJSON(w, 200, nil)
	w = e.req("POST", "/api/c2/listeners/start", "")
	if w.Code != 200 {
		t.Fatalf("start listener: %d %s", w.Code, w.Body.String())
	}
	return port
}

type c2TestTask struct {
	ID string
	N  int64
}

func (e *c2TestEnv) createTask(t *testing.T, desc string) c2TestTask {
	t.Helper()
	task, err := e.s.m.CreateTask(desc, "goal "+desc, nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	var n int64
	if _, err := fmt.Sscan(task.ID, &n); err != nil {
		t.Fatalf("non-numeric task id %q: %v", task.ID, err)
	}
	return c2TestTask{ID: task.ID, N: n}
}

func (e *c2TestEnv) taskToken(t *testing.T, taskID int64) string {
	t.Helper()
	tok, err := e.m.pg.GetC2TaskToken(taskID)
	if err != nil {
		t.Fatalf("GetC2TaskToken(%d): %v", taskID, err)
	}
	return tok
}

func (e *c2TestEnv) waitActive(t *testing.T, taskID int64, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if e.m.activeSessionsForTask(taskID) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("active sessions for task %d = %d, want %d", taskID, e.m.activeSessionsForTask(taskID), want)
}

func (e *c2TestEnv) connectTarget(t *testing.T, port int, payload []byte) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatalf("dial c2 listener: %v", err)
	}
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("write target payload: %v", err)
		}
	}
	return conn
}

func (e *c2TestEnv) handshakeSession(t *testing.T, port int, token string) (net.Conn, int64) {
	t.Helper()
	before := map[int64]bool{}
	e.m.sessionsMu.Lock()
	for id := range e.m.sessions {
		before[id] = true
	}
	e.m.sessionsMu.Unlock()
	conn := e.connectTarget(t, port, []byte(token+"\n"))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rows, err := e.m.pg.ListC2Sessions(nil, 200)
		if err == nil {
			for _, row := range rows {
				if before[row.ID] {
					continue
				}
				if row.Status == "active" && e.m.getLiveSession(row.ID) != nil {
					return conn, row.ID
				}
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("no new active session appeared for token")
	return nil, 0
}

type wsMsg struct {
	Type        string `json:"type"`
	Data        string `json:"data"`
	Source      string `json:"source"`
	SessionID   int64  `json:"session_id"`
	TaskID      int64  `json:"task_id"`
	Status      string `json:"status"`
	CloseReason string `json:"close_reason"`
	Error       string `json:"error"`
}

func c2WSDial(t *testing.T, srv *httptest.Server, sessionID int64, token string, origin string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + fmt.Sprintf("/api/c2/sessions/%d/terminal", sessionID)
	if token != "" {
		u += "?token=" + url.QueryEscape(token)
	}
	h := http.Header{}
	if origin != "" {
		h.Set("Origin", origin)
	}
	return websocket.DefaultDialer.Dial(u, h)
}

func c2ReadWS(t *testing.T, conn *websocket.Conn) wsMsg {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	var msg wsMsg
	if err := conn.ReadJSON(&msg); err != nil {
		t.Fatalf("read ws message: %v", err)
	}
	return msg
}

func waitWSOutput(t *testing.T, conn *websocket.Conn, want int) []byte {
	t.Helper()
	var out []byte
	deadline := time.Now().Add(4 * time.Second)
	for len(out) < want && time.Now().Before(deadline) {
		msg := c2ReadWS(t, conn)
		if msg.Type == "output" {
			raw, err := decodeC2Base64(msg.Data)
			if err != nil {
				t.Fatalf("ws output base64: %v", err)
			}
			out = append(out, raw...)
			continue
		}
		if msg.Type == "status" && msg.Status == "closed" {
			break
		}
	}
	return out
}

func TestC2SettingsMetaValidationAndAuth(t *testing.T) {
	e := newC2TestEnv(t)

	// Defaults.
	var meta struct {
		Settings C2GlobalSettings `json:"settings"`
		Listener map[string]any   `json:"listener"`
		Limits   map[string]any   `json:"limits"`
	}
	w := e.req("GET", "/api/c2/meta", "")
	e.mustJSON(w, 200, &meta)
	if meta.Settings.Enabled || meta.Settings.ListenPort != 9001 || meta.Settings.TargetHost != "127.0.0.1" ||
		meta.Settings.TargetPort != 9001 || meta.Settings.GlobalMaxSessions != 512 || meta.Settings.IdleTimeoutSeconds != 10800 {
		t.Fatalf("unexpected defaults: %+v", meta.Settings)
	}
	if running, _ := meta.Listener["running"].(bool); running {
		t.Fatalf("listener should default to stopped: %v", meta.Listener)
	}

	// Invalid settings produce field-level errors.
	bad := []struct {
		body  string
		field string
		code  int
	}{
		{`{"listen_port":0}`, "listen_port", 400},
		{`{"listen_port":65536}`, "listen_port", 400},
		{`{"listen_port":8787}`, "listen_port", 400},
		{`{"listen_port":8788}`, "listen_port", 400},
		{`{"target_port":0}`, "target_port", 400},
		{`{"target_port":65536}`, "target_port", 400},
		{`{"target_host":"http://example.com"}`, "target_host", 400},
		{`{"target_host":"bad host"}`, "target_host", 400},
		{`{"target_host":"a:9001"}`, "target_host", 400},
		{`{"target_host":"-bad.example"}`, "target_host", 400},
		{`{"global_max_sessions":0}`, "global_max_sessions", 400},
		{`{"global_max_sessions":4097}`, "global_max_sessions", 400},
		{`{"idle_timeout_seconds":59}`, "idle_timeout_seconds", 400},
		{`{"idle_timeout_seconds":604801}`, "idle_timeout_seconds", 400},
		{`{"listen_host":"127.0.0.1"}`, "settings", 400},
		{`{"task_id":1}`, "settings", 400},
	}
	for _, tc := range bad {
		w = e.req("PUT", "/api/c2/settings", tc.body)
		if w.Code != tc.code {
			t.Fatalf("settings %s: code=%d body=%s", tc.body, w.Code, w.Body.String())
		}
		var got map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		if got["field"] != tc.field {
			t.Fatalf("settings %s: field=%v want %q body=%s", tc.body, got["field"], tc.field, w.Body.String())
		}
	}

	// Valid update persists every field.
	w = e.req("PUT", "/api/c2/settings", fmt.Sprintf(`{"enabled":false,"listen_port":%d,"target_host":"203.0.113.10","target_port":4444,"global_max_sessions":64,"idle_timeout_seconds":120}`, c2FreePort(t)))
	e.mustJSON(w, 200, nil)
	w = e.req("GET", "/api/c2/meta", "")
	e.mustJSON(w, 200, &meta)
	if meta.Settings.ListenPort == 9001 || meta.Settings.TargetHost != "203.0.113.10" || meta.Settings.TargetPort != 4444 ||
		meta.Settings.GlobalMaxSessions != 64 || meta.Settings.IdleTimeoutSeconds != 120 || meta.Settings.Enabled {
		t.Fatalf("settings not persisted: %+v", meta.Settings)
	}
	if meta.Limits["max_sessions_limit"].(float64) != 16 ||
		meta.Limits["scrollback_bytes"].(float64) != 256*1024 ||
		meta.Limits["transcript_bytes"].(float64) != 64*1024*1024 ||
		meta.Limits["handshake_deadline_secs"].(float64) != 5 {
		t.Fatalf("limits = %v", meta.Limits)
	}

	// Per-task settings: defaults via meta?task_id, validation, persistence.
	task := e.createTask(t, "c2-settings-task")
	taskIDStr := task.ID
	var taskMeta struct {
		Task struct {
			TaskID      int64  `json:"task_id"`
			MaxSessions int    `json:"max_sessions"`
			TokenStatus string `json:"token_status"`
		} `json:"task"`
	}
	w = e.req("GET", "/api/c2/meta?task_id="+taskIDStr, "")
	e.mustJSON(w, 200, &taskMeta)
	if taskMeta.Task.TaskID != task.N || taskMeta.Task.MaxSessions != db.C2DefaultMaxSessions || taskMeta.Task.TokenStatus != "active" {
		t.Fatalf("default task meta = %+v", taskMeta.Task)
	}
	for _, tc := range []struct {
		body  string
		field string
		code  int
	}{
		{`{}`, "max_sessions", 400},
		{`{"max_sessions":0}`, "max_sessions", 400},
		{`{"max_sessions":17}`, "max_sessions", 400},
		{`{"max_sessions":4,"task_id":1}`, "max_sessions", 400},
		{`{"global_max_sessions":4}`, "max_sessions", 400},
		{`not-json`, "max_sessions", 400},
	} {
		w = e.req("PUT", "/api/c2/tasks/"+taskIDStr+"/settings", tc.body)
		if w.Code != tc.code {
			t.Fatalf("task settings %s: code=%d body=%s", tc.body, w.Code, w.Body.String())
		}
		var got map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		if got["field"] != tc.field {
			t.Fatalf("task settings %s: field=%v want %q body=%s", tc.body, got["field"], tc.field, w.Body.String())
		}
	}
	w = e.req("PUT", "/api/c2/tasks/"+taskIDStr+"/settings", `{"max_sessions":16}`)
	e.mustJSON(w, 200, nil)
	w = e.req("GET", "/api/c2/meta?task_id="+taskIDStr, "")
	e.mustJSON(w, 200, &taskMeta)
	if taskMeta.Task.MaxSessions != 16 || taskMeta.Task.TokenStatus != "active" || taskMeta.Task.TaskID != task.N {
		t.Fatalf("task meta after PUT = %+v", taskMeta.Task)
	}
	w = e.req("PUT", "/api/c2/tasks/99999999/settings", `{"max_sessions":4}`)
	if w.Code != 404 {
		t.Fatalf("missing task settings code=%d body=%s", w.Code, w.Body.String())
	}
	w = e.req("GET", "/api/c2/meta?task_id=99999999", "")
	if w.Code != 404 {
		t.Fatalf("missing task meta code=%d body=%s", w.Code, w.Body.String())
	}

	// Auth: invalid/absent JWT -> 401.
	w = e.reqToken("GET", "/api/c2/meta", "", "")
	if w.Code != 401 {
		t.Fatalf("no auth meta code=%d", w.Code)
	}
	w = e.reqToken("GET", "/api/c2/meta", "", "bogus."+e.jwt)
	if w.Code != 401 {
		t.Fatalf("bad auth meta code=%d", w.Code)
	}

	// Task integration API keys are rejected by C2 APIs.
	w = e.req("POST", "/api/api-keys", `{"scopes":["tasks:read","tasks:write"]}`)
	var keyResp struct {
		Key string `json:"key"`
	}
	e.mustJSON(w, 201, &keyResp)
	if keyResp.Key == "" {
		t.Fatal("api key creation failed")
	}
	for _, mode := range []string{"header", "bearer"} {
		w = e.reqToken("GET", "/api/c2/meta", "", "")
		r := httptest.NewRequest("GET", "/api/c2/meta", nil)
		if mode == "header" {
			r.Header.Set("X-API-Key", keyResp.Key)
		} else {
			r.Header.Set("Authorization", "Bearer "+keyResp.Key)
		}
		rw := httptest.NewRecorder()
		e.h.ServeHTTP(rw, r)
		if rw.Code != 403 && rw.Code != 401 {
			t.Fatalf("api key %s meta code=%d body=%s", mode, rw.Code, rw.Body.String())
		}
	}
	_ = w

	// CSRF: cookie-auth mutation without Origin/Referer rejected; same-origin
	// accepted; Bearer exempt.
	cookie := func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "artifex_token", Value: e.jwt})
	}
	w = e.reqToken("POST", "/api/c2/tasks/"+task.ID+"/token/revoke", "", "", cookie)
	if w.Code != 403 {
		t.Fatalf("cookie mutate without origin code=%d body=%s", w.Code, w.Body.String())
	}
	w = e.reqToken("POST", "/api/c2/tasks/"+task.ID+"/token/revoke", "", "", cookie, func(r *http.Request) {
		r.Header.Set("Origin", "http://evil.example")
	})
	if w.Code != 403 {
		t.Fatalf("cookie mutate cross-origin code=%d body=%s", w.Code, w.Body.String())
	}
	w = e.reqToken("POST", "/api/c2/tasks/"+task.ID+"/token/regenerate", "", "", cookie, func(r *http.Request) {
		r.Header.Set("Origin", "http://example.com")
	})
	if w.Code != 200 {
		t.Fatalf("cookie mutate same-origin code=%d body=%s", w.Code, w.Body.String())
	}
	w = e.req("POST", "/api/c2/tasks/"+task.ID+"/token/regenerate", "")
	if w.Code != 200 {
		t.Fatalf("bearer mutate code=%d body=%s", w.Code, w.Body.String())
	}

	// Token GET uses Cache-Control: no-store and Pragma: no-cache.
	w = e.req("GET", "/api/c2/tasks/"+task.ID+"/token", "")
	if w.Code != 200 {
		t.Fatalf("token get code=%d body=%s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("token cache headers: %v", w.Header())
	}
}

func TestC2TokenAPIAndAudit(t *testing.T) {
	e := newC2TestEnv(t)
	task := e.createTask(t, "c2-token-api")
	idStr := task.ID

	// Creation hook issued a token; GET returns it and it matches DB hash.
	var tokResp struct {
		TaskID      int64  `json:"task_id"`
		Token       string `json:"token"`
		TokenStatus string `json:"token_status"`
	}
	w := e.req("GET", "/api/c2/tasks/"+idStr+"/token", "")
	e.mustJSON(w, 200, &tokResp)
	if tokResp.TaskID != task.N || !strings.HasPrefix(tokResp.Token, "c2t_") || tokResp.TokenStatus != "active" {
		t.Fatalf("token response = %+v", tokResp)
	}
	token1 := tokResp.Token
	if got, err := e.m.pg.LookupC2TaskByTokenHash(db.C2TokenHash(token1)); err != nil || got != task.N {
		t.Fatalf("lookup active token = %d err=%v", got, err)
	}
	// Every field present; ciphertext does not contain plaintext.
	var cipher, hash string
	if err := e.m.pg.QueryRow(`SELECT token_ciphertext, token_hash FROM c2_task_tokens WHERE task_id=$1`, task.ID).Scan(&cipher, &hash); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cipher, "enc:v1:") || strings.Contains(cipher, token1) || hash != db.C2TokenHash(token1) {
		t.Fatal("token at-rest representation invalid")
	}

	// Regenerate invalidates old token and returns a new one.
	w = e.req("POST", "/api/c2/tasks/"+idStr+"/token/regenerate", "")
	e.mustJSON(w, 200, &tokResp)
	if tokResp.Token == token1 || !strings.HasPrefix(tokResp.Token, "c2t_") {
		t.Fatalf("regenerated token = %q", tokResp.Token)
	}
	token2 := tokResp.Token
	if _, err := e.m.pg.LookupC2TaskByTokenHash(db.C2TokenHash(token1)); !errors.Is(err, db.ErrC2TokenInvalid) {
		t.Fatalf("old token still resolves: %v", err)
	}
	if got, err := e.m.pg.LookupC2TaskByTokenHash(db.C2TokenHash(token2)); err != nil || got != task.N {
		t.Fatalf("new token lookup = %d err=%v", got, err)
	}

	// Revoke: GET token returns 409 field token, meta reports revoked, lazy
	// backfill does not resurrect it.
	w = e.req("POST", "/api/c2/tasks/"+idStr+"/token/revoke", "")
	e.mustJSON(w, 200, nil)
	w = e.req("GET", "/api/c2/tasks/"+idStr+"/token", "")
	if w.Code != http.StatusConflict {
		t.Fatalf("revoked token GET code=%d body=%s", w.Code, w.Body.String())
	}
	var ferr map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &ferr)
	if ferr["field"] != "token" || !strings.Contains(fmt.Sprint(ferr["error"]), "revoked") {
		t.Fatalf("revoked token error = %v", ferr)
	}
	w = e.req("GET", "/api/c2/meta?task_id="+idStr, "")
	var meta struct {
		Task map[string]any `json:"task"`
	}
	e.mustJSON(w, 200, &meta)
	if meta.Task["token_status"] != "revoked" {
		t.Fatalf("meta token status = %v", meta.Task["token_status"])
	}
	if _, err := e.m.pg.LookupC2TaskByTokenHash(db.C2TokenHash(token2)); !errors.Is(err, db.ErrC2TokenInvalid) {
		t.Fatalf("revoked token lookup err=%v", err)
	}

	// Regenerate after revoke creates a working active token.
	w = e.req("POST", "/api/c2/tasks/"+idStr+"/token/regenerate", "")
	e.mustJSON(w, 200, &tokResp)
	if tokResp.TokenStatus != "active" || tokResp.Token == "" {
		t.Fatalf("post-revoke regenerate = %+v", tokResp)
	}

	// Lazy backfill: delete the token row, then GET token backfills it and logs
	// token_generate.
	if _, err := e.m.pg.Exec(`DELETE FROM c2_task_tokens WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	w = e.req("GET", "/api/c2/tasks/"+idStr+"/token", "")
	e.mustJSON(w, 200, &tokResp)
	if !strings.HasPrefix(tokResp.Token, "c2t_") || tokResp.TokenStatus != "active" {
		t.Fatalf("lazy backfill token = %+v", tokResp)
	}

	// Master key unavailable -> 503 field token, no plaintext fallback.
	savedVault := e.m.pg.CredentialVault()
	e.m.pg.SetCredentialVault(nil)
	w = e.req("GET", "/api/c2/tasks/"+idStr+"/token", "")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing vault token GET code=%d body=%s", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &ferr)
	if ferr["field"] != "token" || !strings.Contains(strings.ToLower(fmt.Sprint(ferr["error"])), "regenerate") {
		t.Fatalf("missing vault error = %v", ferr)
	}
	w = e.req("POST", "/api/c2/tasks/"+idStr+"/token/regenerate", "")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing vault regenerate code=%d body=%s", w.Code, w.Body.String())
	}
	e.m.pg.SetCredentialVault(savedVault)

	// Decryption failure (ciphertext from another task) -> 503 field token.
	other := e.createTask(t, "c2-token-other")
	var otherCipher string
	if err := e.m.pg.QueryRow(`SELECT token_ciphertext FROM c2_task_tokens WHERE task_id=$1`, other.N).Scan(&otherCipher); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.pg.Exec(`UPDATE c2_task_tokens SET token_ciphertext=$2 WHERE task_id=$1`, task.ID, otherCipher); err != nil {
		t.Fatal(err)
	}
	w = e.req("GET", "/api/c2/tasks/"+idStr+"/token", "")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("decrypt failure code=%d body=%s", w.Code, w.Body.String())
	}

	// Agent allowlist: pentester/mainagent allowed, others denied.
	if _, err := e.m.pg.GenerateC2TaskToken(task.N); err != nil {
		t.Fatalf("repair token: %v", err)
	}
	tok, err := e.m.TokenForAgent("pentester", task.N)
	if err != nil || tok == "" {
		t.Fatalf("pentester token: %q err=%v", tok, err)
	}
	if tok, err := e.m.TokenForAgent("mainagent", task.N); err != nil || tok == "" {
		t.Fatalf("mainagent token: %q err=%v", tok, err)
	}
	// The built-in solo pentest agent ("pentest") is the task-scoped pentester
	// agent key in ARTIFEX, so it must be allowed just like "pentester".
	if tok, err := e.m.TokenForAgent("pentest", task.N); err != nil || tok == "" {
		t.Fatalf("pentest token: %q err=%v", tok, err)
	}
	if _, err := e.m.TokenForAgent("planner", task.N); !errors.Is(err, ErrC2AgentDenied) {
		t.Fatalf("planner token err=%v", err)
	}
}

func TestC2FixedDefaults(t *testing.T) {
	if c2listener.MaxTokenLine != 512 {
		t.Fatalf("c2listener.MaxTokenLine = %d, want 512", c2listener.MaxTokenLine)
	}
	if c2listener.HandshakeDeadline != 5*time.Second {
		t.Fatalf("c2listener.HandshakeDeadline = %v, want 5s", c2listener.HandshakeDeadline)
	}
	if c2HandshakeDeadline != c2listener.HandshakeDeadline {
		t.Fatalf("c2HandshakeDeadline = %v, want %v", c2HandshakeDeadline, c2listener.HandshakeDeadline)
	}
	if c2ScrollbackCap != 256*1024 {
		t.Fatalf("c2ScrollbackCap = %d, want %d", c2ScrollbackCap, 256*1024)
	}
	if c2TranscriptCap != 64*1024*1024 {
		t.Fatalf("c2TranscriptCap = %d, want %d", c2TranscriptCap, 64*1024*1024)
	}
	if c2MaxWSFrame != 64*1024 {
		t.Fatalf("c2MaxWSFrame = %d, want %d", c2MaxWSFrame, 64*1024)
	}
	m := newC2Manager(&Server{m: &Manager{}})
	if m.maxTranscriptBytes != 64*1024*1024 {
		t.Fatalf("newC2Manager.maxTranscriptBytes = %d, want %d", m.maxTranscriptBytes, 64*1024*1024)
	}
	if m.scrollbackCap != 256*1024 {
		t.Fatalf("newC2Manager.scrollbackCap = %d, want %d", m.scrollbackCap, 256*1024)
	}
}

func TestC2NewLiveSessionFailsWhenTranscriptParentUncreatable(t *testing.T) {
	m := newC2Manager(&Server{m: &Manager{}})
	st := &c2ListenerState{}
	row := &db.C2Session{ID: 42, TaskID: 7, PeerAddr: "127.0.0.1:41000"}

	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(blocker, "tasks", "7", "42.log")

	live, err := m.newLiveSession(st, row, badPath, "c2t_testtoken")
	if err == nil {
		t.Fatal("expected error when transcript parent cannot be created, got nil")
	}
	if live != nil {
		t.Fatalf("expected nil live session on error, got %+v", live)
	}
	if got := m.getLiveSession(row.ID); got != nil {
		t.Fatalf("failed newLiveSession registered session %d in manager", row.ID)
	}
}
