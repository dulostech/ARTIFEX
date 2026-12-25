package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sebastianmkk/artifex/c2proto"
	"github.com/sebastianmkk/artifex/db"
)

func TestC2ListenerStartStopPortCollisionAndFailClosed(t *testing.T) {
	e := newC2TestEnv(t)
	port := c2FreePort(t)

	blocker, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	w := e.req("PUT", "/api/c2/settings", fmt.Sprintf(`{"listen_port":%d}`, port))
	e.mustJSON(w, 200, nil)

	w = e.req("POST", "/api/c2/listeners/start", "")
	if w.Code != http.StatusConflict {
		t.Fatalf("port collision code=%d body=%s", w.Code, w.Body.String())
	}
	var ferr map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &ferr)
	if ferr["field"] != "listen_port" {
		t.Fatalf("port collision field=%v body=%s", ferr["field"], w.Body.String())
	}
	if msg := fmt.Sprint(ferr["error"]); !strings.Contains(msg, fmt.Sprintf("port %d is already in use", port)) {
		t.Fatalf("port collision error=%q", msg)
	} else if !strings.Contains(msg, "server.test") && !strings.Contains(msg, "(pid ") {
		t.Logf("port owner not named in this environment: %q", msg)
	}
	if e.ctl.startCount() != 0 {
		t.Fatalf("failed port bind started a sandbox %d times", e.ctl.startCount())
	}
	// Failure leaves enabled=false and listener stopped.
	var meta struct {
		Settings C2GlobalSettings `json:"settings"`
		Listener map[string]any   `json:"listener"`
	}
	w = e.req("GET", "/api/c2/meta", "")
	e.mustJSON(w, 200, &meta)
	if meta.Settings.Enabled || meta.Listener["running"] == true {
		t.Fatalf("failure state meta settings=%+v listener=%v", meta.Settings, meta.Listener)
	}
	_ = blocker.Close()

	// Start succeeds once the port is free.
	w = e.req("POST", "/api/c2/listeners/start", "")
	if w.Code != 200 {
		t.Fatalf("start listener: %d %s", w.Code, w.Body.String())
	}
	if e.ctl.startCount() != 1 {
		t.Fatalf("starts = %d want 1", e.ctl.startCount())
	}
	handle := e.ctl.last()
	if handle == nil {
		t.Fatal("no fake sandbox handle recorded")
	}
	var startResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &startResp)
	if startResp["running"] != true || int(startResp["listen_port"].(float64)) != port {
		t.Fatalf("start response = %v", startResp)
	}
	// Idempotent start does not launch a second sandbox.
	w = e.req("POST", "/api/c2/listeners/start", "")
	if w.Code != 200 || e.ctl.startCount() != 1 {
		t.Fatalf("idempotent start code=%d starts=%d", w.Code, e.ctl.startCount())
	}
	w = e.req("GET", "/api/c2/meta", "")
	e.mustJSON(w, 200, &meta)
	if !meta.Settings.Enabled || meta.Listener["running"] != true {
		t.Fatalf("running meta settings=%+v listener=%v", meta.Settings, meta.Listener)
	}

	// Changing listen_port while running requires stopping first.
	w = e.req("PUT", "/api/c2/settings", fmt.Sprintf(`{"listen_port":%d}`, c2FreePort(t)))
	if w.Code != http.StatusConflict {
		t.Fatalf("change port while running code=%d body=%s", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &ferr)
	if ferr["field"] != "listen_port" || !strings.Contains(strings.ToLower(fmt.Sprint(ferr["error"])), "stop the listener") {
		t.Fatalf("change port error = %v", ferr)
	}

	// Stop listener: disables C2, closes sandbox/app listener/sessions, keeps token.
	task := e.createTask(t, "c2-stop-task")
	token := e.taskToken(t, task.N)
	conn, sid := e.handshakeSession(t, port, token)
	defer conn.Close()
	e.waitActive(t, task.N, 1)

	w = e.req("POST", "/api/c2/listeners/stop", "")
	if w.Code != 200 {
		t.Fatalf("stop listener code=%d body=%s", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &startResp)
	if startResp["running"] != false {
		t.Fatalf("stop response = %v", startResp)
	}
	select {
	case <-handle.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("sandbox handle was not closed on stop")
	}
	row, err := e.m.pg.GetC2Session(sid)
	if err != nil || row == nil || row.Status != "closed" || row.CloseReason != "listener_stopped" {
		t.Fatalf("session after stop = %+v err=%v", row, err)
	}
	w = e.req("GET", "/api/c2/meta", "")
	e.mustJSON(w, 200, &meta)
	if meta.Settings.Enabled || meta.Listener["running"] == true {
		t.Fatalf("stop meta settings=%+v listener=%v", meta.Settings, meta.Listener)
	}
	// Host app listener released.
	rebind, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		t.Fatalf("port not released after stop: %v", err)
	}
	_ = rebind.Close()
	// Task token kept across stop.
	w = e.req("GET", "/api/c2/tasks/"+task.ID+"/token", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), token) {
		t.Fatalf("token after stop code=%d body=%s", w.Code, w.Body.String())
	}

	// Fail-closed startup: sandbox error surfaces and leaves no enabled/listener.
	e.ctl.setFail(errors.New("podman unavailable"))
	w = e.req("POST", "/api/c2/listeners/start", "")
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "podman unavailable") {
		t.Fatalf("sandbox fail code=%d body=%s", w.Code, w.Body.String())
	}
	meta = struct {
		Settings C2GlobalSettings `json:"settings"`
		Listener map[string]any   `json:"listener"`
	}{}
	w = e.req("GET", "/api/c2/meta", "")
	e.mustJSON(w, 200, &meta)
	if meta.Settings.Enabled || meta.Listener["running"] == true {
		t.Fatalf("failed start meta settings=%+v listener=%v", meta.Settings, meta.Listener)
	}
	rebind, err = net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		t.Fatalf("port not released after failed start: %v", err)
	}
	_ = rebind.Close()
	e.ctl.setFail(nil)

	// Start re-validates persisted settings; invalid persisted port is a
	// field-level error, never a listener start.
	if err := e.m.pg.SetSetting(c2SettingListenPort, "0"); err != nil {
		t.Fatal(err)
	}
	w = e.req("POST", "/api/c2/listeners/start", "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid persisted settings start code=%d body=%s", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &ferr)
	if ferr["field"] != "listen_port" {
		t.Fatalf("invalid persisted settings error=%v", ferr)
	}
	if e.ctl.startCount() != 2 { // 1 successful + 1 failed sandbox; invalid settings never called sandbox
		t.Fatalf("starts after invalid settings = %d", e.ctl.startCount())
	}
}

func TestC2ListenerLossMarksSandboxLostAndCleansUp(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-loss-task")
	token := e.taskToken(t, task.N)
	conn, sid := e.handshakeSession(t, port, token)
	defer conn.Close()
	e.waitActive(t, task.N, 1)
	handle := e.ctl.last()

	// Simulate listener loss (control disconnect): cancel the in-process
	// listener; the server must mark sessions sandbox_lost, close the app relay
	// and surface listener-down.
	handle.cancel()
	deadline := time.Now().Add(3 * time.Second)
	var row *db.C2Session
	for time.Now().Before(deadline) {
		row, _ = e.m.pg.GetC2Session(sid)
		if row != nil && row.Status == "closed" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if row == nil || row.Status != "closed" || row.CloseReason != "sandbox_lost" {
		t.Fatalf("session after listener loss = %+v", row)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("target connection still open after listener loss")
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		meta := e.m.listenerSnapshot()
		if running, _ := meta["running"].(bool); !running {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if meta := e.m.listenerSnapshot(); meta["running"] == true {
		t.Fatalf("listener still reported running: %v", meta)
	}
	if e.m.c2Enabled() {
		t.Fatal("enabled flag not cleared after listener loss")
	}
	rebind, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		t.Fatalf("port not released after listener loss: %v", err)
	}
	_ = rebind.Close()
	// No automatic reconnect: start count unchanged and listener down.
	if e.ctl.startCount() != 1 {
		t.Fatalf("listener auto-restarted: starts=%d", e.ctl.startCount())
	}
	// Operator can start again after loss.
	w := e.req("POST", "/api/c2/listeners/start", "")
	if w.Code != 200 {
		t.Fatalf("restart after loss code=%d body=%s", w.Code, w.Body.String())
	}
	w = e.req("POST", "/api/c2/listeners/stop", "")
	e.mustJSON(w, 200, nil)
}

func TestC2ControlPlaneAuthPingAndWrongSecret(t *testing.T) {
	e := newC2TestEnv(t)
	e.m.pingInterval = 25 * time.Millisecond
	port := e.configureAndStart(t)
	e.m.mu.Lock()
	st := e.m.st
	e.m.mu.Unlock()
	if st == nil {
		t.Fatal("no listener state")
	}
	// Wrong control secret gets TypeControlError and closes; listener survives.
	var logBuf c2LockedLogBuffer
	oldWriter := log.Writer()
	log.SetOutput(&logBuf)
	conn, err := net.DialTimeout("unix", st.sockPath, 2*time.Second)
	if err != nil {
		log.SetOutput(oldWriter)
		t.Fatalf("dial control socket: %v", err)
	}
	if err := c2proto.WriteFrame(conn, c2proto.Frame{Type: c2proto.TypeControlAuth, Payload: []byte("wrong-secret")}); err != nil {
		log.SetOutput(oldWriter)
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	f, err := c2proto.ReadFrame(conn)
	if err != nil {
		log.SetOutput(oldWriter)
		t.Fatalf("read control error: %v", err)
	}
	if f.Type != c2proto.TypeControlError || !strings.Contains(string(f.Payload), "invalid control secret") {
		log.SetOutput(oldWriter)
		t.Fatalf("wrong secret response type=%d payload=%s", f.Type, f.Payload)
	}
	_ = conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(logBuf.String(), `"action":"listener_control_auth"`) {
		time.Sleep(10 * time.Millisecond)
	}
	log.SetOutput(oldWriter)
	if !strings.Contains(logBuf.String(), `"action":"listener_control_auth"`) ||
		!strings.Contains(logBuf.String(), `"result":"rejected"`) {
		t.Fatalf("wrong control secret not audited: %s", logBuf.String())
	}
	if e.m.listenerSnapshot()["running"] != true {
		t.Fatal("wrong secret disrupted the running listener")
	}
	// Duplicate correct-secret connection is closed (single persistent control conn).
	dup, err := net.DialTimeout("unix", st.sockPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c2proto.WriteFrame(dup, c2proto.Frame{Type: c2proto.TypeControlAuth, Payload: []byte(st.secret)})
	_ = dup.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2proto.ReadFrame(dup); err == nil {
		t.Fatal("duplicate control connection was accepted")
	}
	_ = dup.Close()
	// Ping/pong heartbeat keeps the connection alive and updates lastPong.
	before := st.lastPong.Load()
	time.Sleep(150 * time.Millisecond)
	after := st.lastPong.Load()
	if after <= before {
		t.Fatalf("pong did not refresh heartbeat: before=%d after=%d", before, after)
	}
	if e.m.listenerSnapshot()["running"] != true {
		t.Fatal("listener lost after heartbeats")
	}
	// The real listener is still authenticated and accepts target handshakes.
	task := e.createTask(t, "c2-control-ping")
	conn2, sid := e.handshakeSession(t, port, e.taskToken(t, task.N))
	defer conn2.Close()
	if e.m.getLiveSession(sid) == nil {
		t.Fatal("listener unusable after control-plane probes")
	}
	_ = e.m.writeSessionInput(e.m.getLiveSession(sid), []byte("ping-ok\n"), "browser")
	readTargetExact(t, conn2, []byte("ping-ok\n"))
	_ = e.req("POST", "/api/c2/listeners/stop", "")
}
