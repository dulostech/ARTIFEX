package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/sebastianmkk/artifex/agent"
	"github.com/sebastianmkk/artifex/db"
	"github.com/sebastianmkk/artifex/locale"
)

func c2ToolByName(t *testing.T, s *Server, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range s.c2Tools(locale.En) {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("c2 tool %q not found", name)
	return nil
}

func c2Invoke(t *testing.T, s *Server, ctx context.Context, name string, args map[string]any) actool.Result {
	t.Helper()
	in, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	res, err := c2ToolByName(t, s, name).Call(ctx, in, nil)
	if err != nil {
		t.Fatalf("%s call error: %v", name, err)
	}
	return res
}

func c2InvokeWrapped(t *testing.T, s *Server, ctx context.Context, agentKey, name string, args map[string]any) actool.Result {
	t.Helper()
	in, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	res, err := c2AgentScopedTool(agentKey, c2ToolByName(t, s, name)).Call(ctx, in, nil)
	if err != nil {
		t.Fatalf("%s call error: %v", name, err)
	}
	return res
}

func c2JSONMap(t *testing.T, res actool.Result) map[string]any {
	t.Helper()
	if res.IsError {
		t.Fatalf("expected ok result, got error: %s", res.Flatten())
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &m); err != nil {
		t.Fatalf("tool result is not JSON: %v (%s)", err, res.Flatten())
	}
	return m
}

func c2AgentTestCtx(taskID, sessionID int64, agentKey string) context.Context {
	ctx := agent.WithC2Scope(context.Background(), agent.C2Scope{TaskID: taskID, SessionID: sessionID})
	return withC2ToolAgentKey(ctx, agentKey)
}

func TestC2AgentToolAllowlistAndSeededBindings(t *testing.T) {
	e := newC2TestEnv(t)

	if got := len(e.s.c2Tools(locale.En)); got != len(c2ToolNames) {
		t.Fatalf("c2Tools count = %d want %d", got, len(c2ToolNames))
	}
	for _, name := range c2ToolNames {
		if !strings.HasPrefix(name, "c2_") {
			t.Fatalf("unexpected tool name %q", name)
		}
		c2ToolByName(t, e.s, name)
	}
	for _, k := range []string{"pentester", "pentest", "worker", "mainagent", "retester", "PENTESTER"} {
		if !c2AgentAllowlisted(k) {
			t.Fatalf("%q should be allowlisted", k)
		}
	}
	for _, k := range []string{"", "planner", "auto", "custom-agent", "reporter", "chain_analyst"} {
		if c2AgentAllowlisted(k) {
			t.Fatalf("%q should be denied", k)
		}
	}

	// Seeded rows: system tools bound to pentest/pentester, worker, mainagent, retester.
	e.s.seedC2Tools()
	rows, err := e.m.pg.ListTools()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if !isC2AgentToolName(row.Key) {
			continue
		}
		seen[row.Key] = true
		if !row.System {
			t.Fatalf("%s not seeded as system tool", row.Key)
		}
		bindings := row.Agents
		if len(bindings) != 5 {
			t.Fatalf("%s bindings = %v want 5", row.Key, bindings)
		}
		for _, want := range []string{"pentest", "pentester", "worker", "mainagent", "retester"} {
			found := false
			for _, b := range bindings {
				if b == want {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s binding missing %q (%v)", row.Key, want, bindings)
			}
		}
	}
	if len(seen) != len(c2ToolNames) {
		t.Fatalf("seeded c2 tools = %d want %d (%v)", len(seen), len(c2ToolNames), seen)
	}

	// The worker/retester backfill is one-time: an operator unbind must survive
	// a later seed pass.
	if _, err := e.m.pg.Exec(`UPDATE tools SET agents = agents - 'worker' WHERE key='c2_session_list'`); err != nil {
		t.Fatal(err)
	}
	e.s.seedC2Tools()
	rows, err = e.m.pg.ListTools()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Key != "c2_session_list" {
			continue
		}
		for _, b := range row.Agents {
			if b == "worker" {
				t.Fatalf("worker binding was re-added after operator unbind: %v", row.Agents)
			}
		}
	}

	// Denied without an agent key; allowed when stamped through the wrapper.
	task := e.createTask(t, "c2-agent-allow")
	ctx := agent.WithC2Scope(context.Background(), agent.C2Scope{TaskID: task.N})
	res := c2Invoke(t, e.s, ctx, "c2_session_list", map[string]any{})
	if !res.IsError || !strings.Contains(res.Flatten(), "allowlisted") {
		t.Fatalf("unwrapped call = %+v", res)
	}
	res = c2InvokeWrapped(t, e.s, ctx, "pentester", "c2_session_list", map[string]any{})
	m := c2JSONMap(t, res)
	if m["data_trust"] != "session_metadata" {
		t.Fatalf("list result = %v", m)
	}
	// Non-allowlisted agent is denied at the handler as well.
	res = c2InvokeWrapped(t, e.s, ctx, "planner", "c2_session_list", map[string]any{})
	if !res.IsError || !strings.Contains(res.Flatten(), "allowlisted") {
		t.Fatalf("planner call = %+v", res)
	}
	// Newly allowlisted task worker and finding retest agents are accepted.
	for _, key := range []string{"worker", "retester"} {
		res = c2InvokeWrapped(t, e.s, ctx, key, "c2_session_list", map[string]any{})
		m = c2JSONMap(t, res)
		if m["data_trust"] != "session_metadata" {
			t.Fatalf("%s list result = %v", key, m)
		}
	}
}

func TestC2AgentAnyTaskSessionAccess(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	taskA := e.createTask(t, "c2-agent-acl-a")
	taskB := e.createTask(t, "c2-agent-acl-b")
	connA, sidA := e.handshakeSession(t, port, e.taskToken(t, taskA.N))
	defer connA.Close()
	connB, sidB := e.handshakeSession(t, port, e.taskToken(t, taskB.N))
	defer connB.Close()

	// A chat bound to task A/session A drives task B's session anyway (no ACL).
	ctx := c2AgentTestCtx(taskA.N, sidA, "mainagent")
	res := c2Invoke(t, e.s, ctx, "c2_session_write", map[string]any{"session_id": sidB, "data": "cross-task\n"})
	m := c2JSONMap(t, res)
	if int64(m["session_id"].(float64)) != sidB {
		t.Fatalf("cross-task write result = %v", m)
	}
	readTargetExact(t, connB, []byte("cross-task\n"))
	if _, err := connB.Write([]byte("from-b\n")); err != nil {
		t.Fatal(err)
	}
	liveB := e.m.getLiveSession(sidB)
	c2WaitCondition(t, func() bool {
		liveB.mu.Lock()
		defer liveB.mu.Unlock()
		return liveB.bytesIn >= int64(len("from-b\n"))
	})
	res = c2Invoke(t, e.s, ctx, "c2_session_read", map[string]any{"session_id": sidB})
	m = c2JSONMap(t, res)
	if m["data"] != "from-b\n" || int64(m["task_id"].(float64)) != taskB.N {
		t.Fatalf("cross-task read = %v", m)
	}

	// Unbound main agent list defaults to all tasks.
	res = c2Invoke(t, e.s, c2AgentTestCtx(0, 0, "mainagent"), "c2_session_list", map[string]any{})
	m = c2JSONMap(t, res)
	if int(m["count"].(float64)) != 2 {
		t.Fatalf("all-task list count = %v", m["count"])
	}
}

func TestC2AgentSessionToolsFlow(t *testing.T) {
	e := newC2TestEnv(t)
	oldWriter := log.Writer()
	var logBuf c2LockedLogBuffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldWriter)

	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-agent-flow")
	other := e.createTask(t, "c2-agent-other")
	conn, sid := e.handshakeSession(t, port, e.taskToken(t, task.N))
	defer conn.Close()
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	ws, resp, err := c2WSDial(t, srv, sid, e.jwt, srv.URL)
	if err != nil {
		t.Fatalf("ws dial: %v resp=%v", err, resp)
	}
	defer ws.Close()
	if msg := c2ReadWS(t, ws); msg.Type != "ready" {
		t.Fatalf("ready = %+v", msg)
	}
	ctx := c2AgentTestCtx(task.N, 0, "pentester") // no bound session: explicit/handshake ids
	boundCtx := c2AgentTestCtx(task.N, sid, "pentester")

	// list: live session appears for the task and across tasks (no per-task ACL).
	res := c2Invoke(t, e.s, ctx, "c2_session_list", map[string]any{"task_id": task.N})
	m := c2JSONMap(t, res)
	if int(m["count"].(float64)) != 1 {
		t.Fatalf("list count = %v", m)
	}
	first := m["sessions"].([]any)[0].(map[string]any)
	if int64(first["id"].(float64)) != sid || first["live"] != true {
		t.Fatalf("listed session = %v", first)
	}
	res = c2Invoke(t, e.s, ctx, "c2_session_list", map[string]any{"task_id": other.N})
	if cnt := c2JSONMap(t, res)["count"].(float64); int(cnt) != 0 {
		t.Fatalf("other-task list count = %v", cnt)
	}
	// Any-task/no-ACL: another task id does not hide the session.
	res = c2Invoke(t, e.s, ctx, "c2_session_list", map[string]any{"task_id": other.N, "live_only": false})
	if cnt := c2JSONMap(t, res)["count"].(float64); int(cnt) != 0 {
		t.Fatalf("filtered other-task list count = %v", cnt)
	}

	// attach: advisory lease hint = agent, logged as lease_change.
	res = c2Invoke(t, e.s, boundCtx, "c2_session_attach", map[string]any{})
	m = c2JSONMap(t, res)
	if m["lease_holder"] != "agent" || m["advisory"] != true {
		t.Fatalf("attach result = %v", m)
	}
	row, _ := e.m.pg.GetC2Session(sid)
	if row.LeaseHolder != "agent" {
		t.Fatalf("db lease_holder = %q", row.LeaseHolder)
	}

	// read: bounded scrollback with offsets; untrusted marker; never resets lastActive.
	live := e.m.getLiveSession(sid)
	output := []byte("target-greeting\n")
	if _, err := conn.Write(output); err != nil {
		t.Fatal(err)
	}
	c2WaitCondition(t, func() bool {
		live.mu.Lock()
		defer live.mu.Unlock()
		return live.bytesIn >= int64(len(output))
	})
	live.mu.Lock()
	lastBefore := live.lastActive
	live.mu.Unlock()
	res = c2Invoke(t, e.s, boundCtx, "c2_session_read", map[string]any{})
	m = c2JSONMap(t, res)
	if m["data"] != string(output) || m["data_trust"] != "untrusted_terminal_output" {
		t.Fatalf("read result = %v", m)
	}
	if m["truncated"] != false || m["bytes"].(float64) != float64(len(output)) {
		t.Fatalf("read metadata = %v", m)
	}
	next := int64(m["next_offset"].(float64))
	res = c2Invoke(t, e.s, boundCtx, "c2_session_read", map[string]any{"offset": next})
	m = c2JSONMap(t, res)
	if m["bytes"].(float64) != 0 || m["data"] != "" {
		t.Fatalf("tail read = %v", m)
	}
	// Partial read from offset 0 with max_bytes=5.
	res = c2Invoke(t, e.s, boundCtx, "c2_session_read", map[string]any{"offset": 0, "max_bytes": 5})
	m = c2JSONMap(t, res)
	if m["data"] != "targe" || int64(m["next_offset"].(float64)) != 5 {
		t.Fatalf("partial read = %v", m)
	}
	live.mu.Lock()
	lastAfter := live.lastActive
	live.mu.Unlock()
	if !lastAfter.Equal(lastBefore) {
		t.Fatalf("read reset lastActive: %v -> %v", lastBefore, lastAfter)
	}

	// write: delivered to target, broadcast as terminal_input, audited.
	res = c2Invoke(t, e.s, boundCtx, "c2_session_write", map[string]any{"data": "id; whoami\n"})
	m = c2JSONMap(t, res)
	if int(m["bytes_written"].(float64)) != len("id; whoami\n") {
		t.Fatalf("write result = %v", m)
	}
	readTargetExact(t, conn, []byte("id; whoami\n"))
	msg := c2ReadWSUntil(t, ws, "terminal_input")
	raw, derr := decodeC2Base64(msg.Data)
	if msg.Source != "agent" || msg.SessionID != sid || msg.TaskID != task.N || derr != nil || string(raw) != "id; whoami\n" {
		t.Fatalf("terminal_input event = %+v raw=%q err=%v", msg, raw, derr)
	}
	// base64 write for raw bytes.
	bin := []byte{0x00, 0xff, 'h', 'i'}
	res = c2Invoke(t, e.s, boundCtx, "c2_session_write", map[string]any{
		"data":     base64.StdEncoding.EncodeToString(bin),
		"encoding": "base64",
	})
	c2JSONMap(t, res)
	readTargetExact(t, conn, bin)
	msg = c2ReadWSUntil(t, ws, "terminal_input")
	if msg.Source != "agent" {
		t.Fatalf("binary event = %+v", msg)
	}
	raw, _ = decodeC2Base64(msg.Data)
	if !bytes.Equal(raw, bin) {
		t.Fatalf("binary event data = %v want %v", raw, bin)
	}

	// interrupt: Ctrl-C delivered and broadcast.
	res = c2Invoke(t, e.s, boundCtx, "c2_session_interrupt", map[string]any{})
	c2JSONMap(t, res)
	readTargetExact(t, conn, []byte{0x03})
	msg = c2ReadWSUntil(t, ws, "terminal_input")
	raw, _ = decodeC2Base64(msg.Data)
	if len(raw) != 1 || raw[0] != 0x03 {
		t.Fatalf("interrupt event = %+v raw=%v", msg, raw)
	}

	// wait: blocks until output arrives.
	waitDone := make(chan actool.Result, 1)
	go func() {
		waitDone <- c2Invoke(t, e.s, boundCtx, "c2_session_wait", map[string]any{"timeout_seconds": 5})
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := conn.Write([]byte("late-output\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case res = <-waitDone:
	case <-time.After(6 * time.Second):
		t.Fatal("c2_session_wait did not return")
	}
	m = c2JSONMap(t, res)
	if m["timed_out"] != false || m["data"] != "late-output\n" {
		t.Fatalf("wait result = %v", m)
	}
	// wait with an explicit old offset returns buffered bytes immediately.
	res = c2Invoke(t, e.s, boundCtx, "c2_session_wait", map[string]any{"offset": 0, "max_bytes": 3})
	m = c2JSONMap(t, res)
	if m["timed_out"] != false || m["data"] != "tar" {
		t.Fatalf("wait buffered result = %v", m)
	}
	// wait timeout path (small timeout).
	res = c2Invoke(t, e.s, boundCtx, "c2_session_wait", map[string]any{"timeout_seconds": 1})
	m = c2JSONMap(t, res)
	if m["timed_out"] != true || m["bytes"].(float64) != 0 {
		t.Fatalf("wait timeout result = %v", m)
	}

	// close: session ends with agent_closed; read now fails; close is idempotent.
	res = c2Invoke(t, e.s, boundCtx, "c2_session_close", map[string]any{})
	m = c2JSONMap(t, res)
	if m["status"] != "closed" || m["close_reason"] != "agent_closed" {
		t.Fatalf("close result = %v", m)
	}
	if e.m.getLiveSession(sid) != nil {
		t.Fatal("session still live after c2_session_close")
	}
	res = c2Invoke(t, e.s, boundCtx, "c2_session_close", map[string]any{})
	m = c2JSONMap(t, res)
	if m["already_closed"] != true {
		t.Fatalf("second close = %v", m)
	}
	res = c2Invoke(t, e.s, boundCtx, "c2_session_read", map[string]any{})
	if !res.IsError || !strings.Contains(res.Flatten(), "not live") {
		t.Fatalf("read after close = %+v", res)
	}

	// set_origin validation rules on a fresh session.
	conn2, sid2 := e.handshakeSession(t, port, e.taskToken(t, task.N))
	defer conn2.Close()
	ctx2 := c2AgentTestCtx(task.N, sid2, "pentester")
	res = c2Invoke(t, e.s, ctx2, "c2_session_set_origin", map[string]any{"origin": "manual"})
	m = c2JSONMap(t, res)
	if m["origin"] != "manual" {
		t.Fatalf("manual origin = %v", m)
	}
	res = c2Invoke(t, e.s, ctx2, "c2_session_set_origin", map[string]any{"origin": "rce"})
	if !res.IsError || !strings.Contains(res.Flatten(), "same-task finding") {
		t.Fatalf("rce without finding = %+v", res)
	}
	res = c2Invoke(t, e.s, ctx2, "c2_session_set_origin", map[string]any{"origin": "foothold"})
	if !res.IsError || !strings.Contains(res.Flatten(), "linked foothold") {
		t.Fatalf("foothold without foothold = %+v", res)
	}
	fid, err := e.m.pg.AddFinding(task.N, 0, "rce", "RCE", db.SeverityHigh, "s", "e", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	w := e.req("POST", "/api/c2/sessions/"+fmtInt(sid2)+"/findings", fmt.Sprintf(`{"attach":[%d]}`, fid))
	e.mustJSON(w, 200, nil)
	res = c2Invoke(t, e.s, ctx2, "c2_session_set_origin", map[string]any{"origin": "rce"})
	m = c2JSONMap(t, res)
	if m["origin"] != "rce" {
		t.Fatalf("rce with finding = %v", m)
	}

	// Audit trail: agent tool calls and agent write/interrupt/close/lease/origin
	// actions were logged, and no token value appears anywhere.
	logText := logBuf.String()
	for _, want := range []string{
		`"action":"agent_tool_call"`, `"actor":"agent:pentester"`,
		`"action":"agent_write"`, `"action":"agent_interrupt"`,
		`"action":"lease_change"`, `"action":"session_close"`, `"action":"origin_change"`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("audit log missing %s", want)
		}
	}
	if strings.Contains(logText, e.taskToken(t, task.N)) {
		t.Error("audit log leaked task token")
	}
}

// c2ReadWSUntil reads terminal WebSocket frames until one of type wantType
// arrives, skipping interleaved output/status frames.
func c2ReadWSUntil(t *testing.T, conn *websocket.Conn, wantType string) wsMsg {
	t.Helper()
	for i := 0; i < 32; i++ {
		msg := c2ReadWS(t, conn)
		if msg.Type == wantType {
			return msg
		}
	}
	t.Fatalf("no %s frame received", wantType)
	return wsMsg{}
}

// c2ReadTargetN reads exactly n bytes from the target connection.
func c2ReadTargetN(t *testing.T, conn net.Conn, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("target read: %v (got %q)", err, buf)
	}
	_ = conn.SetReadDeadline(time.Time{})
	return buf
}

func c2WaitCondition(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met within 3s")
}

func TestC2AgentReadCapAndRetainedWindow(t *testing.T) {
	if c2MaxSessionReadBytes != 256*1024 || c2MaxWaitSeconds != 30 {
		t.Fatalf("limits drifted: read=%d wait=%d", c2MaxSessionReadBytes, c2MaxWaitSeconds)
	}
	if got := clampC2ReadBytes(0); got != c2AgentDefaultReadBytes {
		t.Fatalf("default read clamp = %d want %d", got, c2AgentDefaultReadBytes)
	}
	if got := clampC2ReadBytes(10 << 20); got != c2MaxSessionReadBytes {
		t.Fatalf("max read clamp = %d want %d", got, c2MaxSessionReadBytes)
	}
	ring := newC2Ring(c2ScrollbackCap)
	data := make([]byte, c2ScrollbackCap+4096)
	for i := range data {
		data[i] = byte('a' + i%26)
	}
	ring.Write(data)
	sess := &c2LiveSession{id: 7, taskID: 5, scrollback: ring, bytesIn: int64(len(data)), outNotify: make(chan struct{})}
	res := readRingLocked(sess, -1, c2MaxSessionReadBytes)
	if !res.Truncated || res.Offset != int64(4096) || res.EndOffset != int64(len(data)) {
		t.Fatalf("retained window metadata = %+v", res)
	}
	if len(res.Data) != c2ScrollbackCap || !bytes.Equal(res.Data, data[4096:]) {
		t.Fatalf("retained window data len=%d matches=%v", len(res.Data), bytes.Equal(res.Data, data[4096:]))
	}
	if res.NextOffset != int64(len(data)) {
		t.Fatalf("next_offset = %d want %d", res.NextOffset, len(data))
	}
	// An explicit offset before the retained window is clamped and flagged.
	res = readRingLocked(sess, 0, 16)
	if !res.Truncated || res.Offset != 4096 || len(res.Data) != 16 {
		t.Fatalf("clamped offset result = %+v", res)
	}
}

func TestC2AgentStopFlagAndNewTurnResume(t *testing.T) {
	e := newC2TestEnv(t)
	oldWriter := log.Writer()
	var logBuf c2LockedLogBuffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldWriter)

	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-agent-stop")
	conn, sid := e.handshakeSession(t, port, e.taskToken(t, task.N))
	defer conn.Close()
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	ws, resp, err := c2WSDial(t, srv, sid, e.jwt, srv.URL)
	if err != nil {
		t.Fatalf("ws dial: %v resp=%v", err, resp)
	}
	defer ws.Close()
	if msg := c2ReadWS(t, ws); msg.Type != "ready" {
		t.Fatalf("ready = %+v", msg)
	}
	ctx := c2AgentTestCtx(task.N, sid, "pentest")

	// Stop agent via control-plane endpoint.
	w := e.req("POST", "/api/c2/sessions/"+fmtInt(sid)+"/agent/stop", "")
	e.mustJSON(w, 200, nil)
	live := e.m.getLiveSession(sid)
	if live == nil || !live.agentStopFlag() {
		t.Fatal("stop flag not set")
	}

	// Every live-session agent tool is rejected while stopped.
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"c2_session_attach", map[string]any{}},
		{"c2_session_read", map[string]any{}},
		{"c2_session_write", map[string]any{"data": "x"}},
		{"c2_session_interrupt", map[string]any{}},
		{"c2_session_close", map[string]any{}},
		{"c2_session_set_origin", map[string]any{"origin": "manual"}},
	} {
		res := c2Invoke(t, e.s, ctx, tc.name, tc.args)
		if !res.IsError || !strings.Contains(res.Flatten(), "stop flag") {
			t.Fatalf("%s while stopped = %+v", tc.name, res)
		}
	}
	res := c2Invoke(t, e.s, ctx, "c2_session_wait", map[string]any{"timeout_seconds": 1})
	if !res.IsError || !strings.Contains(res.Flatten(), "stop flag") {
		t.Fatalf("wait while stopped = %+v", res)
	}
	// Metadata-only tools are rejected too while the bound session is stopped.
	res = c2Invoke(t, e.s, ctx, "c2_session_list", map[string]any{})
	if !res.IsError || !strings.Contains(res.Flatten(), "stop flag") {
		t.Fatalf("list while stopped = %+v", res)
	}
	res = c2Invoke(t, e.s, ctx, "c2_task_token", map[string]any{})
	if !res.IsError || !strings.Contains(res.Flatten(), "stop flag") {
		t.Fatalf("token while stopped = %+v", res)
	}
	// No terminal_input event and no target bytes from the rejected writes.
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	buf := make([]byte, 1)
	if n, err := conn.Read(buf); n != 0 || err == nil {
		t.Fatalf("rejected write reached target n=%d err=%v", n, err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	// A new agent turn clears the stop flag: c2ConversationScope attaches the
	// C2 scope and logs agent_resume(reason=new_agent_turn).
	convID := int64(77)
	newCtx := e.s.c2ConversationScope(context.Background(), &db.Conversation{ID: convID, C2SessionID: &sid, C2TaskID: &task.N})
	if got := agent.C2ScopeFrom(newCtx); got.TaskID != task.N || got.SessionID != sid || got.ConversationID != convID {
		t.Fatalf("scope = %+v", got)
	}
	if live.agentStopFlag() {
		t.Fatal("new agent turn did not clear stop flag")
	}
	if !strings.Contains(logBuf.String(), `"action":"agent_resume"`) {
		t.Fatal("new-turn resume not audited")
	}
	// Write works again.
	ctx2 := withC2ToolAgentKey(newCtx, "mainagent")
	res = c2Invoke(t, e.s, ctx2, "c2_session_write", map[string]any{"data": "after-resume\n"})
	c2JSONMap(t, res)
	readTargetExact(t, conn, []byte("after-resume\n"))
	msg := c2ReadWS(t, ws)
	if msg.Type != "terminal_input" || msg.Source != "agent" {
		t.Fatalf("event after resume = %+v", msg)
	}
	if raw, derr := decodeC2Base64(msg.Data); derr != nil || string(raw) != "after-resume\n" {
		t.Fatalf("resumed terminal_input payload = %q err=%v", string(raw), derr)
	}
	// The first agent write from an empty lease logs the advisory lease change.
	if !strings.Contains(logBuf.String(), `"action":"lease_change"`) ||
		!strings.Contains(logBuf.String(), `"tool":"c2_session_write"`) ||
		!strings.Contains(logBuf.String(), `"actor":"agent:mainagent"`) {
		t.Fatal("implicit agent-write lease change not audited")
	}
	row, err := e.m.pg.GetC2Session(sid)
	if err != nil || row == nil || row.LeaseHolder != "agent" {
		t.Fatalf("lease after agent write = %+v err=%v", row, err)
	}
}

func TestC2AgentConcurrentWrites(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-agent-concurrent")
	conn, sid := e.handshakeSession(t, port, e.taskToken(t, task.N))
	defer conn.Close()
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	ws, resp, err := c2WSDial(t, srv, sid, e.jwt, srv.URL)
	if err != nil {
		t.Fatalf("ws dial: %v resp=%v", err, resp)
	}
	defer ws.Close()
	if msg := c2ReadWS(t, ws); msg.Type != "ready" {
		t.Fatalf("ready = %+v", msg)
	}
	ctx := c2AgentTestCtx(task.N, sid, "pentester")

	const n = 8
	writeTool := c2ToolByName(t, e.s, "c2_session_write")
	var wg sync.WaitGroup
	var wsWriteMu sync.Mutex
	errs := make(chan error, 2*n)
	for i := 0; i < n; i++ {
		agentMarker := []byte(fmt.Sprintf("AGENT-%02d|", i))
		browserMarker := []byte(fmt.Sprintf("BROWSER-%02d|", i))
		wg.Add(2)
		go func(marker []byte) {
			defer wg.Done()
			in, _ := json.Marshal(map[string]any{"data": string(marker)})
			res, err := writeTool.Call(ctx, in, nil)
			if err != nil {
				errs <- err
				return
			}
			if res.IsError {
				errs <- fmt.Errorf("agent write error: %s", res.Flatten())
			}
		}(agentMarker)
		go func(marker []byte) {
			defer wg.Done()
			wsWriteMu.Lock()
			err := ws.WriteJSON(map[string]any{"type": "input", "data": base64.StdEncoding.EncodeToString(marker)})
			wsWriteMu.Unlock()
			if err != nil {
				errs <- err
			}
		}(browserMarker)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent write error: %v", err)
	}
	total := 0
	for i := 0; i < n; i++ {
		total += len(fmt.Sprintf("AGENT-%02d|", i))
		total += len(fmt.Sprintf("BROWSER-%02d|", i))
	}
	got := c2ReadTargetN(t, conn, total)
	for i := 0; i < n; i++ {
		am := []byte(fmt.Sprintf("AGENT-%02d|", i))
		if c := bytes.Count(got, am); c != 1 {
			t.Fatalf("agent marker %q count = %d want 1", am, c)
		}
		bm := []byte(fmt.Sprintf("BROWSER-%02d|", i))
		if c := bytes.Count(got, bm); c != 1 {
			t.Fatalf("browser marker %q count = %d want 1", bm, c)
		}
	}
}

func TestC2AgentTokenToolAndConversationBinding(t *testing.T) {
	e := newC2TestEnv(t)
	oldWriter := log.Writer()
	var logBuf c2LockedLogBuffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldWriter)

	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-agent-token")
	other := e.createTask(t, "c2-agent-token-other")
	conn, sid := e.handshakeSession(t, port, e.taskToken(t, task.N))
	defer conn.Close()

	// Token tool returns token + endpoint for an allowlisted agent.
	ctx := c2AgentTestCtx(task.N, sid, "pentester")
	res := c2Invoke(t, e.s, ctx, "c2_task_token", map[string]any{})
	m := c2JSONMap(t, res)
	tok, _ := m["token"].(string)
	if !strings.HasPrefix(tok, "c2t_") || m["token_status"] != "active" || int64(m["task_id"].(float64)) != task.N {
		t.Fatalf("token tool result = %v", m)
	}
	if _, ok := m["target_host"]; !ok {
		t.Fatalf("token tool missing target_host: %v", m)
	}
	// No per-task ACL: any other task's token is retrievable too.
	res = c2Invoke(t, e.s, ctx, "c2_task_token", map[string]any{"task_id": other.N})
	m2 := c2JSONMap(t, res)
	if tok2, _ := m2["token"].(string); !strings.HasPrefix(tok2, "c2t_") || tok2 == tok {
		t.Fatalf("other task token = %v", m2)
	}
	// Non-allowlisted agent denied.
	res = c2InvokeWrapped(t, e.s, agent.WithC2Scope(context.Background(), agent.C2Scope{TaskID: task.N}), "planner", "c2_task_token", map[string]any{})
	if !res.IsError || !strings.Contains(res.Flatten(), "allowlisted") {
		t.Fatalf("planner token = %+v", res)
	}
	// Revoked token surfaces a stable error (no token).
	if err := e.m.pg.RevokeC2TaskToken(task.N); err != nil {
		t.Fatal(err)
	}
	res = c2Invoke(t, e.s, ctx, "c2_task_token", map[string]any{})
	if !res.IsError || !strings.Contains(res.Flatten(), "revoked") {
		t.Fatalf("revoked token tool = %+v", res)
	}
	if strings.Contains(logBuf.String(), tok) {
		t.Fatal("audit log leaked agent token")
	}
	if !strings.Contains(logBuf.String(), `"actor":"agent:pentester"`) || !strings.Contains(logBuf.String(), `"action":"token_retrieve"`) {
		t.Fatal("agent token retrieval not audited")
	}

	// Conversation binding API: create bound to session, task derived server-side.
	w := e.req("POST", "/api/conversations", fmt.Sprintf(`{"agent_key":"pentest","title":"C2 watch","c2_session_id":%d}`, sid))
	var conv db.Conversation
	e.mustJSON(w, 200, &conv)
	if conv.C2SessionID == nil || *conv.C2SessionID != sid || conv.C2TaskID == nil || *conv.C2TaskID != task.N {
		t.Fatalf("conversation binding = %+v", conv)
	}
	// Unknown session → 404; non-positive → 400; unauthenticated → 401.
	w = e.req("POST", "/api/conversations", `{"agent_key":"pentest","c2_session_id":999999}`)
	if w.Code != 404 {
		t.Fatalf("unknown session status = %d body=%s", w.Code, w.Body.String())
	}
	w = e.req("POST", "/api/conversations", `{"agent_key":"pentest","c2_session_id":-1}`)
	if w.Code != 400 {
		t.Fatalf("negative session status = %d body=%s", w.Code, w.Body.String())
	}
	w = e.reqToken("POST", "/api/conversations", `{"agent_key":"pentest"}`, "")
	if w.Code != 401 {
		t.Fatalf("unauthenticated conversation create status = %d body=%s", w.Code, w.Body.String())
	}
	// Binding survives a fresh read.
	got, err := e.m.pg.GetConversation(conv.ID)
	if err != nil || got == nil {
		t.Fatalf("GetConversation: %v", err)
	}
	if got.C2SessionID == nil || *got.C2SessionID != sid {
		t.Fatalf("reloaded binding = %+v", got)
	}

	// Task-scoped binding (AI validator/operator before any session exists).
	w = e.req("POST", "/api/conversations", fmt.Sprintf(`{"agent_key":"pentest","title":"C2 validator","c2_task_id":%d}`, task.N))
	var tconv db.Conversation
	e.mustJSON(w, 200, &tconv)
	if tconv.C2TaskID == nil || *tconv.C2TaskID != task.N || tconv.C2SessionID != nil {
		t.Fatalf("task-scoped conversation binding = %+v", tconv)
	}
	// Explicit matching task with a session succeeds; a mismatched task is 400.
	w = e.req("POST", "/api/conversations", fmt.Sprintf(`{"agent_key":"pentest","title":"C2 watch","c2_session_id":%d,"c2_task_id":%d}`, sid, task.N))
	var bothConv db.Conversation
	e.mustJSON(w, 200, &bothConv)
	if bothConv.C2SessionID == nil || *bothConv.C2SessionID != sid || bothConv.C2TaskID == nil || *bothConv.C2TaskID != task.N {
		t.Fatalf("session+task conversation binding = %+v", bothConv)
	}
	w = e.req("POST", "/api/conversations", fmt.Sprintf(`{"agent_key":"pentest","title":"C2 mismatch","c2_session_id":%d,"c2_task_id":%d}`, sid, other.N))
	if w.Code != 400 {
		t.Fatalf("mismatched task status = %d body=%s", w.Code, w.Body.String())
	}
	// Unknown task → 404; non-positive / malformed → 400.
	w = e.req("POST", "/api/conversations", `{"agent_key":"pentest","c2_task_id":9999999}`)
	if w.Code != 404 {
		t.Fatalf("unknown task status = %d body=%s", w.Code, w.Body.String())
	}
	w = e.req("POST", "/api/conversations", `{"agent_key":"pentest","c2_task_id":-1}`)
	if w.Code != 400 {
		t.Fatalf("negative task status = %d body=%s", w.Code, w.Body.String())
	}
	// The task-only binding survives a fresh read with no session attached.
	gotTaskConv, err := e.m.pg.GetConversation(tconv.ID)
	if err != nil || gotTaskConv == nil {
		t.Fatalf("GetConversation task-only: %v", err)
	}
	if gotTaskConv.C2TaskID == nil || *gotTaskConv.C2TaskID != task.N || gotTaskConv.C2SessionID != nil {
		t.Fatalf("reloaded task-only binding = %+v", gotTaskConv)
	}
	// The turn scope attaches a task-only C2Scope without a session.
	scopeCtx := e.s.c2ConversationScope(t.Context(), gotTaskConv)
	scope := agent.C2ScopeFrom(scopeCtx)
	if scope.TaskID != task.N || scope.SessionID != 0 || scope.ConversationID != tconv.ID || !scope.Valid() {
		t.Fatalf("task-only conversation scope = %+v", scope)
	}
}

func TestC2ToolsToolResolveBindingVisibility(t *testing.T) {
	e := newC2TestEnv(t)
	oldResolve := agent.ToolResolve
	oldTrafficBinding := agent.FindingTrafficBindingEnabled
	oldAugment := agent.ToolAugment
	t.Cleanup(func() {
		agent.ToolResolve = oldResolve
		agent.FindingTrafficBindingEnabled = oldTrafficBinding
		agent.ToolAugment = oldAugment
	})
	wireTools(e.m.pg, nil)
	e.s.seedC2Tools()
	hostBase, _ := e.s.hostTools(context.Background())
	seenHost := map[string]bool{}
	for _, tool := range hostBase {
		seenHost[tool.Name()] = true
	}
	for _, name := range c2ToolNames {
		if !seenHost[name] {
			t.Fatalf("hostTools is missing C2 tool %q", name)
		}
	}
	namesOf := func(key string) []string {
		resolved := agent.ToolResolve(context.Background(), key, hostBase)
		out := make([]string, 0, len(resolved))
		for _, tool := range resolved {
			if isC2AgentToolName(tool.Name()) {
				out = append(out, tool.Name())
			}
		}
		return out
	}
	for _, key := range []string{"pentest", "pentester", "worker", "mainagent", "retester"} {
		got := namesOf(key)
		if len(got) != len(c2ToolNames) {
			t.Fatalf("%s resolved %d C2 tools (%v), want %d", key, len(got), got, len(c2ToolNames))
		}
	}
	for _, key := range []string{"planner", "auto", "reporter", "custom-agent"} {
		if got := namesOf(key); len(got) != 0 {
			t.Fatalf("%s unexpectedly resolved C2 tools: %v", key, got)
		}
	}

	// Invoke through the real ToolResolve wrapper: an allowlisted agent succeeds
	// with the plain scope context (the wrapper stamps the agent key).
	task := e.createTask(t, "c2-toolresolve-invoke")
	ctx := agent.WithC2Scope(context.Background(), agent.C2Scope{TaskID: task.N})
	resolveOne := func(key, name string) actool.CoreTool {
		for _, tool := range agent.ToolResolve(ctx, key, hostBase) {
			if tool.Name() == name {
				return tool
			}
		}
		return nil
	}
	pentestList := resolveOne("pentest", "c2_session_list")
	if pentestList == nil {
		t.Fatal("pentest resolved no c2_session_list through ToolResolve")
	}
	res, err := pentestList.Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("pentest c2_session_list via ToolResolve: err=%v res=%+v", err, res)
	}
	// Explicitly binding a non-allowlisted agent still reaches the handler, which
	// enforces the allowlist and denies it.
	if _, err := e.m.pg.Exec(`UPDATE tools SET agents='["planner"]'::jsonb WHERE key='c2_session_list'`); err != nil {
		t.Fatal(err)
	}
	plannerList := resolveOne("planner", "c2_session_list")
	if plannerList == nil {
		t.Fatal("planner explicitly bound to c2_session_list resolved nothing")
	}
	res, err = plannerList.Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "allowlisted") {
		t.Fatalf("planner bound c2_session_list = err=%v res=%+v", err, res)
	}
}

func TestC2AgentLiveListNotShadowedByClosedRows(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-list-live-shadow")
	conn, sid := e.handshakeSession(t, port, e.taskToken(t, task.N))
	defer conn.Close()
	// Closed rows newer than the live session would fill a fixed newest-1000
	// slice if live-only filtering happened after the query.
	if _, err := e.m.pg.Exec(`INSERT INTO c2_sessions(task_id, status, close_reason, closed_at, created_at, last_active_at)
SELECT $1, 'closed', 'operator_closed', now(), now(), now() FROM generate_series(1, 1005)`, task.N); err != nil {
		t.Fatal(err)
	}
	res := c2Invoke(t, e.s, c2AgentTestCtx(task.N, 0, "pentest"), "c2_session_list", map[string]any{})
	m := c2JSONMap(t, res)
	if int(m["count"].(float64)) != 1 {
		t.Fatalf("live-only list count = %v sessions=%v", m["count"], m["sessions"])
	}
	sessions, _ := m["sessions"].([]any)
	if len(sessions) != 1 || int64(sessions[0].(map[string]any)["id"].(float64)) != sid {
		t.Fatalf("live session %d missing from live-only list: %v", sid, m["sessions"])
	}
}

func TestC2ConversationTurnBindsSessionAndClearsStopFlag(t *testing.T) {
	e := newC2TestEnv(t)
	oldWriter := log.Writer()
	var logBuf c2LockedLogBuffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldWriter)
	oldAugment, oldResolve := agent.ToolAugment, agent.ToolResolve
	t.Cleanup(func() {
		agent.ToolAugment, agent.ToolResolve = oldAugment, oldResolve
	})
	e.s.seedC2Tools()
	wireTools(e.m.pg, nil)
	base, _ := e.s.hostTools(context.Background())
	agent.ToolAugment = func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return base, agent.DeferredInfo{}, func() {}
	}

	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-conv-turn")
	conn, sid := e.handshakeSession(t, port, e.taskToken(t, task.N))
	defer conn.Close()
	w := e.req("POST", "/api/c2/sessions/"+fmtInt(sid)+"/agent/stop", "")
	e.mustJSON(w, 200, nil)
	live := e.m.getLiveSession(sid)
	if live == nil || !live.agentStopFlag() {
		t.Fatal("stop flag not set before conversation turn")
	}

	conv, err := e.m.pg.CreateConversationWithC2("pentest", "C2 session #7 · task #5", nil, nil, &sid, &task.N)
	if err != nil {
		t.Fatalf("CreateConversationWithC2: %v", err)
	}
	t.Cleanup(func() { _ = e.m.pg.DeleteConversation(conv.ID) })

	calls := 0
	provider := &streamingTurnProvider{stream: func(_ llm.CompletionRequest, yield func(llm.StreamEvent, error) bool) {
		calls++
		if calls == 1 {
			// No explicit session_id: the bound conversation scope must drive
			// c2_session_write against the session it is pinned to.
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "w1", ToolName: "c2_session_write"}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"data":"from-chat\n"}`}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			return
		}
		streamedText(yield, "done")
	}}
	e.s.chatAgent = agent.NewChatAgent(provider, "test", e.s.m.dir, nil, 10000)
	e.s.chatBusy = map[string]bool{}
	e.s.chatCancel = map[string]context.CancelCauseFunc{}
	busyKey := e.s.convBusyKey(conv.ID)
	if !e.s.admitConversationRun(busyKey) {
		t.Fatal("conversation admission refused")
	}
	runCtx, cancel := e.s.conversationRunContext(conv.ID, busyKey)
	e.s.runConversationTurn(runCtx, cancel, conv, "watch this session", busyKey)

	readTargetExact(t, conn, []byte("from-chat\n"))
	if live.agentStopFlag() {
		t.Fatal("new agent turn did not clear the agent stop flag")
	}
	if !strings.Contains(logBuf.String(), `"action":"agent_resume"`) {
		t.Fatal("new agent turn did not audit agent_resume")
	}
	if !strings.Contains(logBuf.String(), `"actor":"agent:pentest"`) {
		t.Fatal("conversation C2 tool call was not attributed to agent:pentest")
	}
}
