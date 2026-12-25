package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func wsDialWithHeaders(t *testing.T, srv *httptest.Server, sessionID int64, query string, headers http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + fmt.Sprintf("/api/c2/sessions/%d/terminal", sessionID)
	if query != "" {
		u += "?" + query
	}
	return websocket.DefaultDialer.Dial(u, headers)
}

func TestC2TerminalWebSocketAuthAndOrigin(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-ws-auth")
	conn, sid := e.handshakeSession(t, port, e.taskToken(t, task.N))
	defer conn.Close()
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	q := url.Values{"token": {e.jwt}}.Encode()

	expectHandshakeStatus := func(name string, query string, headers http.Header, want int) {
		t.Helper()
		c, resp, err := wsDialWithHeaders(t, srv, sid, query, headers)
		if want == http.StatusSwitchingProtocols {
			if err != nil {
				t.Fatalf("%s: dial err=%v", name, err)
			}
			defer c.Close()
			if msg := c2ReadWS(t, c); msg.Type != "ready" {
				t.Fatalf("%s: first msg=%+v", name, msg)
			}
			return
		}
		if err == nil {
			_ = c.Close()
			t.Fatalf("%s: expected handshake failure, got success", name)
		}
		if resp == nil || resp.StatusCode != want {
			code := 0
			if resp != nil {
				code = resp.StatusCode
			}
			t.Fatalf("%s: status=%d want %d err=%v", name, code, want, err)
		}
	}

	// Missing, invalid credentials.
	expectHandshakeStatus("no token", "", http.Header{"Origin": {srv.URL}}, 401)
	expectHandshakeStatus("bad token", "token=bogus", http.Header{"Origin": {srv.URL}}, 401)
	// Cross-origin rejected.
	expectHandshakeStatus("cross origin", q, http.Header{"Origin": {"http://evil.example"}}, 403)
	// Correct origin + query token accepted.
	expectHandshakeStatus("query token", q, http.Header{"Origin": {srv.URL}}, 101)
	// Cookie JWT + same origin accepted.
	expectHandshakeStatus("cookie token", "", http.Header{"Origin": {srv.URL}, "Cookie": {"artifex_token=" + e.jwt}}, 101)
	// Missing Origin is allowed for non-browser clients.
	expectHandshakeStatus("no origin", q, http.Header{}, 101)
	// Task integration API key is rejected on the WS route.
	w := e.req("POST", "/api/api-keys", `{"scopes":["tasks:read","tasks:write"]}`)
	var keyResp struct {
		Key string `json:"key"`
	}
	e.mustJSON(w, 201, &keyResp)
	expectHandshakeStatus("api key", "", http.Header{"Origin": {srv.URL}, "X-API-Key": {keyResp.Key}}, 403)
}

func TestC2TerminalWebSocketScrollbackAndAgentEvents(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-ws-terminal")
	conn, sid := e.handshakeSession(t, port, e.taskToken(t, task.N))
	defer conn.Close()
	live := e.m.getLiveSession(sid)
	if live == nil {
		t.Fatal("no live session")
	}
	srv := httptest.NewServer(e.h)
	defer srv.Close()

	// Generate 300 KiB of target output: scrollback keeps the newest 256 KiB.
	total := 300 * 1024
	data := make([]byte, total)
	for i := range data {
		data[i] = byte('A' + i%26)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := conn.Write(data)
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("target write: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("target write timed out")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		live.mu.Lock()
		got := live.bytesIn
		live.mu.Unlock()
		if got >= int64(total) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	live.mu.Lock()
	bytesIn := live.bytesIn
	lastBefore := live.lastActive
	live.mu.Unlock()
	if bytesIn < int64(total) {
		t.Fatalf("server received %d of %d bytes", bytesIn, total)
	}
	if live.scrollback.Len() != c2ScrollbackCap {
		t.Fatalf("scrollback len = %d want %d", live.scrollback.Len(), c2ScrollbackCap)
	}
	wantScrollback := data[total-c2ScrollbackCap:]

	ws, resp, err := c2WSDial(t, srv, sid, e.jwt, srv.URL)
	if err != nil {
		t.Fatalf("ws dial: %v resp=%v", err, resp)
	}
	if msg := c2ReadWS(t, ws); msg.Type != "ready" {
		t.Fatalf("ready = %+v", msg)
	}
	replay := waitWSOutput(t, ws, len(wantScrollback))
	if !bytes.Equal(replay, wantScrollback) {
		t.Fatalf("scrollback replay mismatch: len=%d", len(replay))
	}
	live.mu.Lock()
	lastAfterAttach := live.lastActive
	live.mu.Unlock()
	if !lastAfterAttach.Equal(lastBefore) {
		t.Fatalf("WS attach/read reset lastActive: %v -> %v", lastBefore, lastAfterAttach)
	}
	// Detach (client close) keeps the session live.
	_ = ws.Close()
	time.Sleep(50 * time.Millisecond)
	if e.m.getLiveSession(sid) == nil {
		t.Fatal("WS close ended the live session")
	}
	// Reattach replays the same bounded scrollback.
	ws2, resp2, err := c2WSDial(t, srv, sid, e.jwt, srv.URL)
	if err != nil {
		t.Fatalf("ws2 dial: %v resp=%v", err, resp2)
	}
	defer ws2.Close()
	if msg := c2ReadWS(t, ws2); msg.Type != "ready" {
		t.Fatalf("ws2 ready = %+v", msg)
	}
	replay2 := waitWSOutput(t, ws2, len(wantScrollback))
	if !bytes.Equal(replay2, wantScrollback) {
		t.Fatalf("reattach scrollback mismatch: len=%d", len(replay2))
	}

	// Second terminal for broadcast visibility.
	ws3, resp3, err := c2WSDial(t, srv, sid, e.jwt, srv.URL)
	if err != nil {
		t.Fatalf("ws3 dial: %v resp=%v", err, resp3)
	}
	defer ws3.Close()
	if msg := c2ReadWS(t, ws3); msg.Type != "ready" {
		t.Fatalf("ws3 ready = %+v", msg)
	}
	if replay3 := waitWSOutput(t, ws3, len(wantScrollback)); !bytes.Equal(replay3, wantScrollback) {
		t.Fatalf("ws3 scrollback mismatch: len=%d", len(replay3))
	}

	// Agent write: delivered once to the target and broadcast to every attached
	// terminal as terminal_input(source=agent).
	agentInput := []byte("agent-hello\n")
	if err := e.m.writeSessionInput(live, agentInput, "agent"); err != nil {
		t.Fatalf("agent write: %v", err)
	}
	readTargetExact(t, conn, agentInput)
	checkAgentEvent := func(name string, c *websocket.Conn, want []byte) {
		t.Helper()
		msg := c2ReadWS(t, c)
		if msg.Type != "terminal_input" || msg.Source != "agent" {
			t.Fatalf("%s: event = %+v want terminal_input/agent", name, msg)
		}
		if msg.SessionID != sid || msg.TaskID != task.N {
			t.Fatalf("%s: event ids session=%d task=%d want %d/%d", name, msg.SessionID, msg.TaskID, sid, task.N)
		}
		raw, err := decodeC2Base64(msg.Data)
		if err != nil || !bytes.Equal(raw, want) {
			t.Fatalf("%s: event data=%q err=%v", name, raw, err)
		}
	}
	checkAgentEvent("ws2", ws2, agentInput)
	checkAgentEvent("ws3", ws3, agentInput)

	// Browser input reaches the target and is NOT broadcast as terminal_input:
	// the next event seen by terminals is the following agent write.
	browserInput := []byte("browser-hello\n")
	if err := ws3.WriteJSON(map[string]any{"type": "input", "data": base64.StdEncoding.EncodeToString(browserInput)}); err != nil {
		t.Fatal(err)
	}
	readTargetExact(t, conn, browserInput)
	agentSecond := []byte("agent-second\n")
	if err := e.m.writeSessionInput(live, agentSecond, "agent"); err != nil {
		t.Fatalf("second agent write: %v", err)
	}
	readTargetExact(t, conn, agentSecond)
	// ws2 should not have received a terminal_input for browserInput.
	checkAgentEvent("ws2", ws2, agentSecond)
	checkAgentEvent("ws3", ws3, agentSecond)

	// Stop agent: agent writes are rejected, browser writes still work, and
	// no terminal_input event is emitted for the rejected write.
	w := e.req("POST", "/api/c2/sessions/"+fmtInt(sid)+"/agent/stop", "")
	e.mustJSON(w, 200, nil)
	w = e.req("GET", "/api/c2/sessions/"+fmtInt(sid), "")
	var detail map[string]any
	e.mustJSON(w, 200, &detail)
	if detail["agent_stopped"] != true {
		t.Fatalf("agent_stopped not reflected: %v", detail)
	}
	if err := e.m.writeSessionInput(live, []byte("blocked\n"), "agent"); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("agent write while stopped err=%v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	one := make([]byte, 1)
	if n, err := conn.Read(one); n != 0 || err == nil {
		t.Fatalf("blocked agent write reached target n=%d err=%v", n, err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	// Browser write works while agent stopped.
	browserStopped := []byte("browser-while-stopped\n")
	if err := ws2.WriteJSON(map[string]any{"type": "input", "data": base64.StdEncoding.EncodeToString(browserStopped)}); err != nil {
		t.Fatal(err)
	}
	readTargetExact(t, conn, browserStopped)
	// Resume.
	w = e.req("POST", "/api/c2/sessions/"+fmtInt(sid)+"/agent/resume", "")
	e.mustJSON(w, 200, nil)
	w = e.req("GET", "/api/c2/sessions/"+fmtInt(sid), "")
	e.mustJSON(w, 200, &detail)
	if detail["agent_stopped"] != false {
		t.Fatalf("agent_stopped not cleared: %v", detail)
	}
	agentResumed := []byte("agent-resumed\n")
	if err := e.m.writeSessionInput(live, agentResumed, "agent"); err != nil {
		t.Fatalf("agent write after resume: %v", err)
	}
	readTargetExact(t, conn, agentResumed)
	checkAgentEvent("ws2", ws2, agentResumed)

	// WebSocket binary frame boundary: exactly 64 KiB is accepted; 64 KiB + 1
	// exceeds the read limit and closes the socket.
	maxFrame := bytes.Repeat([]byte{'M'}, c2MaxWSFrame)
	if err := ws3.WriteMessage(websocket.BinaryMessage, maxFrame); err != nil {
		t.Fatal(err)
	}
	readTargetExact(t, conn, maxFrame)
	// 64 KiB + 1 closes the connection and is not forwarded.
	big := bytes.Repeat([]byte{'N'}, c2MaxWSFrame+1)
	_ = ws2.WriteMessage(websocket.BinaryMessage, big)
	// Drain until the client observes the close/read error.
	_ = ws2.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		if _, _, err := ws2.ReadMessage(); err != nil {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, err := conn.Read(one); n != 0 || err == nil {
		t.Fatalf("oversized WS frame reached target n=%d err=%v", n, err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	// Session remains live; a fresh terminal can attach.
	ws4, resp4, err := c2WSDial(t, srv, sid, e.jwt, srv.URL)
	if err != nil {
		t.Fatalf("ws4 dial: %v resp=%v", err, resp4)
	}
	defer ws4.Close()
	if msg := c2ReadWS(t, ws4); msg.Type != "ready" {
		t.Fatalf("ws4 ready = %+v", msg)
	}
	if replay4 := waitWSOutput(t, ws4, len(wantScrollback)); !bytes.Equal(replay4, wantScrollback) {
		t.Fatalf("ws4 scrollback mismatch: len=%d", len(replay4))
	}
	// A maximum-size agent write is delivered whole to the target and split
	// into multiple bounded terminal_input events carrying session/task ids.
	agentMax := bytes.Repeat([]byte{'G'}, c2MaxWSFrame)
	if err := e.m.writeSessionInput(live, agentMax, "agent"); err != nil {
		t.Fatalf("max agent write: %v", err)
	}
	readTargetExact(t, conn, agentMax)
	var displayed []byte
	for len(displayed) < len(agentMax) {
		msg := c2ReadWS(t, ws4)
		if msg.Type != "terminal_input" || msg.Source != "agent" || msg.SessionID != sid || msg.TaskID != task.N {
			t.Fatalf("max agent event = %+v", msg)
		}
		raw, derr := decodeC2Base64(msg.Data)
		if derr != nil || len(raw) == 0 || len(raw) > c2WSOutputChunk {
			t.Fatalf("max agent event chunk len=%d err=%v", len(raw), derr)
		}
		// Each text frame JSON must stay within the 64 KiB WS frame budget.
		b, _ := json.Marshal(msg)
		if len(b) > c2MaxWSFrame {
			t.Fatalf("terminal_input JSON frame %d > %d", len(b), c2MaxWSFrame)
		}
		displayed = append(displayed, raw...)
	}
	if !bytes.Equal(displayed, agentMax) {
		t.Fatalf("agent display bytes mismatch: %d != %d", len(displayed), len(agentMax))
	}
}
