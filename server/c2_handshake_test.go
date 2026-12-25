package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sebastianmkk/artifex/db"
)

func readTargetExact(t *testing.T, conn net.Conn, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("target read: %v (got %q)", err, got)
	}
	_ = conn.SetReadDeadline(time.Time{})
	if !bytes.Equal(got, want) {
		t.Fatalf("target read = %q want %q", got, want)
	}
}

func c2WaitClosedWithReason(t *testing.T, conn net.Conn) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1)
		for {
			_, err := conn.Read(buf)
			if err != nil {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("connection did not close")
	}
}

func TestC2HandshakeRawStreamAndBrowserBridge(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-raw")
	token := e.taskToken(t, task.N)

	// Wrong token: closed without creating a session.
	bad := e.connectTarget(t, port, []byte("wrong-token\n"))
	c2WaitClosedWithReason(t, bad)
	_ = bad.Close()
	if rows, _ := e.m.pg.ListC2Sessions(&task.N, 10); len(rows) != 0 {
		t.Fatalf("invalid token created sessions: %d", len(rows))
	}

	// Valid token with CRLF and trailing bytes: token line consumed, trailing
	// bytes preserved, no acknowledgement bytes injected.
	trailing := []byte("prompt$ ")
	conn := e.connectTarget(t, port, append([]byte(token+"\r\n"), trailing...))
	defer conn.Close()
	var row *db.C2Session
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rows, _ := e.m.pg.ListC2Sessions(&task.N, 10)
		if len(rows) > 0 {
			row = rows[0]
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if row == nil {
		t.Fatal("valid token did not create a session")
	}
	if row.Origin != "unknown" || row.Status != "active" || row.Channel != "shell.raw" || row.PeerAddr == "" {
		t.Fatalf("session row = %+v", row)
	}
	// No handshake ACK: a read with a short deadline times out with zero bytes.
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	one := make([]byte, 1)
	if n, err := conn.Read(one); n != 0 || err == nil {
		t.Fatalf("unexpected handshake response n=%d err=%v bytes=%q", n, err, one[:n])
	}
	_ = conn.SetReadDeadline(time.Time{})

	srv := httptest.NewServer(e.h)
	defer srv.Close()
	ws, resp, err := c2WSDial(t, srv, row.ID, e.jwt, srv.URL)
	if err != nil {
		body := []byte(nil)
		if resp != nil && resp.Body != nil {
			body, _ = io.ReadAll(resp.Body)
		}
		t.Fatalf("ws dial: %v status=%v body=%s", err, resp.StatusCode, body)
	}
	defer ws.Close()
	ready := c2ReadWS(t, ws)
	if ready.Type != "ready" || ready.Status != "active" {
		t.Fatalf("ws ready = %+v", ready)
	}
	replay := waitWSOutput(t, ws, len(trailing))
	if !bytes.Equal(replay, trailing) {
		t.Fatalf("trailing replay = %q want %q", replay, trailing)
	}

	// Binary target output reaches the terminal verbatim.
	payload := []byte{0x00, 0xff, 'o', 'k', '\n'}
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	out := waitWSOutput(t, ws, len(payload))
	if !bytes.Equal(out, payload) {
		t.Fatalf("binary output = %v want %v", out, payload)
	}

	// Browser JSON input reaches the target exactly, with no echo.
	input := []byte("ls -la\n")
	if err := ws.WriteJSON(map[string]any{"type": "input", "data": base64.StdEncoding.EncodeToString(input)}); err != nil {
		t.Fatal(err)
	}
	readTargetExact(t, conn, input)
	// Browser binary frame input reaches the target exactly.
	binInput := []byte{0x00, 0x01, 0x7f, 'x'}
	if err := ws.WriteMessage(websocket.BinaryMessage, binInput); err != nil {
		t.Fatal(err)
	}
	readTargetExact(t, conn, binInput)
	// No server echo: a short read attempt times out.
	_ = conn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if n, err := conn.Read(one); n != 0 || err == nil {
		t.Fatalf("server echoed input n=%d err=%v", n, err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	// Transcript: 0600 file in a 0700 directory, contains I/O, redacts token.
	reloaded, err := e.m.pg.GetC2Session(row.ID)
	if err != nil || reloaded == nil || reloaded.TranscriptPath == "" {
		t.Fatalf("transcript path = %+v err=%v", reloaded, err)
	}
	if perm := fileModePerm(t, reloaded.TranscriptPath); perm != 0o600 {
		t.Fatalf("transcript file mode = %o want 600", perm)
	}
	if perm := fileModePerm(t, filepath.Dir(reloaded.TranscriptPath)); perm != 0o700 {
		t.Fatalf("transcript dir mode = %o want 700", perm)
	}
	body, err := os.ReadFile(reloaded.TranscriptPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, input) || !bytes.Contains(body, payload) {
		t.Fatalf("transcript missing I/O: %q", body)
	}
	if bytes.Contains(body, []byte(token)) {
		t.Fatal("transcript contains handshake token")
	}

	// Target output containing the token must be redacted in the transcript but
	// still streamed live to the terminal.
	if _, err := conn.Write([]byte(token)); err != nil {
		t.Fatal(err)
	}
	out = waitWSOutput(t, ws, len(token))
	if !bytes.Equal(out, []byte(token)) {
		t.Fatalf("live token output = %q", out)
	}
	body, err = os.ReadFile(reloaded.TranscriptPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte(token)) || !bytes.Contains(body, []byte("[REDACTED]")) {
		t.Fatalf("transcript redaction failed: contains_token=%v", bytes.Contains(body, []byte(token)))
	}

	// Target EOF closes the session and pushes a status event to the terminal.
	_ = conn.Close()
	sawClose := false
	for i := 0; i < 6; i++ {
		msg := c2ReadWS(t, ws)
		if msg.Type == "status" && msg.Status == "closed" {
			if msg.CloseReason != "remote_eof" {
				t.Fatalf("close reason = %q", msg.CloseReason)
			}
			sawClose = true
			break
		}
	}
	if !sawClose {
		t.Fatal("terminal did not receive closed status")
	}
	rowClosed, _ := e.m.pg.GetC2Session(row.ID)
	if rowClosed.Status != "closed" || rowClosed.CloseReason != "remote_eof" || rowClosed.ClosedAt == nil {
		t.Fatalf("closed session row = %+v", rowClosed)
	}
	if e.m.getLiveSession(row.ID) != nil {
		t.Fatal("live session not removed on remote EOF")
	}
	// Attaching to a closed session returns 409.
	_, resp2, err2 := c2WSDial(t, srv, row.ID, e.jwt, srv.URL)
	if err2 == nil || resp2 == nil || resp2.StatusCode != http.StatusConflict {
		t.Fatalf("closed ws dial err=%v resp=%v", err2, resp2)
	}

	// Regenerate invalidates the old token for new handshakes.
	w := e.req("POST", "/api/c2/tasks/"+task.ID+"/token/regenerate", "")
	var tokResp struct {
		Token string `json:"token"`
	}
	e.mustJSON(w, 200, &tokResp)
	if tokResp.Token == token || tokResp.Token == "" {
		t.Fatalf("regenerated token = %q", tokResp.Token)
	}
	oldConn := e.connectTarget(t, port, []byte(token+"\n"))
	c2WaitClosedWithReason(t, oldConn)
	_ = oldConn.Close()
	if rows, _ := e.m.pg.ListC2Sessions(&task.N, 10); len(rows) != 1 {
		t.Fatalf("old token created extra session: %d", len(rows))
	}
	newConn, sid2 := e.handshakeSession(t, port, tokResp.Token)
	defer newConn.Close()
	e.waitActive(t, task.N, 1)

	// Revoke rejects new handshakes but existing sessions stay live.
	w = e.req("POST", "/api/c2/tasks/"+task.ID+"/token/revoke", "")
	e.mustJSON(w, 200, nil)
	revConn := e.connectTarget(t, port, []byte(tokResp.Token+"\n"))
	c2WaitClosedWithReason(t, revConn)
	_ = revConn.Close()
	if e.m.activeSessionsForTask(task.N) != 1 {
		t.Fatalf("revoked handshake changed active count: %d", e.m.activeSessionsForTask(task.N))
	}
	// Existing session still carries bytes.
	ws2, resp3, err := c2WSDial(t, srv, sid2, e.jwt, srv.URL)
	if err != nil {
		t.Fatalf("ws2 dial: %v resp=%v", err, resp3)
	}
	defer ws2.Close()
	if msg := c2ReadWS(t, ws2); msg.Type != "ready" {
		t.Fatalf("ws2 ready = %+v", msg)
	}
	if _, err := newConn.Write([]byte("still-alive")); err != nil {
		t.Fatal(err)
	}
	if out := waitWSOutput(t, ws2, len("still-alive")); string(out) != "still-alive" {
		t.Fatalf("existing session after revoke output = %q", out)
	}

	// Operator close closes the TCP connection and emits operator_closed.
	w = e.req("POST", "/api/c2/sessions/"+fmtInt(sid2)+"/close", "")
	var closeResp map[string]any
	e.mustJSON(w, 200, &closeResp)
	if closeResp["status"] != "closed" || closeResp["close_reason"] != "operator_closed" {
		t.Fatalf("close response = %v", closeResp)
	}
	c2WaitClosedWithReason(t, newConn)
	// Idempotent close on already-closed session returns 200.
	w = e.req("POST", "/api/c2/sessions/"+fmtInt(sid2)+"/close", "")
	e.mustJSON(w, 200, nil)
}

func fileModePerm(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return st.Mode().Perm()
}

func fmtInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestC2HandshakeCapsRateLimitIdleAndSlow(t *testing.T) {
	e := newC2TestEnv(t)
	e.ctl.setHandshakeTimeout(150 * time.Millisecond)
	port := e.configureAndStart(t)
	taskA := e.createTask(t, "c2-cap-a")
	taskB := e.createTask(t, "c2-cap-b")
	taskC := e.createTask(t, "c2-cap-c")
	tokenA := e.taskToken(t, taskA.N)
	tokenB := e.taskToken(t, taskB.N)
	tokenC := e.taskToken(t, taskC.N)

	// Per-task max_sessions=1: second connection rejected, other tasks unaffected.
	w := e.req("PUT", "/api/c2/tasks/"+taskA.ID+"/settings", `{"max_sessions":1}`)
	e.mustJSON(w, 200, nil)
	connA1, sidA1 := e.handshakeSession(t, port, tokenA)
	defer connA1.Close()
	e.waitActive(t, taskA.N, 1)
	connA2 := e.connectTarget(t, port, []byte(tokenA+"\n"))
	c2WaitClosedWithReason(t, connA2)
	_ = connA2.Close()
	if rows, _ := e.m.pg.ListC2Sessions(&taskA.N, 10); len(rows) != 1 {
		t.Fatalf("task cap allowed extra session: %d", len(rows))
	}
	// Task B still accepted while A is at cap.
	connB, sidB := e.handshakeSession(t, port, tokenB)
	defer connB.Close()
	if sidB == sidA1 {
		t.Fatal("session ids collide")
	}
	if e.m.activeSessionsForTask(taskA.N) != 1 || e.m.activeSessionsForTask(taskB.N) != 1 {
		t.Fatalf("active counts A=%d B=%d", e.m.activeSessionsForTask(taskA.N), e.m.activeSessionsForTask(taskB.N))
	}
	// Close A, then a new A session is accepted.
	w = e.req("POST", "/api/c2/sessions/"+fmtInt(sidA1)+"/close", "")
	e.mustJSON(w, 200, nil)
	connA3, sidA3 := e.handshakeSession(t, port, tokenA)
	defer connA3.Close()
	if e.m.activeSessionsForTask(taskA.N) != 1 {
		t.Fatalf("A active after reopen = %d", e.m.activeSessionsForTask(taskA.N))
	}
	// Close B and A3 before the global-cap phase.
	_ = e.req("POST", "/api/c2/sessions/"+fmtInt(sidB)+"/close", "")
	_ = e.req("POST", "/api/c2/sessions/"+fmtInt(sidA3)+"/close", "")
	e.waitActive(t, taskA.N, 0)
	e.waitActive(t, taskB.N, 0)

	// Global cap 1: B rejected while A active, A unaffected; after A closes B accepted.
	w = e.req("PUT", "/api/c2/settings", `{"global_max_sessions":1}`)
	e.mustJSON(w, 200, nil)
	connG1, sidG1 := e.handshakeSession(t, port, tokenA)
	defer connG1.Close()
	connG2 := e.connectTarget(t, port, []byte(tokenB+"\n"))
	c2WaitClosedWithReason(t, connG2)
	_ = connG2.Close()
	if e.m.activeSessionsForTask(taskB.N) != 0 {
		t.Fatalf("global cap allowed B: %d", e.m.activeSessionsForTask(taskB.N))
	}
	if e.m.getLiveSession(sidG1) == nil {
		t.Fatal("global cap rejection affected existing A session")
	}
	_ = e.req("POST", "/api/c2/sessions/"+fmtInt(sidG1)+"/close", "")
	connG3, sidG3 := e.handshakeSession(t, port, tokenB)
	defer connG3.Close()

	// Handshake-in-flight connections do not count toward caps: open raw TCP
	// connections without a token line, then a valid handshake must still pass.
	_ = e.req("POST", "/api/c2/sessions/"+fmtInt(sidG3)+"/close", "")
	e.waitActive(t, taskB.N, 0)
	inflight := make([]net.Conn, 0, 5)
	for i := 0; i < 5; i++ {
		c := e.connectTarget(t, port, nil)
		inflight = append(inflight, c)
	}
	connIn, sidIn := e.handshakeSession(t, port, tokenB)
	defer connIn.Close()
	if e.m.getLiveSession(sidIn) == nil {
		t.Fatal("in-flight handshakes blocked active session")
	}
	for _, c := range inflight {
		_ = c.Close()
	}
	time.Sleep(150 * time.Millisecond) // let malformed in-flight closes reach the control plane
	_ = e.req("POST", "/api/c2/sessions/"+fmtInt(sidIn)+"/close", "")

	// Failed handshake rate limit: 20/min/IP, throttled log events.
	e.m.limiter = newC2RateLimiter()
	origNow := e.m.nowFn
	oldWriter := log.Writer()
	var logBuf c2LockedLogBuffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldWriter)
	for i := 0; i < 20; i++ {
		c := e.connectTarget(t, port, []byte("bad-token\n"))
		c2WaitClosedWithReason(t, c)
		_ = c.Close()
	}
	logText := logBuf.String()
	if !strings.Contains(logText, `"action":"handshake_failed"`) {
		t.Fatalf("failed handshake not logged: %s", logText)
	}
	if n := strings.Count(logText, `"action":"handshake_failed"`); n > 2 {
		t.Fatalf("failed handshake logs not throttled: %d lines", n)
	}
	// 21st attempt with a valid token is rate-limited.
	connR := e.connectTarget(t, port, []byte(tokenC+"\n"))
	c2WaitClosedWithReason(t, connR)
	_ = connR.Close()
	if e.m.activeSessionsForTask(taskC.N) != 0 {
		t.Fatal("rate-limited handshake created a session")
	}
	// After the 60s window a valid token succeeds again.
	base := time.Now()
	e.m.nowFn = func() time.Time { return base.Add(2 * time.Minute) }
	connR2, sidR2 := e.handshakeSession(t, port, tokenC)
	defer connR2.Close()
	if e.m.getLiveSession(sidR2) == nil {
		t.Fatal("valid handshake failed after rate window")
	}
	e.m.nowFn = origNow
	_ = e.req("POST", "/api/c2/sessions/"+fmtInt(sidR2)+"/close", "")
	e.waitActive(t, taskC.N, 0)

	// Slow token line: fixed handshake deadline closes without a session.
	slow := e.connectTarget(t, port, nil)
	defer slow.Close()
	_ = slow.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := slow.Read(buf); err == nil {
		t.Fatal("slow token line was not closed")
	}
	if e.m.activeSessionsForTask(taskC.N) != 0 {
		t.Fatal("slow token line created a session")
	}

	// Idle timeout semantics: attach/read do not reset last_active; bytes in/out
	// do; sweep closes with idle_timeout and notifies attached terminals.
	w = e.req("PUT", "/api/c2/settings", `{"idle_timeout_seconds":60}`)
	e.mustJSON(w, 200, nil)
	connI, sidI := e.handshakeSession(t, port, tokenC)
	defer connI.Close()
	live := e.m.getLiveSession(sidI)
	if live == nil {
		t.Fatal("no live session for idle test")
	}
	live.mu.Lock()
	lastBefore := live.lastActive
	live.mu.Unlock()
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	ws, resp, err := c2WSDial(t, srv, sidI, e.jwt, srv.URL)
	if err != nil {
		t.Fatalf("idle ws dial: %v resp=%v", err, resp)
	}
	defer ws.Close()
	_ = c2ReadWS(t, ws) // ready
	time.Sleep(40 * time.Millisecond)
	live.mu.Lock()
	lastAfterAttach := live.lastActive
	live.mu.Unlock()
	if !lastAfterAttach.Equal(lastBefore) {
		t.Fatalf("browser attach reset lastActive: %v -> %v", lastBefore, lastAfterAttach)
	}
	// Browser write counts as bytes out and resets activity.
	if err := ws.WriteJSON(map[string]any{"type": "input", "data": base64.StdEncoding.EncodeToString([]byte("idle-check\n"))}); err != nil {
		t.Fatal(err)
	}
	readTargetExact(t, connI, []byte("idle-check\n"))
	deadline := time.Now().Add(2 * time.Second)
	reset := false
	for time.Now().Before(deadline) {
		live.mu.Lock()
		updated := live.lastActive.After(lastBefore)
		live.mu.Unlock()
		if updated {
			reset = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !reset {
		t.Fatal("bytes out did not reset lastActive")
	}
	// Sweep at now+61s closes as idle_timeout.
	e.m.sweepIdle(time.Now().Add(61 * time.Second))
	rowI, _ := e.m.pg.GetC2Session(sidI)
	if rowI == nil || rowI.Status != "closed" || rowI.CloseReason != "idle_timeout" {
		t.Fatalf("idle sweep row = %+v", rowI)
	}
	sawIdle := false
	for i := 0; i < 6; i++ {
		msg := c2ReadWS(t, ws)
		if msg.Type == "status" && msg.Status == "closed" {
			if msg.CloseReason != "idle_timeout" {
				t.Fatalf("idle close reason = %q", msg.CloseReason)
			}
			sawIdle = true
			break
		}
	}
	if !sawIdle {
		t.Fatal("terminal did not receive idle_timeout close")
	}
}
