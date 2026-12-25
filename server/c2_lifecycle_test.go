package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sebastianmkk/artifex/db"
)

func TestC2DisabledBehaviorAndSavingEnabledFalse(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-disabled")
	token := e.taskToken(t, task.N)
	conn, sid := e.handshakeSession(t, port, token)
	defer conn.Close()
	live := e.m.getLiveSession(sid)
	if live == nil {
		t.Fatal("no live session")
	}
	// Produce an output byte so the transcript has content.
	if _, err := conn.Write([]byte("before-disable")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	sidStr := fmtInt(sid)

	// Saving enabled=false has the same effect as Stop Listener.
	w := e.req("PUT", "/api/c2/settings", `{"enabled":false}`)
	e.mustJSON(w, 200, nil)
	if e.m.c2Enabled() || e.m.listenerSnapshot()["running"] == true {
		t.Fatalf("enabled=false did not stop listener: enabled=%v snap=%v", e.m.c2Enabled(), e.m.listenerSnapshot())
	}
	row, err := e.m.pg.GetC2Session(sid)
	if err != nil || row == nil || row.Status != "closed" || row.CloseReason != "listener_stopped" {
		t.Fatalf("session after enabled=false: %+v err=%v", row, err)
	}
	// Token kept across disable.
	if tok, err := e.m.pg.GetC2TaskToken(task.N); err != nil || tok != token {
		t.Fatalf("token after disable err=%v", err)
	}

	// Reading meta and historical session metadata remains available.
	var meta struct {
		Settings C2GlobalSettings `json:"settings"`
		Listener map[string]any   `json:"listener"`
	}
	w = e.req("GET", "/api/c2/meta?task_id="+task.ID, "")
	e.mustJSON(w, 200, &meta)
	if meta.Settings.Enabled || meta.Listener["running"] == true {
		t.Fatalf("disabled meta = %+v / %v", meta.Settings, meta.Listener)
	}
	var list struct {
		Sessions []map[string]any `json:"sessions"`
		Count    int              `json:"count"`
	}
	w = e.req("GET", "/api/c2/sessions?task_id="+task.ID, "")
	e.mustJSON(w, 200, &list)
	if list.Count != 1 || list.Sessions[0]["status"] != "closed" {
		t.Fatalf("historical list = %+v", list)
	}
	w = e.req("GET", "/api/c2/sessions/"+sidStr, "")
	e.mustJSON(w, 200, nil)
	w = e.req("GET", "/api/c2/sessions/"+sidStr+"/transcript", "")
	if w.Code != 200 {
		t.Fatalf("transcript while disabled code=%d body=%s", w.Code, w.Body.String())
	}

	// Terminal/control APIs and WebSocket calls are rejected while disabled.
	control := []struct {
		path string
		body string
	}{
		{"/lease", `{"lease_holder":"browser"}`},
		{"/origin", `{"origin":"manual"}`},
		{"/asset", `{"asset_id":null}`},
		{"/foothold", `{"foothold_id":null}`},
		{"/findings", `{"attach":[],"detach":[]}`},
		{"/create-finding", `{"name":"x","vulnclass":"x","severity":"low"}`},
		{"/hints", `{"peer_hostname_hint":"h"}`},
		{"/close", ``},
		{"/agent/stop", ``},
		{"/agent/resume", ``},
	}
	for _, tc := range control {
		w = e.req("POST", "/api/c2/sessions/"+sidStr+tc.path, tc.body)
		if w.Code != http.StatusConflict {
			t.Fatalf("disabled %s code=%d body=%s", tc.path, w.Code, w.Body.String())
		}
		var f map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &f)
		if f["field"] != "enabled" {
			t.Fatalf("disabled %s field=%v body=%s", tc.path, f["field"], w.Body.String())
		}
	}
	// WebSocket terminal rejected (409 enabled).
	srv := httptestServer(e.h)
	defer srv.Close()
	_, resp, derr := c2WSDial(t, srv, sid, e.jwt, srv.URL)
	if derr == nil || resp == nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("disabled ws dial err=%v resp=%v", derr, resp)
	}

	// Token management remains available while disabled.
	w = e.req("GET", "/api/c2/tasks/"+task.ID+"/token", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), token) {
		t.Fatalf("token get while disabled code=%d", w.Code)
	}
	w = e.req("POST", "/api/c2/tasks/"+task.ID+"/token/regenerate", "")
	if w.Code != 200 {
		t.Fatalf("token regenerate while disabled code=%d", w.Code)
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &tokResp)
	if tokResp.Token == token || tokResp.Token == "" {
		t.Fatalf("regenerate while disabled token=%q", tokResp.Token)
	}

	// Re-enable and start again: old session stays closed, new handshake works.
	w = e.req("POST", "/api/c2/listeners/start", "")
	if w.Code != 200 {
		t.Fatalf("restart after disable code=%d body=%s", w.Code, w.Body.String())
	}
	conn2, sid2 := e.handshakeSession(t, port, tokResp.Token)
	defer conn2.Close()
	if sid2 == sid {
		t.Fatalf("new session reused id %d", sid2)
	}
	row2, _ := e.m.pg.GetC2Session(sid2)
	if row2 == nil || row2.Status != "active" {
		t.Fatalf("new session row = %+v", row2)
	}
	rowOld, _ := e.m.pg.GetC2Session(sid)
	if rowOld.Status != "closed" || rowOld.CloseReason != "listener_stopped" {
		t.Fatalf("old session changed: %+v", rowOld)
	}
}

func httptestServer(h http.Handler) *httptest.Server {
	return httptest.NewServer(h)
}

func TestC2TaskDeletionRemovesAllC2Data(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task1 := e.createTask(t, "c2-delete-1")
	task2 := e.createTask(t, "c2-delete-2")
	token1 := e.taskToken(t, task1.N)
	token2 := e.taskToken(t, task2.N)
	conn1, sid1 := e.handshakeSession(t, port, token1)
	defer conn1.Close()
	conn2, sid2 := e.handshakeSession(t, port, token2)
	defer conn2.Close()
	e.waitActive(t, task1.N, 1)
	e.waitActive(t, task2.N, 1)

	// Create output and a finding link so all C2 data exists before deletion.
	if _, err := conn1.Write([]byte("delete-me-transcript")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if l := e.m.getLiveSession(sid1); l != nil {
			l.mu.Lock()
			n := l.bytesIn
			l.mu.Unlock()
			if n > 0 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	row1, _ := e.m.pg.GetC2Session(sid1)
	if row1 == nil || row1.TranscriptPath == "" {
		t.Fatalf("session1 row = %+v", row1)
	}
	transcriptPath := row1.TranscriptPath
	transcriptDir := filepath.Dir(transcriptPath)
	if _, err := os.Stat(transcriptPath); err != nil {
		t.Fatalf("transcript missing before delete: %v", err)
	}
	fid, err := e.m.pg.AddFinding(task1.N, 0, "rce", "RCE", db.SeverityHigh, "s", "e", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.m.pg.C2AttachFindings(sid1, []int64{fid}); err != nil {
		t.Fatal(err)
	}

	oldWriter := log.Writer()
	var logBuf c2LockedLogBuffer
	log.SetOutput(&logBuf)
	w := e.req("DELETE", "/api/tasks/"+task1.ID, `{}`)
	log.SetOutput(oldWriter)
	if w.Code != 200 {
		t.Fatalf("delete task code=%d body=%s", w.Code, w.Body.String())
	}
	logText := logBuf.String()
	if !strings.Contains(logText, `"action":"task_c2_cleanup"`) {
		t.Fatalf("audit missing task_c2_cleanup: %s", logText)
	}
	if !strings.Contains(logText, `"close_reason":"task_deleted"`) {
		t.Fatalf("audit missing session close task_deleted: %s", logText)
	}
	// Row cascaded away with the task; live session gone; target connection
	// closed by the listener close frame.
	if rowNow, _ := e.m.pg.GetC2Session(sid1); rowNow != nil {
		t.Fatalf("session row survived task delete: %+v", rowNow)
	}
	if e.m.getLiveSession(sid1) != nil {
		t.Fatal("live session survived task delete")
	}
	c2WaitClosedWithReason(t, conn1)
	// All C2 rows for task1 are gone.
	for _, q := range []struct {
		name string
		sql  string
	}{
		{"tokens", `SELECT count(*) FROM c2_task_tokens WHERE task_id=$1`},
		{"settings", `SELECT count(*) FROM c2_task_settings WHERE task_id=$1`},
		{"sessions", `SELECT count(*) FROM c2_sessions WHERE task_id=$1`},
	} {
		var n int
		if err := e.m.pg.QueryRow(q.sql, task1.N).Scan(&n); err != nil || n != 0 {
			t.Fatalf("after delete %s count=%d err=%v", q.name, n, err)
		}
	}
	var links int
	if err := e.m.pg.QueryRow(`SELECT count(*) FROM c2_session_findings WHERE session_id=$1`, sid1).Scan(&links); err != nil || links != 0 {
		t.Fatalf("after delete finding links=%d err=%v", links, err)
	}
	if _, err := os.Stat(transcriptPath); !os.IsNotExist(err) {
		t.Fatalf("transcript survived task delete: %v", err)
	}
	if _, err := os.Stat(transcriptDir); !os.IsNotExist(err) {
		t.Fatalf("transcript dir survived task delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.m.evidenceRoot, "tasks", fmt.Sprint(task1.N))); !os.IsNotExist(err) {
		t.Fatalf("task evidence dir survived delete: %v", err)
	}
	// Task2 session unaffected and live.
	row2, _ := e.m.pg.GetC2Session(sid2)
	if row2 == nil || row2.Status != "active" || e.m.getLiveSession(sid2) == nil {
		t.Fatalf("task2 session affected: %+v", row2)
	}
	// Old task1 token now fails handshake.
	oldConn := e.connectTarget(t, port, []byte(token1+"\n"))
	c2WaitClosedWithReason(t, oldConn)
	_ = oldConn.Close()
	if e.m.activeSessionsForTask(task1.N) != 0 {
		t.Fatal("deleted task accepted a new session")
	}
	// Existing task2 live session still exchanges bytes.
	if _, err := conn2.Write([]byte("still-here")); err != nil {
		t.Fatal(err)
	}
	if err := e.m.writeSessionInput(e.m.getLiveSession(sid2), []byte("ok\n"), "browser"); err != nil {
		t.Fatalf("task2 write after task1 delete: %v", err)
	}
}

func TestC2AuditLogActionsAndNoToken(t *testing.T) {
	e := newC2TestEnv(t)
	oldWriter := log.Writer()
	var logBuf c2LockedLogBuffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldWriter)

	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-audit")
	idStr := task.ID

	// Token retrieval, rotation, revoke, regenerate.
	var tok1, tok2, tok3 string
	var tokResp struct {
		Token string `json:"token"`
	}
	w := e.req("GET", "/api/c2/tasks/"+idStr+"/token", "")
	e.mustJSON(w, 200, &tokResp)
	tok1 = tokResp.Token
	w = e.req("POST", "/api/c2/tasks/"+idStr+"/token/regenerate", "")
	e.mustJSON(w, 200, &tokResp)
	tok2 = tokResp.Token
	w = e.req("POST", "/api/c2/tasks/"+idStr+"/token/revoke", "")
	e.mustJSON(w, 200, nil)
	w = e.req("POST", "/api/c2/tasks/"+idStr+"/token/regenerate", "")
	e.mustJSON(w, 200, &tokResp)
	tok3 = tokResp.Token

	// Live session and every session metadata mutation action.
	conn, sid := e.handshakeSession(t, port, tok3)
	defer conn.Close()
	sidStr := fmtInt(sid)
	var assetID, footholdID int64
	if err := e.m.pg.QueryRow(`INSERT INTO assets(type, ip, task_ids) VALUES ('ip','10.20.0.1',ARRAY[$1::bigint]) RETURNING id`, task.N).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	if err := e.m.pg.QueryRow(`INSERT INTO footholds(task_id, asset_id, label) VALUES ($1,$2,'fh') RETURNING id`, task.N, assetID).Scan(&footholdID); err != nil {
		t.Fatal(err)
	}
	fid, err := e.m.pg.AddFinding(task.N, 0, "rce", "RCE", db.SeverityHigh, "s", "e", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/hints", `{"peer_hostname_hint":"host-1"}`},
		{"/lease", `{"lease_holder":"agent"}`},
		{"/asset", fmt.Sprintf(`{"asset_id":%d}`, assetID)},
		{"/foothold", fmt.Sprintf(`{"foothold_id":%d}`, footholdID)},
		{"/findings", fmt.Sprintf(`{"attach":[%d]}`, fid)},
		{"/origin", `{"origin":"rce"}`},
		{"/create-finding", `{"name":"C2","vulnclass":"rce","severity":"high","summary":"s","evidence":"e"}`},
		{"/agent/stop", ``},
		{"/agent/resume", ``},
		{"/close", ``},
	} {
		w = e.req("POST", "/api/c2/sessions/"+sidStr+tc.path, tc.body)
		if w.Code != 200 {
			log.SetOutput(oldWriter)
			t.Fatalf("audit setup %s code=%d body=%s", tc.path, w.Code, w.Body.String())
		}
	}
	w = e.req("POST", "/api/c2/listeners/stop", "")
	e.mustJSON(w, 200, nil)
	logText := logBuf.String()

	for _, action := range []string{
		"listener_start", "listener_stop", "session_create", "session_close",
		"token_retrieve", "token_regenerate", "token_revoke", "hints_change",
		"lease_change", "asset_change", "foothold_change", "findings_change",
		"origin_change", "finding_create", "agent_stop", "agent_resume",
	} {
		if !strings.Contains(logText, `"action":"`+action+`"`) {
			t.Errorf("audit log missing action %q", action)
		}
	}
	for _, tok := range []string{tok1, tok2, tok3} {
		if tok == "" {
			t.Fatal("empty token generated")
		}
		if strings.Contains(logText, tok) {
			t.Errorf("audit log leaked token %q", tok)
		}
	}
}

func TestC2RedactorScrollbackRingAndTranscriptCap(t *testing.T) {
	token := "c2t_abcdef1234567890"
	r := newC2Redactor(token)
	chunks := []string{"hello ", "c2t_ab", "cdef", "1234567890 world ", token, " tail c2t_"}
	var out []byte
	for _, c := range chunks {
		out = append(out, r.Process([]byte(c))...)
	}
	out = append(out, r.Flush()...)
	want := "hello [REDACTED] world [REDACTED] tail c2t_"
	if string(out) != want {
		t.Fatalf("redactor output = %q want %q", out, want)
	}
	if bytes.Contains(out, []byte(token)) {
		t.Fatal("redactor leaked token")
	}
	// Empty token passes data through.
	pass := newC2Redactor("")
	if got := pass.Process([]byte("plain")); string(got) != "plain" {
		t.Fatalf("empty redactor = %q", got)
	}
	// Token split across every byte is still redacted.
	r2 := newC2Redactor(token)
	var out2 []byte
	for i := 0; i < len(token); i++ {
		out2 = append(out2, r2.Process([]byte{token[i]})...)
	}
	out2 = append(out2, r2.Flush()...)
	if string(out2) != "[REDACTED]" {
		t.Fatalf("byte-split redaction = %q", out2)
	}

	// Ring capacity and wrapping.
	ring := newC2Ring(16)
	ring.Write([]byte("0123456789abcdef"))
	if got := string(ring.Bytes()); got != "0123456789abcdef" {
		t.Fatalf("ring full = %q", got)
	}
	ring.Write([]byte("XYZ"))
	if got := string(ring.Bytes()); got != "3456789abcdefXYZ" {
		t.Fatalf("ring wrap = %q", got)
	}
	big := []byte("ABCDEFGHIJKLMNOPQRST")
	ring.Write(big)
	if got := string(ring.Bytes()); got != "EFGHIJKLMNOPQRST" {
		t.Fatalf("ring oversize = %q", got)
	}
	if ring.Len() != 16 {
		t.Fatalf("ring len = %d", ring.Len())
	}
	mut := ring.Bytes()
	mut[0] = 'z'
	if string(ring.Bytes())[0] == 'z' {
		t.Fatal("ring Bytes returned internal buffer")
	}

	// Transcript cap and redaction.
	dir := t.TempDir()
	path := filepath.Join(dir, "session.log")
	f, err := openC2Transcript(path, 1024, newC2Redactor(token))
	if err != nil {
		t.Fatal(err)
	}
	tr := &c2Transcript{f: f, red: newC2Redactor(token), cap: 1024}
	payload := bytes.Repeat([]byte("a"), 500)
	payload = append(payload, []byte(token)...)
	payload = append(payload, bytes.Repeat([]byte("b"), 1200)...)
	tr.Write(payload)
	// Split token write + close flushes pending bytes.
	tr.Write([]byte(token[:8]))
	tr.Write([]byte(token[8:]))
	tr.Close()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("transcript mode = %o", st.Mode().Perm())
	}
	if st.Size() > 1024 {
		t.Fatalf("transcript size = %d > 1024", st.Size())
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte(token)) {
		t.Fatalf("transcript leaked token")
	}
	if !bytes.Contains(body, []byte("[REDACTED]")) {
		t.Fatalf("transcript missing redaction marker")
	}

	// Redacting a huge stream into a small cap writes exactly cap bytes.
	path2 := filepath.Join(dir, "cap.log")
	f2, err := openC2Transcript(path2, 64, newC2Redactor(token))
	if err != nil {
		t.Fatal(err)
	}
	tr2 := &c2Transcript{f: f2, red: newC2Redactor(token), cap: 64}
	for i := 0; i < 100; i++ {
		tr2.Write([]byte("0123456789"))
	}
	tr2.Close()
	st2, _ := os.Stat(path2)
	if st2.Size() != 64 {
		t.Fatalf("capped transcript size = %d want 64", st2.Size())
	}
	// Write after Close is a no-op.
	tr2.Write([]byte("more"))
}

func TestC2RegenerateKeepsOldTokenRedactedInLiveTranscript(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-regen-redact")
	tokenA := e.taskToken(t, task.N)
	conn, sid := e.handshakeSession(t, port, tokenA)
	defer conn.Close()
	live := e.m.getLiveSession(sid)
	if live == nil || live.transcriptPath == "" {
		t.Fatal("missing live session/transcript")
	}
	path := live.transcriptPath
	// Split old token A across a Regenerate boundary to exercise pending hold.
	split := len(tokenA) / 2
	if _, err := conn.Write([]byte(tokenA[:split])); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		live.mu.Lock()
		n := live.bytesIn
		live.mu.Unlock()
		if n >= int64(split) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	w := e.req("POST", "/api/c2/tasks/"+task.ID+"/token/regenerate", "")
	var tokResp struct {
		Token string `json:"token"`
	}
	e.mustJSON(w, 200, &tokResp)
	tokenB := tokResp.Token
	if tokenB == "" || tokenB == tokenA {
		t.Fatalf("bad regenerated token")
	}
	// Complete old token A plus echo new token B on the same live session.
	tail := tokenA[split:] + " mid " + tokenB
	if _, err := conn.Write([]byte(tail)); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		live.mu.Lock()
		n := live.bytesIn
		live.mu.Unlock()
		if n >= int64(split+len(tail)) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	w = e.req("POST", "/api/c2/sessions/"+fmtInt(sid)+"/close", "")
	e.mustJSON(w, 200, nil)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte(tokenA)) {
		t.Fatalf("old token leaked into transcript: %q", body)
	}
	if bytes.Contains(body, []byte(tokenB)) {
		t.Fatalf("new token leaked into transcript: %q", body)
	}
	if !bytes.Contains(body, []byte("[REDACTED]")) {
		t.Fatalf("transcript missing redaction: %q", body)
	}
}

func TestC2HandshakeFailsClosedWhenMasterKeyUnavailable(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-nokey")
	token := e.taskToken(t, task.N)
	vault := e.m.pg.CredentialVault()
	e.m.pg.SetCredentialVault(nil)
	defer e.m.pg.SetCredentialVault(vault)

	// Existing API token retrieval reports 503 with field error.
	w := e.req("GET", "/api/c2/tasks/"+task.ID+"/token", "")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("token get without key code=%d body=%s", w.Code, w.Body.String())
	}
	var ferr map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &ferr)
	if ferr["field"] != "token" {
		t.Fatalf("token get field=%v", ferr["field"])
	}
	// New handshake is rejected without creating a session or transcript.
	conn := e.connectTarget(t, port, []byte(token+"\n"))
	defer conn.Close()
	c2WaitClosedWithReason(t, conn)
	if n := e.m.activeSessionsForTask(task.N); n != 0 {
		t.Fatalf("handshake created %d session(s) without redaction token", n)
	}
	rows, err := e.m.pg.ListC2Sessions(&task.N, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("handshake rows without key = %+v", rows)
	}
	dir := filepath.Join(e.m.evidenceRoot, "tasks", fmt.Sprint(task.N))
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Fatalf("transcript files created without key: %v", entries)
		}
	}
	// Existing task token still decrypts after restoring the key.
	e.m.pg.SetCredentialVault(vault)
	conn2, sid := e.handshakeSession(t, port, token)
	defer conn2.Close()
	if e.m.getLiveSession(sid) == nil {
		t.Fatal("handshake failed after key restored")
	}
}

func TestC2RevokeThenRegenerateRedactsOldTokenInNewSession(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-revoke-redact")
	tokenA := e.taskToken(t, task.N)
	w := e.req("POST", "/api/c2/tasks/"+task.ID+"/token/revoke", "")
	e.mustJSON(w, 200, nil)
	w = e.req("POST", "/api/c2/tasks/"+task.ID+"/token/regenerate", "")
	var tokResp struct {
		Token string `json:"token"`
	}
	e.mustJSON(w, 200, &tokResp)
	tokenB := tokResp.Token
	if tokenB == "" || tokenB == tokenA {
		t.Fatal("bad regenerated token")
	}
	conn, sid := e.handshakeSession(t, port, tokenB)
	defer conn.Close()
	live := e.m.getLiveSession(sid)
	if live == nil || live.transcriptPath == "" {
		t.Fatal("missing live session/transcript")
	}
	path := live.transcriptPath
	payload := "old=" + tokenA + " new=" + tokenB + "\n"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		live.mu.Lock()
		n := live.bytesIn
		live.mu.Unlock()
		if n >= int64(len(payload)) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	w = e.req("POST", "/api/c2/sessions/"+fmtInt(sid)+"/close", "")
	e.mustJSON(w, 200, nil)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte(tokenA)) {
		t.Fatalf("revoked old token leaked into transcript: %q", body)
	}
	if bytes.Contains(body, []byte(tokenB)) {
		t.Fatalf("new token leaked into transcript: %q", body)
	}
	if !bytes.Contains(body, []byte("[REDACTED]")) {
		t.Fatalf("transcript missing redaction: %q", body)
	}
}

func TestC2SweepOrphanEvidenceRemovesStaleFiles(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task := e.createTask(t, "c2-sweep")
	conn, sid := e.handshakeSession(t, port, e.taskToken(t, task.N))
	defer conn.Close()
	live := e.m.getLiveSession(sid)
	if live == nil || live.transcriptPath == "" {
		t.Fatal("missing transcript")
	}
	goodPath := live.transcriptPath
	if _, err := conn.Write([]byte("keep")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	orphanTaskDir := filepath.Join(e.m.evidenceRoot, "tasks", "99999999")
	if err := os.MkdirAll(orphanTaskDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphanTaskDir, "1.log"), []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	taskDir := filepath.Dir(goodPath)
	orphanSessionLog := filepath.Join(taskDir, "99999999.log")
	if err := os.WriteFile(orphanSessionLog, []byte("orphan-session"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirs, files := e.m.sweepOrphanEvidence()
	if dirs != 1 {
		t.Fatalf("orphan task dirs removed = %d want 1", dirs)
	}
	if files != 1 {
		t.Fatalf("orphan session files removed = %d want 1", files)
	}
	if _, err := os.Stat(orphanTaskDir); !os.IsNotExist(err) {
		t.Fatalf("orphan task dir survived: %v", err)
	}
	if _, err := os.Stat(orphanSessionLog); !os.IsNotExist(err) {
		t.Fatalf("orphan session log survived: %v", err)
	}
	if _, err := os.Stat(goodPath); err != nil {
		t.Fatalf("live transcript removed: %v", err)
	}
}
