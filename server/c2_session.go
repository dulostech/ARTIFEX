package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sebastianmkk/artifex/c2proto"
	"github.com/sebastianmkk/artifex/db"
)

var (
	errC2SessionClosed       = errors.New("c2 session is closed")
	errC2AgentStopped        = errors.New("c2 agent is stopped for this session")
	errC2ListenerUnavailable = errors.New("c2 listener is unavailable")
	errC2TokenUnavailable    = errors.New("c2 token plaintext is unavailable for transcript redaction")
)

// c2Redactor replaces occurrences of any known task token in a byte stream,
// holding back a possible partial match at the tail so tokens split across
// chunks are still redacted. It retains all tokens issued during a live
// session's lifetime (including tokens replaced by Regenerate).
type c2Redactor struct {
	tokens  [][]byte
	pending []byte
}

func newC2Redactor(tokens ...string) *c2Redactor {
	r := &c2Redactor{}
	r.AddTokens(tokens...)
	return r
}

// AddToken adds a token to the redaction set if not already present.
func (r *c2Redactor) AddToken(token string) {
	r.AddTokens(token)
}

func (r *c2Redactor) AddTokens(tokens ...string) {
	if r == nil {
		return
	}
	for _, token := range tokens {
		if token == "" {
			continue
		}
		t := []byte(token)
		seen := false
		for _, existing := range r.tokens {
			if bytes.Equal(existing, t) {
				seen = true
				break
			}
		}
		if !seen {
			r.tokens = append(r.tokens, append([]byte(nil), t...))
		}
	}
}

// SetToken replaces the redaction set with one token.
func (r *c2Redactor) SetToken(token string) {
	if r == nil {
		return
	}
	r.tokens = nil
	r.AddToken(token)
}

func (r *c2Redactor) Process(p []byte) []byte {
	if r == nil || len(r.tokens) == 0 {
		return p
	}
	r.pending = append(r.pending, p...)
	var out []byte
	repl := []byte("[REDACTED]")
	for {
		bestIdx := -1
		bestLen := 0
		for _, tok := range r.tokens {
			i := bytes.Index(r.pending, tok)
			if i < 0 {
				continue
			}
			if bestIdx < 0 || i < bestIdx || (i == bestIdx && len(tok) > bestLen) {
				bestIdx = i
				bestLen = len(tok)
			}
		}
		if bestIdx < 0 {
			break
		}
		out = append(out, r.pending[:bestIdx]...)
		out = append(out, repl...)
		r.pending = append(r.pending[:0], r.pending[bestIdx+bestLen:]...)
	}
	maxHold := 0
	for _, tok := range r.tokens {
		if len(tok)-1 > maxHold {
			maxHold = len(tok) - 1
		}
	}
	if maxHold > len(r.pending) {
		maxHold = len(r.pending)
	}
	hold := 0
	for k := maxHold; k > 0; k-- {
		suffix := r.pending[len(r.pending)-k:]
		for _, tok := range r.tokens {
			if k < len(tok) && bytes.Equal(suffix, tok[:k]) {
				hold = k
				break
			}
		}
		if hold > 0 {
			break
		}
	}
	if hold < len(r.pending) {
		out = append(out, r.pending[:len(r.pending)-hold]...)
		r.pending = append(r.pending[:0], r.pending[len(r.pending)-hold:]...)
	}
	return out
}

func (r *c2Redactor) Flush() []byte {
	if r == nil {
		return nil
	}
	out := r.pending
	r.pending = nil
	return out
}

// c2Ring is a bounded scrollback byte ring.
type c2Ring struct {
	buf []byte
	cap int
}

func newC2Ring(capacity int) *c2Ring {
	if capacity <= 0 {
		capacity = c2ScrollbackCap
	}
	return &c2Ring{cap: capacity}
}

func (r *c2Ring) Write(p []byte) {
	if r == nil || len(p) == 0 {
		return
	}
	if len(p) >= r.cap {
		r.buf = append(r.buf[:0], p[len(p)-r.cap:]...)
		return
	}
	if len(r.buf)+len(p) > r.cap {
		drop := len(r.buf) + len(p) - r.cap
		r.buf = append(r.buf[:0], r.buf[drop:]...)
	}
	r.buf = append(r.buf, p...)
}

func (r *c2Ring) Bytes() []byte {
	if r == nil {
		return nil
	}
	return append([]byte(nil), r.buf...)
}

func (r *c2Ring) Len() int {
	if r == nil {
		return 0
	}
	return len(r.buf)
}

// c2Transcript is the control-plane-owned session evidence file. It is capped
// at 64 MiB and runs all writes through the task-token redactor.
type c2Transcript struct {
	mu      sync.Mutex
	f       *os.File
	red     *c2Redactor
	written int64
	cap     int64
}

func openC2Transcript(path string, capacity int64, red *c2Redactor) (*os.File, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	_ = f.Chmod(0o600)
	return f, nil
}

func (t *c2Transcript) Write(p []byte) {
	if t == nil || len(p) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.f == nil {
		return
	}
	out := t.red.Process(p)
	if t.written >= t.cap {
		return
	}
	if int64(len(out)) > t.cap-t.written {
		out = out[:t.cap-t.written]
	}
	if len(out) > 0 {
		if n, err := t.f.Write(out); err == nil {
			t.written += int64(n)
		}
	}
}

func (t *c2Transcript) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.f == nil {
		return
	}
	if t.red != nil && t.written < t.cap {
		out := t.red.Flush()
		if int64(len(out)) > t.cap-t.written {
			out = out[:t.cap-t.written]
		}
		if len(out) > 0 {
			if n, err := t.f.Write(out); err == nil {
				t.written += int64(n)
			}
		}
	}
	_ = t.f.Close()
	t.f = nil
}

func (t *c2Transcript) AddTokens(tokens ...string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.red != nil {
		t.red.AddTokens(tokens...)
	}
}

func (t *c2Transcript) SetToken(token string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.red != nil {
		t.red.SetToken(token)
	}
}

// c2LiveSession is the in-memory runtime state for one active TCP session.
// It is never checkpointed or resumed across restarts.
type c2LiveSession struct {
	id             int64
	taskID         int64
	listener       *c2ListenerState
	peerAddr       string
	transcriptPath string
	createdAt      time.Time

	mu           sync.Mutex
	closed       bool
	closeReason  string
	scrollback   *c2Ring
	subs         map[*c2Subscriber]struct{}
	outNotify    chan struct{} // closed+replaced when output arrives or the session closes (c2_session_wait)
	agentStopped bool
	lease        string
	bytesIn      int64
	bytesOut     int64
	lastActive   time.Time
	transcript   *c2Transcript
}

func (m *c2Manager) newLiveSession(st *c2ListenerState, row *db.C2Session, transcriptPath string, tokens ...string) (*c2LiveSession, error) {
	if st == nil || st.stopping.Load() {
		return nil, errC2ListenerUnavailable
	}
	red := newC2Redactor(tokens...)
	if len(red.tokens) == 0 {
		return nil, errC2TokenUnavailable
	}
	tr := &c2Transcript{red: red, cap: m.maxTranscriptBytes}
	openedPath := ""
	if transcriptPath != "" {
		f, err := openC2Transcript(transcriptPath, m.maxTranscriptBytes, red)
		if err != nil {
			return nil, fmt.Errorf("open transcript: %w", err)
		}
		if m.pg == nil {
			_ = f.Close()
			_ = os.Remove(transcriptPath)
			return nil, errors.New("database unavailable")
		}
		if err := m.pg.SetC2SessionTranscriptPath(row.ID, transcriptPath); err != nil {
			_ = f.Close()
			_ = os.Remove(transcriptPath)
			return nil, fmt.Errorf("persist transcript path: %w", err)
		}
		tr.f = f
		openedPath = transcriptPath
	}
	now := m.nowFn()
	live := &c2LiveSession{
		id:             row.ID,
		taskID:         row.TaskID,
		listener:       st,
		peerAddr:       row.PeerAddr,
		transcriptPath: openedPath,
		createdAt:      row.CreatedAt,
		scrollback:     newC2Ring(m.scrollbackCap),
		subs:           map[*c2Subscriber]struct{}{},
		outNotify:      make(chan struct{}),
		lease:          row.LeaseHolder,
		lastActive:     now,
		transcript:     tr,
	}
	m.sessionsMu.Lock()
	m.sessions[row.ID] = live
	m.sessionsMu.Unlock()
	return live, nil
}

func (m *c2Manager) getLiveSession(id int64) *c2LiveSession {
	m.sessionsMu.Lock()
	defer m.sessionsMu.Unlock()
	return m.sessions[id]
}

func (sess *c2LiveSession) subscriberSnapshotLocked() []*c2Subscriber {
	if len(sess.subs) == 0 {
		return nil
	}
	out := make([]*c2Subscriber, 0, len(sess.subs))
	for sub := range sess.subs {
		out = append(out, sub)
	}
	return out
}

func (m *c2Manager) broadcastTo(subs []*c2Subscriber, msg []byte) {
	for _, sub := range subs {
		sub.send(msg)
	}
}

func (m *c2Manager) broadcastOutputTo(subs []*c2Subscriber, data []byte) {
	if len(subs) == 0 || len(data) == 0 {
		return
	}
	for off := 0; off < len(data); off += c2WSOutputChunk {
		end := off + c2WSOutputChunk
		if end > len(data) {
			end = len(data)
		}
		ev, err := json.Marshal(map[string]any{
			"type": "output",
			"data": base64.StdEncoding.EncodeToString(data[off:end]),
		})
		if err != nil {
			continue
		}
		m.broadcastTo(subs, ev)
	}
}

// handleSessionOutput records target output: scrollback, transcript, counters,
// DB activity and browser terminal broadcast.
func (m *c2Manager) handleSessionOutput(sess *c2LiveSession, data []byte) {
	if sess == nil || len(data) == 0 {
		return
	}
	now := m.nowFn()
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	sess.bytesIn += int64(len(data))
	sess.lastActive = now
	sess.scrollback.Write(data)
	sess.notifyOutputLocked()
	tr := sess.transcript
	subs := sess.subscriberSnapshotLocked()
	bi, bo := sess.bytesIn, sess.bytesOut
	sess.mu.Unlock()

	if tr != nil {
		tr.Write(data)
	}
	_ = m.pg.FlushC2SessionActivity(sess.id, bi, bo, now)
	m.audit("system", "session_output", sess.taskID, sess.id, "ok", map[string]any{"bytes": len(data)})
	m.broadcastOutputTo(subs, data)
}

// notifyOutputLocked wakes c2_session_wait waiters. Caller holds sess.mu.
func (sess *c2LiveSession) notifyOutputLocked() {
	if sess.outNotify != nil {
		close(sess.outNotify)
	}
	sess.outNotify = make(chan struct{})
}

// c2ReadResult is one bounded scrollback slice for the agent read/wait tools.
type c2ReadResult struct {
	SessionID     int64
	TaskID        int64
	Offset        int64
	NextOffset    int64
	EndOffset     int64
	RetainedStart int64
	Truncated     bool
	Data          []byte
	Closed        bool
	CloseReason   string
	AgentStopped  bool
	TimedOut      bool
}

// readRingLocked reads up to maxBytes from the session scrollback ring starting
// at an absolute stream offset. offset < 0 means "start of the retained window".
// Caller holds sess.mu. It never mutates lastActive (read/wait do not reset the
// idle timer).
func readRingLocked(sess *c2LiveSession, offset int64, maxBytes int) c2ReadResult {
	res := c2ReadResult{
		SessionID:    sess.id,
		TaskID:       sess.taskID,
		EndOffset:    sess.bytesIn,
		Closed:       sess.closed,
		CloseReason:  sess.closeReason,
		AgentStopped: sess.agentStopped,
	}
	ringStart := sess.bytesIn - int64(sess.scrollback.Len())
	if ringStart < 0 {
		ringStart = 0
	}
	res.RetainedStart = ringStart
	if offset < 0 {
		offset = ringStart
		// Starting at the retained window means earlier bytes were already
		// dropped from scrollback; surface that to the agent.
		if ringStart > 0 {
			res.Truncated = true
		}
	}
	if offset < ringStart {
		offset = ringStart
		res.Truncated = true
	}
	if offset > sess.bytesIn {
		offset = sess.bytesIn
	}
	res.Offset = offset
	if maxBytes > 0 && sess.bytesIn > offset {
		n := int64(maxBytes)
		if n > sess.bytesIn-offset {
			n = sess.bytesIn - offset
		}
		ring := sess.scrollback.Bytes()
		lo := offset - ringStart
		hi := lo + n
		if hi > int64(len(ring)) {
			hi = int64(len(ring))
		}
		if lo >= 0 && hi >= lo && hi <= int64(len(ring)) {
			res.Data = append([]byte(nil), ring[lo:hi]...)
		}
	}
	res.NextOffset = res.Offset + int64(len(res.Data))
	return res
}

// writeSessionInput forwards raw input bytes to the target through the
// listener. Browser and agent writes may interleave by design. Agent writes
// are broadcast as display-only terminal_input events; browser writes are not.
func (m *c2Manager) writeSessionInput(sess *c2LiveSession, data []byte, source string) error {
	return m.writeSessionInputAs(sess, data, source, "")
}

// writeSessionInputAs is writeSessionInput with the calling agent key carried
// into the audit actor ("agent:<key>"). Browser callers pass an empty agentKey.
func (m *c2Manager) writeSessionInputAs(sess *c2LiveSession, data []byte, source, agentKey string) error {
	if sess == nil {
		return errC2SessionClosed
	}
	if source != "browser" && source != "agent" {
		return fmt.Errorf("invalid c2 write source %q", source)
	}
	if len(data) == 0 {
		return nil
	}
	if len(data) > c2MaxWSFrame {
		return fmt.Errorf("input exceeds 64 KiB")
	}
	now := m.nowFn()
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return errC2SessionClosed
	}
	if source == "agent" && sess.agentStopped {
		sess.mu.Unlock()
		return errC2AgentStopped
	}
	sess.bytesOut += int64(len(data))
	sess.lastActive = now
	tr := sess.transcript
	st := sess.listener
	var subs []*c2Subscriber
	if source == "agent" {
		subs = sess.subscriberSnapshotLocked()
	}
	bi, bo := sess.bytesIn, sess.bytesOut
	sess.mu.Unlock()

	if tr != nil {
		tr.Write(data)
	}
	if st == nil {
		return errC2ListenerUnavailable
	}
	if err := st.writeFrame(c2proto.Frame{Type: c2proto.TypeWrite, SessionID: uint64(sess.id), Payload: data}); err != nil {
		return err
	}
	_ = m.pg.FlushC2SessionActivity(sess.id, bi, bo, now)
	// Last-writer advisory hint: agent writes mark the lease as agent. It never
	// blocks browser/concurrent writers. Only applied after the bytes actually
	// reached the listener, and the transition is logged as lease_change.
	if source == "agent" {
		sess.mu.Lock()
		leaseChanged := sess.lease != "agent"
		if leaseChanged {
			sess.lease = "agent"
		}
		sess.mu.Unlock()
		if leaseChanged {
			if m.pg != nil {
				_ = m.pg.SetC2SessionLease(sess.id, "agent")
			}
			m.agentAudit(agentKey, "lease_change", sess.taskID, sess.id, "ok", map[string]any{
				"lease_holder": "agent", "advisory": true, "tool": "c2_session_write",
			})
		}
		// Chunk display events so each JSON WebSocket frame stays under the
		// fixed 64 KiB terminal frame limit even for a maximum-size write.
		for off := 0; off < len(data); off += c2WSOutputChunk {
			end := off + c2WSOutputChunk
			if end > len(data) {
				end = len(data)
			}
			ev, _ := json.Marshal(map[string]any{
				"type":       "terminal_input",
				"source":     "agent",
				"session_id": sess.id,
				"task_id":    sess.taskID,
				"data":       base64.StdEncoding.EncodeToString(data[off:end]),
			})
			m.broadcastTo(subs, ev)
		}
		m.agentAudit(agentKey, "agent_write", sess.taskID, sess.id, "ok", map[string]any{"bytes": len(data)})
	}
	return nil
}

// closeLiveSession closes one live session, updates its metadata row, closes
// the transcript and notifies attached browser terminals.
func (m *c2Manager) closeLiveSession(sess *c2LiveSession, reason string, notifyListener bool, actor string) bool {
	if sess == nil {
		return false
	}
	if reason == "" {
		reason = "operator_closed"
	}
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return false
	}
	sess.closed = true
	sess.closeReason = reason
	sess.notifyOutputLocked()
	subs := sess.subscriberSnapshotLocked()
	sess.subs = map[*c2Subscriber]struct{}{}
	tr := sess.transcript
	sess.transcript = nil
	bi, bo := sess.bytesIn, sess.bytesOut
	st := sess.listener
	sess.mu.Unlock()

	m.sessionsMu.Lock()
	if cur, ok := m.sessions[sess.id]; ok && cur == sess {
		delete(m.sessions, sess.id)
	}
	m.sessionsMu.Unlock()

	if tr != nil {
		tr.Write(nil)
		tr.Close()
	}
	if err := m.pg.CloseC2Session(sess.id, reason, bi, bo); err != nil {
		log.Printf("[c2] session %d close persist failed: %v", sess.id, err)
	}
	if note, err := json.Marshal(map[string]any{"type": "status", "status": "closed", "close_reason": reason}); err == nil {
		for _, sub := range subs {
			sub.finish(note)
		}
	}
	if notifyListener && st != nil {
		_ = st.writeFrame(c2proto.Frame{Type: c2proto.TypeClose, SessionID: uint64(sess.id)})
	}
	m.audit(actor, "session_close", sess.taskID, sess.id, "ok", map[string]any{"close_reason": reason})
	return true
}

func (m *c2Manager) closeSessionsForListener(st *c2ListenerState, reason, actor string) {
	if st == nil {
		return
	}
	m.sessionsMu.Lock()
	var list []*c2LiveSession
	for _, sess := range m.sessions {
		if sess.listener == st {
			list = append(list, sess)
		}
	}
	m.sessionsMu.Unlock()
	for _, sess := range list {
		m.closeLiveSession(sess, reason, reason != "sandbox_lost", actor)
	}
}

func (m *c2Manager) closeAllLiveSessions(reason, actor string) int {
	m.sessionsMu.Lock()
	list := make([]*c2LiveSession, 0, len(m.sessions))
	for _, sess := range m.sessions {
		list = append(list, sess)
	}
	m.sessionsMu.Unlock()
	n := 0
	for _, sess := range list {
		if m.closeLiveSession(sess, reason, true, actor) {
			n++
		}
	}
	return n
}

func (m *c2Manager) closeSessionsForTask(taskID int64, reason, actor string) int {
	m.sessionsMu.Lock()
	var list []*c2LiveSession
	for _, sess := range m.sessions {
		if sess.taskID == taskID {
			list = append(list, sess)
		}
	}
	m.sessionsMu.Unlock()
	n := 0
	for _, sess := range list {
		if m.closeLiveSession(sess, reason, true, actor) {
			n++
		}
	}
	return n
}

// sweepIdle closes sessions whose last activity (bytes in or out) is older
// than the configured idle timeout. Browser attach/read/wait never reset it.
func (m *c2Manager) sweepIdle(now time.Time) {
	timeout := time.Duration(m.loadSettings().IdleTimeoutSeconds) * time.Second
	if timeout <= 0 {
		return
	}
	m.sessionsMu.Lock()
	list := make([]*c2LiveSession, 0, len(m.sessions))
	for _, sess := range m.sessions {
		list = append(list, sess)
	}
	m.sessionsMu.Unlock()
	for _, sess := range list {
		sess.mu.Lock()
		closed := sess.closed
		last := sess.lastActive
		sess.mu.Unlock()
		if !closed && now.Sub(last) >= timeout {
			m.closeLiveSession(sess, "idle_timeout", true, "system")
		}
	}
}

func (m *c2Manager) liveCounts() (int, map[int64]int) {
	m.sessionsMu.Lock()
	defer m.sessionsMu.Unlock()
	perTask := map[int64]int{}
	for _, sess := range m.sessions {
		perTask[sess.taskID]++
	}
	return len(m.sessions), perTask
}

func (m *c2Manager) activeSessionsForTask(taskID int64) int {
	m.sessionsMu.Lock()
	defer m.sessionsMu.Unlock()
	n := 0
	for _, sess := range m.sessions {
		if sess.taskID == taskID {
			n++
		}
	}
	return n
}

func (sess *c2LiveSession) setAgentStopped(stopped bool) {
	sess.mu.Lock()
	sess.agentStopped = stopped
	sess.mu.Unlock()
}

func (sess *c2LiveSession) agentStopFlag() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.agentStopped
}

// clearAgentStopped clears the per-session agent stop flag and reports whether
// it was set, so a new agent turn can log the resume only on an actual change.
func (sess *c2LiveSession) clearAgentStopped() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	was := sess.agentStopped
	sess.agentStopped = false
	return was
}

// sessionDTO renders session metadata with derived UI states (unlinked_asset,
// pending_triage) and live in-memory flags.
func (m *c2Manager) sessionDTO(row *db.C2Session) map[string]any {
	findingIDs := row.FindingIDs
	if findingIDs == nil {
		findingIDs = []int64{}
	}
	dto := map[string]any{
		"id":           row.ID,
		"task_id":      row.TaskID,
		"asset_id":     row.AssetID,
		"foothold_id":  row.FootholdID,
		"channel":      row.Channel,
		"origin":       row.Origin,
		"status":       row.Status,
		"close_reason": row.CloseReason,
		// Relay peer address observed by the listener; best-effort hint only,
		// never used for authorization.
		"peer_addr":          row.PeerAddr,
		"peer_hostname_hint": row.PeerHostnameHint,
		"lease_holder":       row.LeaseHolder,
		"bytes_in":           row.BytesIn,
		"bytes_out":          row.BytesOut,
		"created_at":         row.CreatedAt,
		"last_active_at":     row.LastActiveAt,
		"closed_at":          row.ClosedAt,
		"finding_ids":        findingIDs,
		"unlinked_asset":     row.AssetID == nil,
		"pending_triage":     row.Origin == "unknown",
		"live":               false,
		"agent_stopped":      false,
	}
	if live := m.getLiveSession(row.ID); live != nil {
		live.mu.Lock()
		dto["live"] = !live.closed
		dto["agent_stopped"] = live.agentStopped
		dto["lease_holder"] = live.lease
		dto["bytes_in"] = live.bytesIn
		dto["bytes_out"] = live.bytesOut
		dto["last_active_at"] = live.lastActive
		live.mu.Unlock()
	}
	return dto
}

// OnTaskDeleted closes live sessions for a deleted task, removes its C2
// evidence directory, and records a tombstone so an in-flight handshake cannot
// recreate a session or transcript afterward. Database rows cascade with the
// tasks row; this cleanup is best-effort.
func (m *c2Manager) OnTaskDeleted(taskID int64, actor string) {
	m.lifecycleMu.Lock()
	if m.deletedTasks == nil {
		m.deletedTasks = map[int64]struct{}{}
	}
	m.deletedTasks[taskID] = struct{}{}
	closed := m.closeSessionsForTask(taskID, "task_deleted", actor)
	dir := filepath.Join(m.evidenceRoot, "tasks", fmt.Sprintf("%d", taskID))
	removed := false
	if err := os.RemoveAll(dir); err == nil {
		removed = true
	} else {
		log.Printf("[c2] task %d evidence cleanup failed: %v", taskID, err)
	}
	m.clearTaskTokens(taskID)
	m.lifecycleMu.Unlock()
	result := "ok"
	if !removed {
		result = "partial"
	}
	m.audit(actor, "task_c2_cleanup", taskID, 0, result, map[string]any{
		"sessions_closed": closed, "evidence_removed": removed,
	})
}

// updateTaskRedactor adds the task's full known token history to every live
// session transcript redactor; old tokens stay redacted after Regenerate.
func (m *c2Manager) updateTaskRedactor(taskID int64) {
	tokens := m.taskTokensForRedaction(taskID, "")
	if len(tokens) == 0 {
		return
	}
	m.sessionsMu.Lock()
	var list []*c2LiveSession
	for _, sess := range m.sessions {
		if sess.taskID == taskID {
			list = append(list, sess)
		}
	}
	m.sessionsMu.Unlock()
	for _, sess := range list {
		sess.mu.Lock()
		tr := sess.transcript
		sess.mu.Unlock()
		if tr != nil {
			tr.AddTokens(tokens...)
		}
	}
}

// rememberTaskTokens keeps plaintext tokens (in memory only) so a live
// session's transcript redactor continues to hide every token issued while it
// has been connected.
func (m *c2Manager) rememberTaskTokens(taskID int64, tokens ...string) {
	m.tokenHistMu.Lock()
	defer m.tokenHistMu.Unlock()
	if m.taskTokenHist == nil {
		m.taskTokenHist = map[int64][]string{}
	}
	list := m.taskTokenHist[taskID]
	for _, token := range tokens {
		if token == "" {
			continue
		}
		seen := false
		for _, existing := range list {
			if existing == token {
				seen = true
				break
			}
		}
		if !seen {
			list = append(list, token)
		}
	}
	// Bound history to the most recent 8 tokens.
	if len(list) > 8 {
		list = list[len(list)-8:]
	}
	m.taskTokenHist[taskID] = list
}

func (m *c2Manager) taskTokensForRedaction(taskID int64, current string) []string {
	m.tokenHistMu.Lock()
	list := append([]string(nil), m.taskTokenHist[taskID]...)
	m.tokenHistMu.Unlock()
	if current != "" {
		seen := false
		for _, existing := range list {
			if existing == current {
				seen = true
				break
			}
		}
		if !seen {
			list = append(list, current)
		}
	}
	return list
}

func (m *c2Manager) clearTaskTokens(taskID int64) {
	m.tokenHistMu.Lock()
	delete(m.taskTokenHist, taskID)
	m.tokenHistMu.Unlock()
}
