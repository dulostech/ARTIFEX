package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sebastianmkk/artifex/agent"
	"github.com/sebastianmkk/artifex/db"
)

// C2 agent tools (Phase 2). Only allowlisted agents may call them or retrieve
// task tokens: the task-scoped pentest agent and the main agent. ARTIFEX's
// built-in solo pentest agent key is "pentest"; the plan names it "pentester",
// so both spellings are accepted as the same allowlisted role. Authorization is
// deliberately loose otherwise: any allowlisted agent may read/write any live
// session and any task (no per-task ACL, no exclusive lease).
const (
	c2AgentDefaultReadBytes = 64 * 1024
	c2MaxSessionReadBytes   = 256 * 1024
	c2DefaultWaitSeconds    = 10
	c2MaxWaitSeconds        = 30
)

var (
	errC2SessionNotLive = errors.New("c2 session is not live")
)

func normalizeC2AgentKey(agentKey string) string {
	return strings.ToLower(strings.TrimSpace(agentKey))
}

// c2AgentAllowlisted reports whether an agent key may use the C2 agent tools
// and token retrieval.
func c2AgentAllowlisted(agentKey string) bool {
	switch normalizeC2AgentKey(agentKey) {
	case "pentester", "pentest", "worker", "mainagent", "retester":
		return true
	}
	return false
}

// agentAudit writes a structured audit line attributed to the calling agent
// (actor "agent:<key>"; bare "agent" when the key is empty).
func (m *c2Manager) agentAudit(agentKey, action string, taskID, sessionID int64, result string, meta map[string]any) {
	actor := "agent"
	if k := normalizeC2AgentKey(agentKey); k != "" {
		actor = "agent:" + k
	}
	m.audit(actor, action, taskID, sessionID, result, meta)
}

func (m *c2Manager) requireC2AgentEnabled() error {
	if m.c2Enabled() {
		return nil
	}
	return errors.New("C2 is disabled")
}

func (m *c2Manager) agentSessionRow(sessionID int64) (*db.C2Session, error) {
	if sessionID <= 0 {
		return nil, errors.New("session_id is required")
	}
	if m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	row, err := m.pg.GetC2Session(sessionID)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, fmt.Errorf("session %d not found", sessionID)
	}
	return row, nil
}

// c2ReadResultMap renders one read/wait result for the agent tools. Terminal
// output is always marked untrusted data; encoding=base64 returns raw bytes.
func c2ReadResultMap(res c2ReadResult, encoding string) map[string]any {
	status := "active"
	if res.Closed {
		status = "closed"
	}
	out := map[string]any{
		"session_id":     res.SessionID,
		"task_id":        res.TaskID,
		"status":         status,
		"live":           !res.Closed,
		"closed":         res.Closed,
		"close_reason":   res.CloseReason,
		"agent_stopped":  res.AgentStopped,
		"offset":         res.Offset,
		"next_offset":    res.NextOffset,
		"end_offset":     res.EndOffset,
		"retained_start": res.RetainedStart,
		"truncated":      res.Truncated,
		"bytes":          len(res.Data),
		"timed_out":      res.TimedOut,
		"data_trust":     "untrusted_terminal_output",
	}
	if strings.EqualFold(strings.TrimSpace(encoding), "base64") {
		out["data_base64"] = base64.StdEncoding.EncodeToString(res.Data)
	} else {
		out["data"] = string(res.Data)
	}
	return out
}

// agentListSessions lists C2 sessions for an allowlisted agent. taskID <= 0
// lists across all tasks (no per-task ACL). liveOnly defaults true at the tool
// layer; historical (closed) metadata is available when liveOnly=false.
func (m *c2Manager) agentListSessions(agentKey string, taskID int64, liveOnly bool, limit int) ([]map[string]any, error) {
	if m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	var filter *int64
	if taskID > 0 {
		id := taskID
		filter = &id
	}
	if liveOnly {
		// Enumerate live sessions directly so a long history of closed rows can
		// never push an older live session out of the result window.
		m.sessionsMu.Lock()
		ids := make([]int64, 0, len(m.sessions))
		for id := range m.sessions {
			ids = append(ids, id)
		}
		m.sessionsMu.Unlock()
		sort.Slice(ids, func(i, j int) bool { return ids[i] > ids[j] })
		out := make([]map[string]any, 0, limit)
		for _, id := range ids {
			if len(out) >= limit {
				break
			}
			row, err := m.pg.GetC2Session(id)
			if err != nil {
				return nil, err
			}
			if row == nil || row.TaskID <= 0 {
				continue
			}
			if filter != nil && row.TaskID != *filter {
				continue
			}
			dto := m.sessionDTO(row)
			if live, _ := dto["live"].(bool); !live {
				continue
			}
			out = append(out, dto)
		}
		return out, nil
	}
	rows, err := m.pg.ListC2Sessions(filter, limit)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, m.sessionDTO(row))
	}
	return out, nil
}

// agentAttach sets the advisory lease hint to agent for a live session. The
// lease never locks: browser tabs and agents may keep writing concurrently.
func (m *c2Manager) agentAttach(agentKey string, sessionID int64) (map[string]any, error) {
	if err := m.requireC2AgentEnabled(); err != nil {
		return nil, err
	}
	row, err := m.agentSessionRow(sessionID)
	if err != nil {
		return nil, err
	}
	live := m.getLiveSession(sessionID)
	if live == nil {
		return nil, errC2SessionNotLive
	}
	live.mu.Lock()
	if live.closed {
		live.mu.Unlock()
		return nil, errC2SessionNotLive
	}
	if live.agentStopped {
		live.mu.Unlock()
		return nil, errC2AgentStopped
	}
	live.lease = "agent"
	live.mu.Unlock()
	if err := m.pg.SetC2SessionLease(sessionID, "agent"); err != nil {
		return nil, err
	}
	m.agentAudit(agentKey, "lease_change", row.TaskID, row.ID, "ok", map[string]any{
		"lease_holder": "agent", "advisory": true, "tool": "c2_session_attach",
	})
	return map[string]any{
		"session_id":   row.ID,
		"task_id":      row.TaskID,
		"lease_holder": "agent",
		"advisory":     true,
		"note":         "advisory last-writer hint only; concurrent operator/agent writes are allowed",
	}, nil
}

func clampC2ReadBytes(maxBytes int) int {
	if maxBytes <= 0 {
		return c2AgentDefaultReadBytes
	}
	if maxBytes > c2MaxSessionReadBytes {
		return c2MaxSessionReadBytes
	}
	return maxBytes
}

// agentRead returns up to 256 KiB of the live session's scrollback starting at
// an absolute stream offset (omitted → start of the retained window). It never
// resets the idle timer and rejects reads while the agent stop flag is set.
func (m *c2Manager) agentRead(agentKey string, sessionID, offset int64, offsetSet bool, maxBytes int, encoding string) (map[string]any, error) {
	if err := m.requireC2AgentEnabled(); err != nil {
		return nil, err
	}
	if _, err := m.agentSessionRow(sessionID); err != nil {
		return nil, err
	}
	maxBytes = clampC2ReadBytes(maxBytes)
	live := m.getLiveSession(sessionID)
	if live == nil {
		return nil, errC2SessionNotLive
	}
	live.mu.Lock()
	if live.closed {
		live.mu.Unlock()
		return nil, errC2SessionNotLive
	}
	if live.agentStopped {
		live.mu.Unlock()
		return nil, errC2AgentStopped
	}
	start := int64(-1)
	if offsetSet && offset >= 0 {
		start = offset
	}
	res := readRingLocked(live, start, maxBytes)
	live.mu.Unlock()
	return c2ReadResultMap(res, encoding), nil
}

// agentWait blocks until new output past offset arrives, the session closes,
// or timeout (max 30s) elapses. Omitted offset waits for output after the
// current tail; an explicit offset returns already-buffered output first.
func (m *c2Manager) agentWait(ctx context.Context, agentKey string, sessionID, offset int64, offsetSet bool, timeout time.Duration, maxBytes int, encoding string) (map[string]any, error) {
	if err := m.requireC2AgentEnabled(); err != nil {
		return nil, err
	}
	row, err := m.agentSessionRow(sessionID)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = time.Duration(c2DefaultWaitSeconds) * time.Second
	}
	if timeout > time.Duration(c2MaxWaitSeconds)*time.Second {
		timeout = time.Duration(c2MaxWaitSeconds) * time.Second
	}
	maxBytes = clampC2ReadBytes(maxBytes)
	live := m.getLiveSession(sessionID)
	if live == nil {
		if row.Status == "closed" {
			res := c2ReadResult{
				SessionID: row.ID, TaskID: row.TaskID, Closed: true, CloseReason: row.CloseReason,
			}
			return c2ReadResultMap(res, encoding), nil
		}
		return nil, errC2SessionNotLive
	}
	live.mu.Lock()
	if live.agentStopped {
		live.mu.Unlock()
		return nil, errC2AgentStopped
	}
	start := live.bytesIn
	if offsetSet && offset >= 0 {
		start = offset
	}
	live.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		live.mu.Lock()
		if live.agentStopped {
			live.mu.Unlock()
			return nil, errC2AgentStopped
		}
		if live.closed {
			if live.bytesIn > start || start < 0 {
				res := readRingLocked(live, start, maxBytes)
				live.mu.Unlock()
				return c2ReadResultMap(res, encoding), nil
			}
			res := readRingLocked(live, live.bytesIn, maxBytes)
			live.mu.Unlock()
			return c2ReadResultMap(res, encoding), nil
		}
		if live.bytesIn > start {
			res := readRingLocked(live, start, maxBytes)
			live.mu.Unlock()
			return c2ReadResultMap(res, encoding), nil
		}
		waitCh := live.outNotify
		live.mu.Unlock()
		select {
		case <-waitCh:
		case <-timer.C:
			live.mu.Lock()
			res := readRingLocked(live, start, 0)
			res.TimedOut = true
			live.mu.Unlock()
			return c2ReadResultMap(res, encoding), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// agentWrite forwards raw bytes to the target (max 64 KiB per call). The write
// is broadcast as a display-only terminal_input event to every attached browser
// terminal and audited without logging the bytes.
func (m *c2Manager) agentWrite(agentKey string, sessionID int64, data []byte) (int, int64, error) {
	if err := m.requireC2AgentEnabled(); err != nil {
		return 0, 0, err
	}
	if len(data) == 0 {
		return 0, 0, errors.New("data must not be empty")
	}
	if len(data) > c2MaxWSFrame {
		return 0, 0, fmt.Errorf("input exceeds 64 KiB (%d bytes)", c2MaxWSFrame)
	}
	row, err := m.agentSessionRow(sessionID)
	if err != nil {
		return 0, 0, err
	}
	live := m.getLiveSession(sessionID)
	if live == nil {
		return 0, 0, errC2SessionNotLive
	}
	if err := m.writeSessionInputAs(live, data, "agent", agentKey); err != nil {
		return 0, 0, err
	}
	return len(data), row.TaskID, nil
}

// agentInterrupt sends Ctrl-C (\x03) through the agent write path so the
// operator sees it as a display-only terminal_input event.
func (m *c2Manager) agentInterrupt(agentKey string, sessionID int64) (int64, error) {
	if err := m.requireC2AgentEnabled(); err != nil {
		return 0, err
	}
	row, err := m.agentSessionRow(sessionID)
	if err != nil {
		return 0, err
	}
	live := m.getLiveSession(sessionID)
	if live == nil {
		return 0, errC2SessionNotLive
	}
	if err := m.writeSessionInputAs(live, []byte{0x03}, "agent", agentKey); err != nil {
		return 0, err
	}
	m.agentAudit(agentKey, "agent_interrupt", row.TaskID, row.ID, "ok", map[string]any{"tool": "c2_session_interrupt"})
	return row.TaskID, nil
}

// agentClose closes one live session with close_reason=agent_closed (or closes
// the metadata row if the in-memory session is already gone).
func (m *c2Manager) agentClose(agentKey string, sessionID int64) (map[string]any, error) {
	if err := m.requireC2AgentEnabled(); err != nil {
		return nil, err
	}
	row, err := m.agentSessionRow(sessionID)
	if err != nil {
		return nil, err
	}
	m.lifecycleMu.Lock()
	if live := m.getLiveSession(sessionID); live != nil {
		if live.agentStopFlag() {
			m.lifecycleMu.Unlock()
			return nil, errC2AgentStopped
		}
		m.closeLiveSession(live, "agent_closed", true, c2AgentActor(agentKey))
		m.lifecycleMu.Unlock()
		return map[string]any{"session_id": row.ID, "task_id": row.TaskID, "status": "closed", "close_reason": "agent_closed"}, nil
	}
	if row.Status == "closed" {
		m.lifecycleMu.Unlock()
		return map[string]any{"session_id": row.ID, "task_id": row.TaskID, "status": "closed", "close_reason": row.CloseReason, "already_closed": true}, nil
	}
	err = m.pg.CloseC2Session(row.ID, "agent_closed", row.BytesIn, row.BytesOut)
	m.lifecycleMu.Unlock()
	if err != nil {
		return nil, err
	}
	m.agentAudit(agentKey, "session_close", row.TaskID, row.ID, "ok", map[string]any{"close_reason": "agent_closed"})
	return map[string]any{"session_id": row.ID, "task_id": row.TaskID, "status": "closed", "close_reason": "agent_closed"}, nil
}

func c2AgentActor(agentKey string) string {
	if k := normalizeC2AgentKey(agentKey); k != "" {
		return "agent:" + k
	}
	return "agent"
}

// agentSetOrigin applies the plan's triage rules and logs the change. It works
// on live and closed sessions (triage is metadata), but rejects while the
// control-plane stop flag is set for the session.
func (m *c2Manager) agentSetOrigin(agentKey string, sessionID int64, origin string) (map[string]any, error) {
	if err := m.requireC2AgentEnabled(); err != nil {
		return nil, err
	}
	row, err := m.agentSessionRow(sessionID)
	if err != nil {
		return nil, err
	}
	if live := m.getLiveSession(sessionID); live != nil && live.agentStopFlag() {
		return nil, errC2AgentStopped
	}
	origin = strings.TrimSpace(origin)
	if fe := m.validateC2Origin(row, origin); fe != nil {
		return nil, fe
	}
	if err := m.pg.SetC2SessionOrigin(row.ID, origin); err != nil {
		return nil, err
	}
	m.agentAudit(agentKey, "origin_change", row.TaskID, row.ID, "ok", map[string]any{"origin": origin, "tool": "c2_session_set_origin"})
	fresh, err := m.pg.GetC2Session(row.ID)
	if err != nil {
		return nil, err
	}
	if fresh == nil {
		return nil, errors.New("session not found")
	}
	return m.sessionDTO(fresh), nil
}

// agentToken returns the task C2 token plus callback endpoint for an
// allowlisted agent. Token retrieval itself is audited by TokenForAgent; the
// tool audit never includes the token value.
func (m *c2Manager) agentToken(agentKey string, taskID int64) (map[string]any, error) {
	token, err := m.TokenForAgent(agentKey, taskID)
	if err != nil {
		return nil, err
	}
	settings := m.loadSettings()
	return map[string]any{
		"task_id":      taskID,
		"token":        token,
		"token_status": "active",
		"target_host":  settings.TargetHost,
		"target_port":  settings.TargetPort,
		"listen_port":  settings.ListenPort,
		"enabled":      settings.Enabled,
	}, nil
}

// c2ToolScope resolves the calling agent and bound task/session from ctx.
func c2ToolScope(ctx context.Context) (agentKey string, taskID, sessionID int64) {
	agentKey = c2ToolAgentKeyFrom(ctx)
	scope := agent.C2ScopeFrom(ctx)
	taskID = scope.TaskID
	sessionID = scope.SessionID
	if taskID <= 0 {
		taskID = agent.RunInfoFrom(ctx).TaskID
	}
	return agentKey, taskID, sessionID
}

// c2ConversationScope attaches a C2 conversation's task/session binding to ctx
// for an agent turn and clears a set agent-stop flag because a new agent turn
// is starting ("until resume or a new agent turn").
func (s *Server) c2ConversationScope(ctx context.Context, c *db.Conversation) context.Context {
	if c == nil {
		return ctx
	}
	var taskID, sessionID int64
	if c.C2TaskID != nil && *c.C2TaskID > 0 {
		taskID = *c.C2TaskID
	}
	if c.C2SessionID != nil && *c.C2SessionID > 0 {
		sessionID = *c.C2SessionID
	}
	if taskID <= 0 && sessionID <= 0 {
		return ctx
	}
	ctx = agent.WithC2Scope(ctx, agent.C2Scope{TaskID: taskID, SessionID: sessionID, ConversationID: c.ID})
	if sessionID <= 0 {
		return ctx
	}
	m := s.ensureC2()
	if m != nil && m.pg != nil {
		if live := m.getLiveSession(sessionID); live != nil && live.clearAgentStopped() {
			m.audit("system", "agent_resume", taskID, sessionID, "ok", map[string]any{"reason": "new_agent_turn"})
		}
	}
	return ctx
}
