package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sebastianmkk/artifex/db"
)

var ErrC2AgentDenied = errors.New("c2 token access denied for this agent")

// c2API guards every C2 operator endpoint: only operator JWT sessions are
// accepted (task integration API keys are rejected) and state-changing
// requests using cookie auth must carry a same-origin Origin/Referer. Bearer
// clients are exempt from the origin check.
func (s *Server) c2API(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if apiKeyPrincipal(r) != nil || r.Header.Get("X-API-Key") != "" {
			writeC2FieldError(w, http.StatusForbidden, "auth", "C2 APIs require an operator session (API keys are not accepted)")
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				if !sameOriginC2Request(r) {
					writeC2FieldError(w, http.StatusForbidden, "origin", "cross-origin request rejected")
					return
				}
			}
		}
		h(w, r)
	}
}

func sameOriginC2Request(r *http.Request) bool {
	if o := strings.TrimSpace(r.Header.Get("Origin")); o != "" {
		u, err := url.Parse(o)
		return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
	}
	return false
}

// requireEnabled checks the persisted C2 enabled flag. PUT /api/c2/settings
// with enabled=true persists the flag without starting the listener (only
// POST /api/c2/listeners/start starts it), so requireEnabled may succeed while
// listener.running is false.
func (m *c2Manager) requireEnabled(w http.ResponseWriter) bool {
	if m.c2Enabled() {
		return true
	}
	writeC2FieldError(w, http.StatusConflict, "enabled", "C2 is disabled")
	return false
}

func decodeC2JSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func writeC2FieldError(w http.ResponseWriter, status int, field, msg string) {
	if status == 0 {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, map[string]any{"error": msg, "field": field})
}

func writeC2DBError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrC2TaskNotFound):
		writeC2FieldError(w, http.StatusNotFound, "task_id", "task not found")
	case errors.Is(err, db.ErrC2TokenRevoked):
		writeC2FieldError(w, http.StatusConflict, "token", "token is revoked; regenerate the token")
	case errors.Is(err, db.ErrC2MasterKey), errors.Is(err, db.ErrC2TokenDecrypt):
		writeC2FieldError(w, http.StatusServiceUnavailable, "token", "master key unavailable or token decryption failed; regenerate the token")
	default:
		writeError(w, http.StatusInternalServerError, err)
	}
}

func (s *Server) c2TaskPath(w http.ResponseWriter, r *http.Request) (int64, bool) {
	raw, ok := canonicalTaskID(r.PathValue("task_id"))
	if !ok {
		writeC2FieldError(w, http.StatusBadRequest, "task_id", "invalid task id")
		return 0, false
	}
	taskID, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || taskID <= 0 {
		writeC2FieldError(w, http.StatusBadRequest, "task_id", "invalid task id")
		return 0, false
	}
	m := s.ensureC2()
	if m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return 0, false
	}
	exists, err := m.pg.C2TaskExists(taskID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return 0, false
	}
	if !exists {
		writeC2FieldError(w, http.StatusNotFound, "task_id", "task not found")
		return 0, false
	}
	return taskID, true
}

func (s *Server) c2SessionPath(w http.ResponseWriter, r *http.Request) (*db.C2Session, bool) {
	id, ok := c2PathInt(r, "id")
	if !ok || id <= 0 {
		writeC2FieldError(w, http.StatusBadRequest, "id", "invalid session id")
		return nil, false
	}
	m := s.ensureC2()
	if m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return nil, false
	}
	row, err := m.pg.GetC2Session(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return nil, false
	}
	if row == nil {
		writeC2FieldError(w, http.StatusNotFound, "session", "session not found")
		return nil, false
	}
	return row, true
}

func (s *Server) c2Meta(w http.ResponseWriter, r *http.Request) {
	m := s.ensureC2()
	if m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	settings := m.loadSettings()
	total, perTask := m.liveCounts()
	out := map[string]any{
		"settings": settings,
		"listener": m.listenerSnapshot(),
		"limits": map[string]any{
			"global_max_sessions":     settings.GlobalMaxSessions,
			"global_active_sessions":  total,
			"idle_timeout_seconds":    settings.IdleTimeoutSeconds,
			"max_sessions_limit":      db.C2MaxSessionsLimit,
			"scrollback_bytes":        c2ScrollbackCap,
			"transcript_bytes":        c2TranscriptCap,
			"handshake_deadline_secs": int(c2HandshakeDeadline.Seconds()),
		},
		"sessions": map[string]any{
			"active": total,
		},
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("task_id")); raw != "" {
		taskID, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || taskID <= 0 {
			writeC2FieldError(w, http.StatusBadRequest, "task_id", "invalid task id")
			return
		}
		exists, err := m.pg.C2TaskExists(taskID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !exists {
			writeC2FieldError(w, http.StatusNotFound, "task_id", "task not found")
			return
		}
		maxSessions, err := m.pg.GetC2TaskMaxSessions(taskID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		tokenStatus := "error"
		before, _ := m.pg.C2TaskTokenStatus(taskID)
		if st, err := m.pg.EnsureC2TaskToken(taskID); err == nil {
			tokenStatus = st
			if before.Status == "missing" && st == "active" {
				m.audit("operator", "token_generate", taskID, 0, "ok", map[string]any{"reason": "lazy_backfill"})
			}
		}
		out["task"] = map[string]any{
			"task_id":         taskID,
			"max_sessions":    maxSessions,
			"active_sessions": perTask[taskID],
			"token_status":    tokenStatus,
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// c2PutSettings updates persisted global C2 settings. Setting enabled=true
// persists the opt-in flag without starting the listener (only Start Listener
// starts it), whereas enabled=false stops any running listener immediately.
func (s *Server) c2PutSettings(w http.ResponseWriter, r *http.Request) {
	m := s.ensureC2()
	if m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var patch struct {
		Enabled            *bool   `json:"enabled"`
		ListenPort         *int    `json:"listen_port"`
		TargetHost         *string `json:"target_host"`
		TargetPort         *int    `json:"target_port"`
		GlobalMaxSessions  *int    `json:"global_max_sessions"`
		IdleTimeoutSeconds *int    `json:"idle_timeout_seconds"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&patch); err != nil {
		writeC2FieldError(w, http.StatusBadRequest, "settings", "invalid settings payload: "+err.Error())
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeC2FieldError(w, http.StatusBadRequest, "settings", "invalid settings payload")
		return
	}
	merged := m.loadSettings()
	if patch.Enabled != nil {
		merged.Enabled = *patch.Enabled
	}
	if patch.ListenPort != nil {
		merged.ListenPort = *patch.ListenPort
	}
	if patch.TargetHost != nil {
		merged.TargetHost = strings.TrimSpace(*patch.TargetHost)
	}
	if patch.TargetPort != nil {
		merged.TargetPort = *patch.TargetPort
	}
	if patch.GlobalMaxSessions != nil {
		merged.GlobalMaxSessions = *patch.GlobalMaxSessions
	}
	if patch.IdleTimeoutSeconds != nil {
		merged.IdleTimeoutSeconds = *patch.IdleTimeoutSeconds
	}
	if fe := validateC2GlobalSettings(merged); fe != nil {
		writeC2FieldError(w, fe.Status, fe.Field, fe.Message)
		return
	}
	snap := m.listenerSnapshot()
	if running, _ := snap["running"].(bool); running {
		if rp, _ := snap["listen_port"].(int); merged.ListenPort != rp {
			if patch.Enabled == nil || *patch.Enabled {
				writeC2FieldError(w, http.StatusConflict, "listen_port", "stop the listener before changing listen_port")
				return
			}
		}
	}
	if patch.Enabled != nil && !*patch.Enabled {
		m.StopListener(r.Context(), "operator")
		merged.Enabled = false
	}
	if err := m.saveSettings(merged); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	m.audit("operator", "settings_update", 0, 0, "ok", map[string]any{
		"enabled":              merged.Enabled,
		"listen_port":          merged.ListenPort,
		"target_host":          merged.TargetHost,
		"target_port":          merged.TargetPort,
		"global_max_sessions":  merged.GlobalMaxSessions,
		"idle_timeout_seconds": merged.IdleTimeoutSeconds,
	})
	writeJSON(w, http.StatusOK, map[string]any{"settings": merged, "listener": m.listenerSnapshot()})
}

func (s *Server) c2ListenerStart(w http.ResponseWriter, r *http.Request) {
	m := s.ensureC2()
	status, fe, err := m.StartListener(r.Context(), "operator")
	if fe != nil {
		m.audit("operator", "listener_start", 0, 0, "error", map[string]any{"field": fe.Field, "error": fe.Message})
		writeC2FieldError(w, fe.Status, fe.Field, fe.Message)
		return
	}
	if err != nil {
		m.audit("operator", "listener_start", 0, 0, "error", map[string]any{"error": err.Error()})
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) c2ListenerStop(w http.ResponseWriter, r *http.Request) {
	m := s.ensureC2()
	status := m.StopListener(r.Context(), "operator")
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) c2PutTaskSettings(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.c2TaskPath(w, r)
	if !ok {
		return
	}
	var req struct {
		MaxSessions *int `json:"max_sessions"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeC2FieldError(w, http.StatusBadRequest, "max_sessions", "invalid request body")
		return
	}
	if req.MaxSessions == nil {
		writeC2FieldError(w, http.StatusBadRequest, "max_sessions", "max_sessions is required")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeC2FieldError(w, http.StatusBadRequest, "max_sessions", "invalid request body")
		return
	}
	if *req.MaxSessions < 1 || *req.MaxSessions > db.C2MaxSessionsLimit {
		writeC2FieldError(w, http.StatusBadRequest, "max_sessions", "max_sessions must be between 1 and 16")
		return
	}
	m := s.ensureC2()
	if err := m.pg.SetC2TaskMaxSessions(taskID, *req.MaxSessions); err != nil {
		writeC2DBError(w, err)
		return
	}
	m.audit("operator", "task_settings_update", taskID, 0, "ok", map[string]any{"max_sessions": *req.MaxSessions})
	writeJSON(w, http.StatusOK, map[string]any{"task_id": taskID, "max_sessions": *req.MaxSessions})
}

func (s *Server) c2TokenGet(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.c2TaskPath(w, r)
	if !ok {
		return
	}
	m := s.ensureC2()
	m.lifecycleMu.Lock()
	before, _ := m.pg.C2TaskTokenStatus(taskID)
	token, err := m.pg.GetC2TaskToken(taskID)
	if err == nil {
		m.rememberTaskTokens(taskID, token)
	}
	m.lifecycleMu.Unlock()
	if err != nil {
		m.audit("operator", "token_retrieve", taskID, 0, "error", map[string]any{"reason": c2TokenErrorReason(err)})
		writeC2DBError(w, err)
		return
	}
	if before.Status == "missing" {
		m.audit("operator", "token_generate", taskID, 0, "ok", map[string]any{"reason": "lazy_backfill"})
	}
	m.audit("operator", "token_retrieve", taskID, 0, "ok", nil)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, map[string]any{"task_id": taskID, "token": token, "token_status": "active"})
}

func (s *Server) c2TokenRegenerate(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.c2TaskPath(w, r)
	if !ok {
		return
	}
	m := s.ensureC2()
	m.lifecycleMu.Lock()
	oldToken := ""
	if st, serr := m.pg.C2TaskTokenStatus(taskID); serr == nil && st.Status == "active" {
		if t, gerr := m.pg.GetC2TaskToken(taskID); gerr == nil {
			oldToken = t
		}
	}
	token, err := m.pg.GenerateC2TaskToken(taskID)
	if err != nil {
		m.lifecycleMu.Unlock()
		m.audit("operator", "token_regenerate", taskID, 0, "error", map[string]any{"reason": c2TokenErrorReason(err)})
		writeC2DBError(w, err)
		return
	}
	// Keep old tokens for live sessions so a Regenerate cannot expose a
	// previously issued token in already-connected transcripts.
	m.rememberTaskTokens(taskID, oldToken, token)
	m.updateTaskRedactor(taskID)
	m.lifecycleMu.Unlock()
	m.audit("operator", "token_regenerate", taskID, 0, "ok", nil)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, map[string]any{"task_id": taskID, "token": token, "token_status": "active"})
}

func (s *Server) c2TokenRevoke(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.c2TaskPath(w, r)
	if !ok {
		return
	}
	m := s.ensureC2()
	m.lifecycleMu.Lock()
	if oldToken, gerr := m.pg.GetC2TaskToken(taskID); gerr == nil && oldToken != "" {
		m.rememberTaskTokens(taskID, oldToken)
		m.updateTaskRedactor(taskID)
	}
	err := m.pg.RevokeC2TaskToken(taskID)
	m.lifecycleMu.Unlock()
	if err != nil {
		m.audit("operator", "token_revoke", taskID, 0, "error", map[string]any{"reason": c2TokenErrorReason(err)})
		writeC2DBError(w, err)
		return
	}
	m.audit("operator", "token_revoke", taskID, 0, "ok", nil)
	writeJSON(w, http.StatusOK, map[string]any{"task_id": taskID, "token_status": "revoked"})
}

func c2TokenErrorReason(err error) string {
	switch {
	case errors.Is(err, db.ErrC2MasterKey):
		return "master_key_unavailable"
	case errors.Is(err, db.ErrC2TokenDecrypt):
		return "token_decrypt_failed"
	case errors.Is(err, db.ErrC2TokenRevoked):
		return "revoked"
	case errors.Is(err, db.ErrC2TaskNotFound):
		return "task_not_found"
	}
	return "error"
}

// TokenForAgent is the agent-tool entry point for task token retrieval. Only
// pentester/pentest and mainagent may retrieve tokens; all other agent keys are
// denied. Any task id is allowed (no per-task ACL). Token access is audited
// without ever logging the token value.
func (m *c2Manager) TokenForAgent(agentKey string, taskID int64) (string, error) {
	key := normalizeC2AgentKey(agentKey)
	if !c2AgentAllowlisted(key) {
		m.audit("agent:"+key, "token_retrieve", taskID, 0, "denied", map[string]any{"reason": "agent_not_allowlisted"})
		return "", ErrC2AgentDenied
	}
	if m.pg == nil {
		m.audit("agent:"+key, "token_retrieve", taskID, 0, "error", map[string]any{"reason": "database_unavailable"})
		return "", errors.New("database unavailable")
	}
	m.lifecycleMu.Lock()
	before, _ := m.pg.C2TaskTokenStatus(taskID)
	token, err := m.pg.GetC2TaskToken(taskID)
	if err == nil {
		m.rememberTaskTokens(taskID, token)
	}
	m.lifecycleMu.Unlock()
	if err != nil {
		m.audit("agent:"+key, "token_retrieve", taskID, 0, "error", map[string]any{"reason": c2TokenErrorReason(err)})
		return "", err
	}
	if before.Status == "missing" {
		m.audit("agent:"+key, "token_generate", taskID, 0, "ok", map[string]any{"reason": "lazy_backfill"})
	}
	m.audit("agent:"+key, "token_retrieve", taskID, 0, "ok", nil)
	return token, nil
}

// validateC2Origin applies the plan's triage rules for a session origin change:
// rce requires at least one linked same-task finding (any finding status);
// foothold requires a linked foothold; manual may remain unlinked.
func (m *c2Manager) validateC2Origin(row *db.C2Session, origin string) *C2FieldError {
	switch origin {
	case "rce":
		hasSameTaskFinding := false
		for _, fid := range row.FindingIDs {
			f, err := m.pg.GetFinding(fid)
			if err != nil {
				return newC2FieldError(http.StatusInternalServerError, "origin", err.Error())
			}
			if f != nil && f.TaskID != nil && *f.TaskID == row.TaskID {
				hasSameTaskFinding = true
				break
			}
		}
		if !hasSameTaskFinding {
			return newC2FieldError(http.StatusBadRequest, "origin", "origin=rce requires at least one linked same-task finding")
		}
	case "foothold":
		if row.FootholdID == nil {
			return newC2FieldError(http.StatusBadRequest, "origin", "origin=foothold requires a linked foothold")
		}
	case "manual":
	default:
		return newC2FieldError(http.StatusBadRequest, "origin", "origin must be rce, foothold, or manual")
	}
	return nil
}

func (s *Server) c2ListSessions(w http.ResponseWriter, r *http.Request) {
	m := s.ensureC2()
	if m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var taskFilter *int64
	if raw := strings.TrimSpace(r.URL.Query().Get("task_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			writeC2FieldError(w, http.StatusBadRequest, "task_id", "invalid task id")
			return
		}
		taskFilter = &id
	}
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000 {
			writeC2FieldError(w, http.StatusBadRequest, "limit", "limit must be between 1 and 1000")
			return
		}
		limit = n
	}
	rows, err := m.pg.ListC2Sessions(taskFilter, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	// Session DTOs emit peer_addr as a best-effort hint only (it reflects the
	// egress relay's peer address, not the target's real IP, and must never be
	// used for authorization).
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, m.sessionDTO(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out, "count": len(out)})
}

func (s *Server) c2GetSession(w http.ResponseWriter, r *http.Request) {
	row, ok := s.c2SessionPath(w, r)
	if !ok {
		return
	}
	m := s.ensureC2()
	// peer_addr in sessionDTO is the relay peer address (best-effort hint only).
	writeJSON(w, http.StatusOK, m.sessionDTO(row))
}

func (s *Server) c2SetLease(w http.ResponseWriter, r *http.Request) {
	if !s.ensureC2().requireEnabled(w) {
		return
	}
	row, ok := s.c2SessionPath(w, r)
	if !ok {
		return
	}
	var req struct {
		LeaseHolder string `json:"lease_holder"`
	}
	if err := decodeC2JSON(w, r, 4<<10, &req); err != nil {
		writeC2FieldError(w, http.StatusBadRequest, "lease_holder", "invalid request body")
		return
	}
	holder := strings.TrimSpace(req.LeaseHolder)
	switch holder {
	case "", "browser", "agent":
	default:
		writeC2FieldError(w, http.StatusBadRequest, "lease_holder", "lease_holder must be browser, agent, or empty")
		return
	}
	m := s.ensureC2()
	if err := m.pg.SetC2SessionLease(row.ID, holder); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if live := m.getLiveSession(row.ID); live != nil {
		live.mu.Lock()
		live.lease = holder
		live.mu.Unlock()
	}
	m.audit("operator", "lease_change", row.TaskID, row.ID, "ok", map[string]any{"lease_holder": holder})
	s.writeC2SessionReload(w, row.ID, m)
}

func (s *Server) writeC2SessionReload(w http.ResponseWriter, id int64, m *c2Manager) {
	row, err := m.pg.GetC2Session(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if row == nil {
		writeC2FieldError(w, http.StatusNotFound, "session", "session not found")
		return
	}
	writeJSON(w, http.StatusOK, m.sessionDTO(row))
}

func (s *Server) c2SetOrigin(w http.ResponseWriter, r *http.Request) {
	if !s.ensureC2().requireEnabled(w) {
		return
	}
	row, ok := s.c2SessionPath(w, r)
	if !ok {
		return
	}
	var req struct {
		Origin string `json:"origin"`
	}
	if err := decodeC2JSON(w, r, 4<<10, &req); err != nil {
		writeC2FieldError(w, http.StatusBadRequest, "origin", "invalid request body")
		return
	}
	origin := strings.TrimSpace(req.Origin)
	m := s.ensureC2()
	if fe := m.validateC2Origin(row, origin); fe != nil {
		writeC2FieldError(w, fe.Status, fe.Field, fe.Message)
		return
	}
	if err := m.pg.SetC2SessionOrigin(row.ID, origin); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	m.audit("operator", "origin_change", row.TaskID, row.ID, "ok", map[string]any{"origin": origin})
	s.writeC2SessionReload(w, row.ID, m)
}

func (s *Server) c2SetAsset(w http.ResponseWriter, r *http.Request) {
	if !s.ensureC2().requireEnabled(w) {
		return
	}
	row, ok := s.c2SessionPath(w, r)
	if !ok {
		return
	}
	var req struct {
		AssetID *int64 `json:"asset_id"`
	}
	if err := decodeC2JSON(w, r, 4<<10, &req); err != nil {
		writeC2FieldError(w, http.StatusBadRequest, "asset_id", "invalid request body")
		return
	}
	m := s.ensureC2()
	if req.AssetID != nil {
		if *req.AssetID <= 0 {
			writeC2FieldError(w, http.StatusBadRequest, "asset_id", "asset_id must be positive")
			return
		}
		exists, err := m.pg.C2AssetExists(*req.AssetID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !exists {
			writeC2FieldError(w, http.StatusBadRequest, "asset_id", "asset not found")
			return
		}
		inScope, err := m.pg.C2TaskAssetInScope(row.TaskID, *req.AssetID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !inScope {
			writeC2FieldError(w, http.StatusBadRequest, "asset_id", "asset is not in task scope")
			return
		}
	}
	if err := m.pg.SetC2SessionAsset(row.ID, req.AssetID); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	meta := map[string]any{"asset_id": nil}
	if req.AssetID != nil {
		meta["asset_id"] = *req.AssetID
	}
	m.audit("operator", "asset_change", row.TaskID, row.ID, "ok", meta)
	s.writeC2SessionReload(w, row.ID, m)
}

func (s *Server) c2SetFoothold(w http.ResponseWriter, r *http.Request) {
	if !s.ensureC2().requireEnabled(w) {
		return
	}
	row, ok := s.c2SessionPath(w, r)
	if !ok {
		return
	}
	var req struct {
		FootholdID *int64 `json:"foothold_id"`
	}
	if err := decodeC2JSON(w, r, 4<<10, &req); err != nil {
		writeC2FieldError(w, http.StatusBadRequest, "foothold_id", "invalid request body")
		return
	}
	m := s.ensureC2()
	meta := map[string]any{"foothold_id": nil}
	if req.FootholdID != nil {
		if *req.FootholdID <= 0 {
			writeC2FieldError(w, http.StatusBadRequest, "foothold_id", "foothold_id must be positive")
			return
		}
		f, err := m.pg.GetFoothold(*req.FootholdID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if f == nil {
			writeC2FieldError(w, http.StatusBadRequest, "foothold_id", "foothold not found")
			return
		}
		if f.TaskID != 0 && f.TaskID != row.TaskID {
			writeC2FieldError(w, http.StatusBadRequest, "foothold_id", "foothold is not in the same task")
			return
		}
		if err := m.pg.SetC2SessionFoothold(row.ID, req.FootholdID); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		meta["foothold_id"] = *req.FootholdID
		if f.AssetID > 0 {
			if err := m.pg.SetC2SessionAsset(row.ID, &f.AssetID); err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			meta["inferred_asset_id"] = f.AssetID
		}
	} else {
		if err := m.pg.SetC2SessionFoothold(row.ID, nil); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	m.audit("operator", "foothold_change", row.TaskID, row.ID, "ok", meta)
	s.writeC2SessionReload(w, row.ID, m)
}

func (s *Server) c2SetFindings(w http.ResponseWriter, r *http.Request) {
	if !s.ensureC2().requireEnabled(w) {
		return
	}
	row, ok := s.c2SessionPath(w, r)
	if !ok {
		return
	}
	var req struct {
		Attach []int64 `json:"attach"`
		Detach []int64 `json:"detach"`
	}
	if err := decodeC2JSON(w, r, 16<<10, &req); err != nil {
		writeC2FieldError(w, http.StatusBadRequest, "findings", "invalid request body")
		return
	}
	if len(req.Attach) > c2MaxAttachFindings || len(req.Detach) > c2MaxAttachFindings {
		writeC2FieldError(w, http.StatusBadRequest, "findings", "too many findings in one request")
		return
	}
	m := s.ensureC2()
	attach := make([]int64, 0, len(req.Attach))
	for _, fid := range req.Attach {
		if fid <= 0 {
			writeC2FieldError(w, http.StatusBadRequest, "findings", "finding id must be positive")
			return
		}
		f, err := m.pg.GetFinding(fid)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if f == nil {
			writeC2FieldError(w, http.StatusBadRequest, "findings", "finding not found")
			return
		}
		if f.TaskID == nil || *f.TaskID != row.TaskID {
			writeC2FieldError(w, http.StatusBadRequest, "findings", "finding is not in the same task")
			return
		}
		attach = append(attach, fid)
	}
	detach := make([]int64, 0, len(req.Detach))
	for _, fid := range req.Detach {
		if fid <= 0 {
			writeC2FieldError(w, http.StatusBadRequest, "findings", "finding id must be positive")
			return
		}
		detach = append(detach, fid)
	}
	if len(attach) > 0 {
		if err := m.pg.C2AttachFindings(row.ID, attach); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	if len(detach) > 0 {
		if err := m.pg.C2DetachFindings(row.ID, detach); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	m.audit("operator", "findings_change", row.TaskID, row.ID, "ok", map[string]any{
		"attach": attach, "detach": detach,
	})
	s.writeC2SessionReload(w, row.ID, m)
}

func (s *Server) c2CreateFinding(w http.ResponseWriter, r *http.Request) {
	if !s.ensureC2().requireEnabled(w) {
		return
	}
	row, ok := s.c2SessionPath(w, r)
	if !ok {
		return
	}
	var req struct {
		Name      string `json:"name"`
		VulnClass string `json:"vulnclass"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  string `json:"evidence"`
	}
	if err := decodeC2JSON(w, r, 128<<10, &req); err != nil {
		writeC2FieldError(w, http.StatusBadRequest, "finding", "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	vulnclass := strings.TrimSpace(req.VulnClass)
	if name == "" && vulnclass == "" {
		writeC2FieldError(w, http.StatusBadRequest, "name", "name or vulnclass is required (max 300 chars)")
		return
	}
	if name == "" {
		name = vulnclass
	}
	if vulnclass == "" {
		vulnclass = name
	}
	if utf8.RuneCountInString(name) > 300 {
		writeC2FieldError(w, http.StatusBadRequest, "name", "name must be at most 300 chars")
		return
	}
	if utf8.RuneCountInString(vulnclass) > 300 {
		writeC2FieldError(w, http.StatusBadRequest, "vulnclass", "vulnclass must be at most 300 chars")
		return
	}
	severity := strings.TrimSpace(req.Severity)
	if severity == "" {
		severity = db.SeverityMedium
	}
	if !db.ValidSeverity(severity) {
		writeC2FieldError(w, http.StatusBadRequest, "severity", "severity must be critical, high, medium, or low")
		return
	}
	if len(req.Summary) > c2MaxFindingFieldBytes {
		writeC2FieldError(w, http.StatusBadRequest, "summary", "summary exceeds 64 KiB")
		return
	}
	if len(req.Evidence) > c2MaxFindingFieldBytes {
		writeC2FieldError(w, http.StatusBadRequest, "evidence", "evidence exceeds 64 KiB")
		return
	}
	var assetIDs []int64
	if row.AssetID != nil {
		assetIDs = []int64{*row.AssetID}
	}
	m := s.ensureC2()
	fid, err := m.pg.CreateC2Finding(row.TaskID, row.ID, vulnclass, name, severity, req.Summary, req.Evidence, "operator", assetIDs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	m.audit("operator", "finding_create", row.TaskID, row.ID, "ok", map[string]any{"finding_id": fid})
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": row.ID, "finding_id": fid, "status": db.FindingPending, "linked": true,
	})
}

func (s *Server) c2SetHints(w http.ResponseWriter, r *http.Request) {
	if !s.ensureC2().requireEnabled(w) {
		return
	}
	row, ok := s.c2SessionPath(w, r)
	if !ok {
		return
	}
	var req struct {
		PeerHostnameHint string `json:"peer_hostname_hint"`
	}
	if err := decodeC2JSON(w, r, 4<<10, &req); err != nil {
		writeC2FieldError(w, http.StatusBadRequest, "peer_hostname_hint", "invalid request body")
		return
	}
	hint := strings.TrimSpace(req.PeerHostnameHint)
	if utf8.RuneCountInString(hint) > c2MaxHintRunes {
		writeC2FieldError(w, http.StatusBadRequest, "peer_hostname_hint", "peer_hostname_hint exceeds 255 characters")
		return
	}
	for _, rn := range hint {
		if rn < 0x20 || rn == 0x7f {
			writeC2FieldError(w, http.StatusBadRequest, "peer_hostname_hint", "peer_hostname_hint contains control characters")
			return
		}
	}
	m := s.ensureC2()
	if err := m.pg.SetC2SessionHint(row.ID, hint); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	m.audit("operator", "hints_change", row.TaskID, row.ID, "ok", map[string]any{"peer_hostname_hint": hint})
	s.writeC2SessionReload(w, row.ID, m)
}

func (s *Server) c2Transcript(w http.ResponseWriter, r *http.Request) {
	row, ok := s.c2SessionPath(w, r)
	if !ok {
		return
	}
	m := s.ensureC2()
	path := strings.TrimSpace(row.TranscriptPath)
	if path == "" {
		writeC2FieldError(w, http.StatusNotFound, "transcript", "transcript not found")
		return
	}
	cleanRoot := filepath.Clean(m.evidenceRoot)
	cleanPath := filepath.Clean(path)
	if !strings.HasPrefix(cleanPath, cleanRoot+string(filepath.Separator)) ||
		filepath.Base(cleanPath) != fmt.Sprintf("%d.log", row.ID) {
		writeC2FieldError(w, http.StatusNotFound, "transcript", "transcript not found")
		return
	}
	f, err := os.Open(cleanPath)
	if err != nil {
		if os.IsNotExist(err) {
			writeC2FieldError(w, http.StatusNotFound, "transcript", "transcript not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	limit := st.Size()
	if limit > m.maxTranscriptBytes {
		limit = m.maxTranscriptBytes
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Length", strconv.FormatInt(limit, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.CopyN(w, f, limit)
}

func (s *Server) c2CloseSession(w http.ResponseWriter, r *http.Request) {
	if !s.ensureC2().requireEnabled(w) {
		return
	}
	row, ok := s.c2SessionPath(w, r)
	if !ok {
		return
	}
	m := s.ensureC2()
	m.lifecycleMu.Lock()
	if live := m.getLiveSession(row.ID); live != nil {
		m.closeLiveSession(live, "operator_closed", true, "operator")
		m.lifecycleMu.Unlock()
		s.writeC2SessionReload(w, row.ID, m)
		return
	}
	if row.Status == "closed" {
		m.lifecycleMu.Unlock()
		writeJSON(w, http.StatusOK, m.sessionDTO(row))
		return
	}
	if err := m.pg.CloseC2Session(row.ID, "operator_closed", row.BytesIn, row.BytesOut); err != nil {
		m.lifecycleMu.Unlock()
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	m.lifecycleMu.Unlock()
	m.audit("operator", "session_close", row.TaskID, row.ID, "ok", map[string]any{"close_reason": "operator_closed"})
	s.writeC2SessionReload(w, row.ID, m)
}

func (s *Server) c2AgentStop(w http.ResponseWriter, r *http.Request) {
	s.c2SetAgentStopped(w, r, true)
}

func (s *Server) c2AgentResume(w http.ResponseWriter, r *http.Request) {
	s.c2SetAgentStopped(w, r, false)
}

func (s *Server) c2SetAgentStopped(w http.ResponseWriter, r *http.Request, stopped bool) {
	if !s.ensureC2().requireEnabled(w) {
		return
	}
	row, ok := s.c2SessionPath(w, r)
	if !ok {
		return
	}
	m := s.ensureC2()
	live := m.getLiveSession(row.ID)
	if live == nil {
		writeC2FieldError(w, http.StatusConflict, "agent", "session is not live")
		return
	}
	live.setAgentStopped(stopped)
	action := "agent_resume"
	if stopped {
		action = "agent_stop"
	}
	m.audit("operator", action, row.TaskID, row.ID, "ok", nil)
	writeJSON(w, http.StatusOK, map[string]any{"session_id": row.ID, "agent_stopped": stopped})
}
