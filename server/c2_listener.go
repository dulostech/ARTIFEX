package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sebastianmkk/artifex/c2proto"
	"github.com/sebastianmkk/artifex/db"
	"github.com/sebastianmkk/artifex/sandbox"
)

type c2ListenerState struct {
	m *c2Manager

	id         string
	ctx        context.Context
	cancel     context.CancelFunc
	runtimeDir string
	sockPath   string
	secret     string
	listenPort int
	startedAt  time.Time

	controlLn net.Listener
	connMu    sync.Mutex
	conn      net.Conn

	stopping    atomic.Bool
	lostOnce    sync.Once
	authed      chan struct{}
	authedOnce  sync.Once
	ready       chan struct{}
	readyOnce   sync.Once
	lost        chan struct{}
	lostSigOnce sync.Once
	lastPong    atomic.Int64

	appLn   net.Listener
	sandbox c2SandboxHandle
}

func (st *c2ListenerState) writeFrame(f c2proto.Frame) error {
	if st == nil {
		return errC2ListenerUnavailable
	}
	st.connMu.Lock()
	conn := st.conn
	if conn == nil {
		st.connMu.Unlock()
		return errC2ListenerUnavailable
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := c2proto.WriteFrame(conn, f)
	_ = conn.SetWriteDeadline(time.Time{})
	st.connMu.Unlock()
	if err != nil {
		st.signalLost()
		if st.m != nil {
			go st.m.onListenerLost(st, "sandbox_lost")
		}
	}
	return err
}

func (st *c2ListenerState) signalLost() {
	if st == nil || st.lost == nil {
		return
	}
	st.lostSigOnce.Do(func() { close(st.lost) })
}

func (st *c2ListenerState) closeControlConn() {
	st.connMu.Lock()
	conn := st.conn
	st.conn = nil
	st.connMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

// listenerSnapshotLocked returns listener status; m.mu must be held.
func (m *c2Manager) listenerSnapshotLocked() map[string]any {
	st := m.st
	if st == nil {
		return map[string]any{"running": false}
	}
	return map[string]any{
		"running":        true,
		"listen_port":    st.listenPort,
		"started_at":     st.startedAt.Unix(),
		"listener_start": st.id,
	}
}

func (m *c2Manager) listenerSnapshot() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listenerSnapshotLocked()
}

// StartListener enables and starts the single global C2 listener. Startup is
// fail-closed: any sandbox/proxy/network/relay failure returns an error and
// tears down the attempt; there is never a host-listener fallback.
func (m *c2Manager) StartListener(ctx context.Context, actor string) (map[string]any, *C2FieldError, error) {
	if m.pg == nil {
		return nil, nil, errors.New("database unavailable")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st != nil {
		return m.listenerSnapshotLocked(), nil, nil
	}
	settings := m.loadSettings()
	if fe := validateC2GlobalSettings(settings); fe != nil {
		_ = m.pg.SetBool(c2SettingEnabled, false)
		return nil, fe, nil
	}
	appLn, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", settings.ListenPort))
	if err != nil {
		_ = m.pg.SetBool(c2SettingEnabled, false)
		if errors.Is(err, syscall.EADDRINUSE) {
			msg := fmt.Sprintf("port %d is already in use", settings.ListenPort)
			if owner := tcpPortOwner(settings.ListenPort); owner != "" {
				msg += " by " + owner
			}
			return nil, newC2FieldError(409, "listen_port", msg), nil
		}
		return nil, newC2FieldError(400, "listen_port", fmt.Sprintf("bind listen_port %d failed: %v", settings.ListenPort, err)), nil
	}
	if err := m.startLocked(ctx, settings, appLn, actor); err != nil {
		_ = m.pg.SetBool(c2SettingEnabled, false)
		return nil, nil, err
	}
	if err := m.pg.SetBool(c2SettingEnabled, true); err != nil {
		// The listener is already running; preserve the runtime but surface the
		// persistence failure, then stop so state stays consistent.
		m.teardownListenerLocked(m.st, "listener_stopped", actor, "listener_stop")
		return nil, nil, err
	}
	return m.listenerSnapshotLocked(), nil, nil
}

func (m *c2Manager) startLocked(ctx context.Context, settings C2GlobalSettings, appLn net.Listener, actor string) error {
	runDir, secretPath, sockPath, err := c2PrepareRuntimeDir()
	if err != nil {
		_ = appLn.Close()
		return err
	}
	secret, err := c2RandomSecret()
	if err != nil {
		_ = appLn.Close()
		_ = os.RemoveAll(runDir)
		return err
	}
	if err := c2WriteSecretFile(secretPath, secret); err != nil {
		_ = appLn.Close()
		_ = os.RemoveAll(runDir)
		return err
	}
	controlLn, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = appLn.Close()
		_ = os.RemoveAll(runDir)
		return fmt.Errorf("control socket: %w", err)
	}
	_ = os.Chmod(sockPath, 0o600)
	startID, _ := c2RandomID("c2l-")
	ctxL, cancel := context.WithCancel(context.Background())
	st := &c2ListenerState{
		m: m, id: startID, ctx: ctxL, cancel: cancel,
		runtimeDir: runDir, sockPath: sockPath, secret: secret,
		listenPort: settings.ListenPort, startedAt: m.nowFn(),
		controlLn: controlLn, authed: make(chan struct{}), ready: make(chan struct{}), lost: make(chan struct{}), appLn: appLn,
	}
	cleanupFailure := func(cause error) error {
		st.stopping.Store(true)
		st.cancel()
		st.closeControlConn()
		_ = controlLn.Close()
		m.lifecycleMu.Lock()
		m.closeSessionsForListener(st, "sandbox_lost", "system")
		if m.st == st {
			m.st = nil
		}
		m.lifecycleMu.Unlock()
		closeCtx, cc := context.WithTimeout(context.Background(), 30*time.Second)
		if st.sandbox != nil {
			_ = st.sandbox.Close(closeCtx)
		} else {
			_ = appLn.Close()
		}
		cc()
		_ = os.RemoveAll(runDir)
		return cause
	}
	m.lifecycleMu.Lock()
	m.st = st
	m.lifecycleMu.Unlock()
	go m.serveControl(st)
	cfg := m.sandboxCfg()
	handle, err := m.sandboxStart(ctx, cfg, sandbox.C2ListenerOptions{
		Key:          "global",
		Image:        cfg.Image,
		RuntimeDir:   runDir,
		InternalPort: sandbox.C2InternalPort,
		AppListener:  appLn,
		OnRelayError: func(error) {
			if !st.stopping.Load() {
				st.signalLost()
				go m.onListenerLost(st, "sandbox_lost")
			}
		},
	})
	if err != nil {
		return cleanupFailure(fmt.Errorf("start C2 listener sandbox: %w", err))
	}
	st.sandbox = handle
	select {
	case <-st.authed:
	case <-st.lost:
		return cleanupFailure(errors.New("C2 listener control connection lost before authentication"))
	case <-time.After(m.listenerAuthTimeout):
		return cleanupFailure(fmt.Errorf("C2 listener did not authenticate within %s", m.listenerAuthTimeout))
	case <-ctx.Done():
		return cleanupFailure(ctx.Err())
	}
	select {
	case <-st.ready:
	case <-st.lost:
		return cleanupFailure(errors.New("C2 listener control connection lost before ready"))
	case <-time.After(m.listenerAuthTimeout):
		return cleanupFailure(fmt.Errorf("C2 listener did not report ready within %s", m.listenerAuthTimeout))
	case <-ctx.Done():
		return cleanupFailure(ctx.Err())
	}
	go m.listenerLoops(st)
	m.audit(actor, "listener_start", 0, 0, "ok", map[string]any{
		"listen_port":         settings.ListenPort,
		"target_host":         settings.TargetHost,
		"target_port":         settings.TargetPort,
		"global_max_sessions": settings.GlobalMaxSessions,
		"listener_start":      st.id,
	})
	return nil
}

// StopListener is the canonical disable action: enabled=false, stop sandbox
// listener and all live sessions, keep task tokens.
func (m *c2Manager) StopListener(ctx context.Context, actor string) map[string]any {
	if m.pg == nil {
		return map[string]any{"running": false}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st != nil {
		m.teardownListenerLocked(m.st, "listener_stopped", actor, "listener_stop")
	} else {
		_ = m.pg.SetBool(c2SettingEnabled, false)
		m.lifecycleMu.Lock()
		m.closeAllLiveSessions("listener_stopped", actor)
		m.lifecycleMu.Unlock()
		m.audit(actor, "listener_stop", 0, 0, "ok", map[string]any{"running": false})
	}
	return m.listenerSnapshotLocked()
}

func (m *c2Manager) teardownListenerLocked(st *c2ListenerState, sessionReason, actor, action string) {
	if st == nil {
		return
	}
	m.lifecycleMu.Lock()
	st.stopping.Store(true)
	st.cancel()
	m.closeSessionsForListener(st, sessionReason, actor)
	st.closeControlConn()
	if st.controlLn != nil {
		_ = st.controlLn.Close()
	}
	if m.st == st {
		m.st = nil
	}
	m.lifecycleMu.Unlock()
	closeCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	if st.sandbox != nil {
		if err := st.sandbox.Close(closeCtx); err != nil {
			log.Printf("[c2] listener sandbox close failed: %v", err)
		}
	} else if st.appLn != nil {
		_ = st.appLn.Close()
	}
	cancel()
	if st.runtimeDir != "" {
		_ = os.RemoveAll(st.runtimeDir)
	}
	if m.pg != nil {
		_ = m.pg.SetBool(c2SettingEnabled, false)
	}
	m.audit(actor, action, 0, 0, "ok", map[string]any{
		"listener_start": st.id,
		"session_reason": sessionReason,
		"listen_port":    st.listenPort,
	})
}

func (m *c2Manager) onListenerLost(st *c2ListenerState, reason string) {
	if st == nil {
		return
	}
	st.lostOnce.Do(func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if st.stopping.Load() {
			return
		}
		m.teardownListenerLocked(st, "sandbox_lost", "system", "listener_lost")
	})
}

// Close tears down the C2 listener runtime on server shutdown.
func (m *c2Manager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	st := m.st
	if st != nil {
		m.teardownListenerLocked(st, "server_restart", "system", "listener_stop")
	}
	m.mu.Unlock()
	// Close any session that outlived its listener (best-effort audit state).
	m.sessionsMu.Lock()
	left := make([]*c2LiveSession, 0, len(m.sessions))
	for _, sess := range m.sessions {
		left = append(left, sess)
	}
	m.sessionsMu.Unlock()
	for _, sess := range left {
		m.closeLiveSession(sess, "server_restart", false, "system")
	}
}

func (m *c2Manager) serveControl(st *c2ListenerState) {
	for {
		conn, err := st.controlLn.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				select {
				case <-st.ctx.Done():
					return
				case <-time.After(50 * time.Millisecond):
					continue
				}
			}
			return
		}
		go m.handleControlConn(st, conn)
	}
}

func (m *c2Manager) handleControlConn(st *c2ListenerState, conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	f, err := c2proto.ReadFrame(conn)
	if err != nil {
		_ = conn.Close()
		return
	}
	if f.Type != c2proto.TypeControlAuth {
		_ = conn.Close()
		return
	}
	secret := strings.TrimSpace(string(f.Payload))
	if subtle.ConstantTimeCompare([]byte(secret), []byte(st.secret)) != 1 {
		if payload, err := c2proto.MarshalPayload(map[string]string{"error": "invalid control secret"}, 256); err == nil {
			_ = c2proto.WriteFrame(conn, c2proto.Frame{Type: c2proto.TypeControlError, Payload: payload})
		}
		_ = conn.Close()
		m.audit("system", "listener_control_auth", 0, 0, "rejected", map[string]any{"reason": "wrong_secret", "listener_start": st.id})
		return
	}
	if st.stopping.Load() {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	st.connMu.Lock()
	if st.conn != nil {
		st.connMu.Unlock()
		_ = conn.Close()
		return
	}
	st.conn = conn
	writeErr := c2proto.WriteFrame(conn, c2proto.Frame{Type: c2proto.TypeControlOK})
	if writeErr != nil {
		st.conn = nil
		st.connMu.Unlock()
		_ = conn.Close()
		return
	}
	st.connMu.Unlock()
	st.lastPong.Store(time.Now().UnixNano())
	st.authedOnce.Do(func() { close(st.authed) })
	m.audit("system", "listener_control_connected", 0, 0, "ok", map[string]any{"listener_start": st.id})

	for {
		frame, err := c2proto.ReadFrame(conn)
		if err != nil {
			st.connMu.Lock()
			if st.conn == conn {
				st.conn = nil
			}
			st.connMu.Unlock()
			_ = conn.Close()
			st.signalLost()
			if !st.stopping.Load() {
				go m.onListenerLost(st, "sandbox_lost")
			}
			return
		}
		m.handleControlFrame(st, frame)
	}
}

func (m *c2Manager) handleControlFrame(st *c2ListenerState, f c2proto.Frame) {
	switch f.Type {
	case c2proto.TypeAuth:
		m.handleControlAuth(st, f)
	case c2proto.TypeData:
		m.handleControlData(st, f)
	case c2proto.TypeClosed:
		m.handleControlClosed(st, f)
	case c2proto.TypeEvent:
		m.handleControlEvent(st, f)
	case c2proto.TypePong:
		st.lastPong.Store(time.Now().UnixNano())
	}
}

func (m *c2Manager) listenerLoops(st *c2ListenerState) {
	ping := time.NewTicker(m.pingInterval)
	defer ping.Stop()
	idle := time.NewTicker(m.idleCheckInterval)
	defer idle.Stop()
	for {
		select {
		case <-st.ctx.Done():
			return
		case <-ping.C:
			if m.pingInterval > 0 {
				last := time.Unix(0, st.lastPong.Load())
				if time.Since(last) > 3*m.pingInterval {
					go m.onListenerLost(st, "sandbox_lost")
					return
				}
			}
			if err := st.writeFrame(c2proto.Frame{Type: c2proto.TypePing}); err != nil {
				return
			}
		case <-idle.C:
			m.sweepIdle(m.nowFn())
		}
	}
}

func (m *c2Manager) respondC2Auth(st *c2ListenerState, connID uint64, accepted bool, sessionID, taskID int64, reason string) {
	resp := c2proto.AuthResponse{ConnID: connID, SessionID: uint64(sessionID), TaskID: taskID, Reason: reason}
	payload, err := c2proto.MarshalPayload(resp, 1024)
	if err != nil {
		return
	}
	ft := c2proto.TypeReject
	sid := uint64(0)
	if accepted {
		ft = c2proto.TypeAccepted
		sid = uint64(sessionID)
	}
	_ = st.writeFrame(c2proto.Frame{Type: ft, SessionID: sid, Payload: payload})
}

func (m *c2Manager) handleControlAuth(st *c2ListenerState, f c2proto.Frame) {
	var req c2proto.AuthRequest
	if err := c2proto.UnmarshalPayload(f.Payload, &req); err != nil {
		return
	}
	// Because target TCP passes through the app/egress relay, req.PeerAddr is
	// the egress relay's address rather than the target's real IP (unless the
	// relay supplies PROXY protocol or trusted peer metadata). Treat peer_addr
	// as a best-effort hint only — never use it for authorization — and note
	// that the per-IP failed-handshake rate limiter keys on this relay peer IP
	// (collapsing handshakes into one bucket without trusted peer metadata).
	peer := truncateC2String(strings.TrimSpace(req.PeerAddr), 128)
	ip := c2PeerIP(peer)
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if st == nil || st.stopping.Load() || m.st != st {
		if st != nil {
			m.respondC2Auth(st, req.ConnID, false, 0, 0, "listener_stopping")
		}
		return
	}
	now := m.nowFn()
	if !m.limiter.allowed(ip, now) {
		if m.limiter.allowLog(ip, now, c2FailedLogThrottle) {
			m.audit("system", "handshake_failed", 0, 0, "rate_limited", map[string]any{
				"peer_addr": peer, "reason": "rate_limited",
			})
		}
		m.respondC2Auth(st, req.ConnID, false, 0, 0, "rate_limited")
		return
	}
	fail := func(reason string, taskID int64) {
		m.limiter.recordFailure(ip, now)
		if m.limiter.allowLog(ip, now, c2FailedLogThrottle) {
			m.audit("system", "handshake_failed", taskID, 0, "rejected", map[string]any{
				"peer_addr": peer, "reason": reason,
			})
		}
		m.respondC2Auth(st, req.ConnID, false, 0, 0, reason)
	}
	if req.Reason != "" || strings.TrimSpace(req.TokenHash) == "" {
		fail("bad_request", 0)
		return
	}
	taskID, err := m.pg.LookupC2TaskByTokenHash(req.TokenHash)
	if err != nil {
		fail("invalid_token", 0)
		return
	}
	if _, deleted := m.deletedTasks[taskID]; deleted {
		fail("invalid_token", taskID)
		return
	}
	settings := m.loadSettings()
	taskMax, err := m.pg.GetC2TaskMaxSessions(taskID)
	if err != nil {
		taskMax = db.C2DefaultMaxSessions
	}
	m.sessionsMu.Lock()
	globalCount := len(m.sessions)
	taskCount := 0
	for _, sess := range m.sessions {
		if sess.taskID == taskID {
			taskCount++
		}
	}
	m.sessionsMu.Unlock()
	if globalCount >= settings.GlobalMaxSessions {
		m.audit("system", "handshake_rejected", taskID, 0, "rejected", map[string]any{
			"peer_addr": peer, "reason": "global_max_sessions", "active": globalCount, "limit": settings.GlobalMaxSessions,
		})
		m.respondC2Auth(st, req.ConnID, false, 0, 0, "global_max_sessions")
		return
	}
	if taskCount >= taskMax {
		m.audit("system", "handshake_rejected", taskID, 0, "rejected", map[string]any{
			"peer_addr": peer, "reason": "task_max_sessions", "active": taskCount, "limit": taskMax,
		})
		m.respondC2Auth(st, req.ConnID, false, 0, 0, "task_max_sessions")
		return
	}
	// Resolve every known plaintext token for this task before creating the
	// session; a missing master key must fail closed rather than accept a
	// session whose transcript cannot redact the token.
	token, terr := m.pg.GetC2TaskToken(taskID)
	if terr != nil || token == "" {
		reason := "token_unavailable"
		if errors.Is(terr, db.ErrC2TokenRevoked) {
			reason = "revoked_token"
		}
		m.audit("system", "handshake_failed", taskID, 0, "rejected", map[string]any{
			"peer_addr": peer, "reason": reason,
		})
		m.respondC2Auth(st, req.ConnID, false, 0, 0, reason)
		return
	}
	row, err := m.pg.CreateC2Session(taskID, peer, "")
	if err != nil {
		log.Printf("[c2] session create failed: %v", err)
		m.audit("system", "session_create", taskID, 0, "error", map[string]any{"peer_addr": peer})
		m.respondC2Auth(st, req.ConnID, false, 0, 0, "session_create_failed")
		return
	}
	transcriptPath := filepath.Join(m.evidenceRoot, "tasks", strconv.FormatInt(taskID, 10), fmt.Sprintf("%d.log", row.ID))
	m.rememberTaskTokens(taskID, token)
	tokens := m.taskTokensForRedaction(taskID, token)
	if _, err := m.newLiveSession(st, row, transcriptPath, tokens...); err != nil {
		log.Printf("[c2] session %d live session create failed: %v", row.ID, err)
		_ = m.pg.CloseC2Session(row.ID, "sandbox_lost", 0, 0)
		m.respondC2Auth(st, req.ConnID, false, 0, 0, "session_create_failed")
		return
	}
	m.respondC2Auth(st, req.ConnID, true, row.ID, taskID, "")
	m.audit("system", "session_create", taskID, row.ID, "ok", map[string]any{
		"peer_addr": peer, "channel": "shell.raw",
	})
}

func (m *c2Manager) handleControlData(st *c2ListenerState, f c2proto.Frame) {
	if len(f.Payload) < 1 {
		return
	}
	dir := f.Payload[0]
	data := f.Payload[1:]
	if dir != c2proto.DirectionOutput {
		return
	}
	sess := m.getLiveSession(int64(f.SessionID))
	if sess == nil || sess.listener != st {
		return
	}
	m.handleSessionOutput(sess, data)
}

func (m *c2Manager) handleControlClosed(st *c2ListenerState, f c2proto.Frame) {
	reason := strings.TrimSpace(string(f.Payload))
	if !isC2CloseReason(reason) {
		reason = "remote_eof"
	}
	sess := m.getLiveSession(int64(f.SessionID))
	if sess == nil || sess.listener != st {
		return
	}
	m.closeLiveSession(sess, reason, false, "system")
}

func (m *c2Manager) handleControlEvent(st *c2ListenerState, f c2proto.Frame) {
	var ev c2proto.EventMessage
	if err := c2proto.UnmarshalPayload(f.Payload, &ev); err != nil {
		return
	}
	level := strings.TrimSpace(ev.Level)
	if level == "" {
		level = "info"
	}
	msg := truncateC2String(ev.Message, 512)
	if msg == "c2 listener ready" && st != nil {
		st.readyOnce.Do(func() { close(st.ready) })
	}
	m.audit("system", "listener_event", 0, 0, truncateC2String(level, 32), map[string]any{
		"message": msg,
	})
}

func isC2CloseReason(reason string) bool {
	switch reason {
	case "remote_eof", "idle_timeout", "listener_stopped", "task_deleted",
		"sandbox_lost", "operator_closed", "agent_closed", "server_restart":
		return true
	}
	return false
}

func truncateC2String(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max]
}
