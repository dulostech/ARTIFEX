package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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

	"github.com/sebastianmkk/artifex/c2listener"
	"github.com/sebastianmkk/artifex/db"
	"github.com/sebastianmkk/artifex/sandbox"
)

// C2-lite fixed MVP limits. These are intentionally constants rather than extra
// UI settings.
const (
	c2FailedRatePerMinute  = 20
	c2RateWindow           = time.Minute
	c2MaxWSFrame           = 64 * 1024
	c2ScrollbackCap        = 256 * 1024
	c2TranscriptCap        = 64 * 1024 * 1024
	c2WSOutputChunk        = 32 * 1024
	c2FailedLogThrottle    = 2 * time.Second
	c2ListenerDefaultPort  = 9001
	c2ListenerDefaultHost  = "127.0.0.1"
	c2DefaultGlobalMax     = 512
	c2GlobalMaxLimit       = 4096
	c2DefaultIdleTimeout   = 10800
	c2MinIdleTimeout       = 60
	c2MaxIdleTimeout       = 604800
	c2MaxHintRunes         = 255
	c2MaxFindingFieldBytes = 64 * 1024
	c2MaxAttachFindings    = 100
)

// c2HandshakeDeadline references c2listener.HandshakeDeadline as its single
// source of truth.
var c2HandshakeDeadline = c2listener.HandshakeDeadline

// Global settings are stored under existing ARTIFEX settings keys (no task_id).
const (
	c2SettingEnabled         = "c2.enabled"
	c2SettingListenPort      = "c2.listen_port"
	c2SettingTargetHost      = "c2.target_host"
	c2SettingTargetPort      = "c2.target_port"
	c2SettingGlobalMax       = "c2.global_max_sessions"
	c2SettingIdleTimeoutSecs = "c2.idle_timeout_seconds"
)

// C2GlobalSettings is the single instance-wide listener configuration.
//
// Enabled is the persisted opt-in flag; PUT /api/c2/settings with enabled=true
// only persists the flag and does not start the listener (only Start Listener
// starts it), so requireEnabled reflects the persisted flag while
// listener.running may be false.
type C2GlobalSettings struct {
	Enabled            bool   `json:"enabled"`
	ListenPort         int    `json:"listen_port"`
	TargetHost         string `json:"target_host"`
	TargetPort         int    `json:"target_port"`
	GlobalMaxSessions  int    `json:"global_max_sessions"`
	IdleTimeoutSeconds int    `json:"idle_timeout_seconds"`
}

// C2FieldError is a field-level validation/conflict error returned by C2 APIs.
type C2FieldError struct {
	Field   string
	Message string
	Status  int
}

func (e *C2FieldError) Error() string { return e.Message }

func newC2FieldError(status int, field, msg string) *C2FieldError {
	if status == 0 {
		status = 400
	}
	return &C2FieldError{Field: field, Message: msg, Status: status}
}

func defaultC2GlobalSettings() C2GlobalSettings {
	return C2GlobalSettings{
		Enabled:            false,
		ListenPort:         c2ListenerDefaultPort,
		TargetHost:         c2ListenerDefaultHost,
		TargetPort:         c2ListenerDefaultPort,
		GlobalMaxSessions:  c2DefaultGlobalMax,
		IdleTimeoutSeconds: c2DefaultIdleTimeout,
	}
}

func (m *c2Manager) loadSettings() C2GlobalSettings {
	out := defaultC2GlobalSettings()
	pg := m.pg
	if pg == nil {
		return out
	}
	out.Enabled = pg.GetBool(c2SettingEnabled, out.Enabled)
	if v, ok, err := pg.GetSetting(c2SettingListenPort); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			out.ListenPort = n
		}
	}
	if v, ok, err := pg.GetSetting(c2SettingTargetHost); err == nil && ok && strings.TrimSpace(v) != "" {
		out.TargetHost = strings.TrimSpace(v)
	}
	if v, ok, err := pg.GetSetting(c2SettingTargetPort); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			out.TargetPort = n
		}
	}
	if v, ok, err := pg.GetSetting(c2SettingGlobalMax); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			out.GlobalMaxSessions = n
		}
	}
	if v, ok, err := pg.GetSetting(c2SettingIdleTimeoutSecs); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			out.IdleTimeoutSeconds = n
		}
	}
	return out
}

func (m *c2Manager) saveSettings(s C2GlobalSettings) error {
	pg := m.pg
	if pg == nil {
		return errors.New("database unavailable")
	}
	if err := pg.SetBool(c2SettingEnabled, s.Enabled); err != nil {
		return err
	}
	if err := pg.SetSetting(c2SettingListenPort, strconv.Itoa(s.ListenPort)); err != nil {
		return err
	}
	if err := pg.SetSetting(c2SettingTargetHost, s.TargetHost); err != nil {
		return err
	}
	if err := pg.SetSetting(c2SettingTargetPort, strconv.Itoa(s.TargetPort)); err != nil {
		return err
	}
	if err := pg.SetSetting(c2SettingGlobalMax, strconv.Itoa(s.GlobalMaxSessions)); err != nil {
		return err
	}
	return pg.SetSetting(c2SettingIdleTimeoutSecs, strconv.Itoa(s.IdleTimeoutSeconds))
}

func validateC2TargetHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 253 {
		return false
	}
	if strings.ContainsAny(host, " \t\r\n/\\") || strings.Contains(host, "://") {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if strings.Contains(host, ":") {
		return false
	}
	labels := strings.Split(host, ".")
	allNumeric := true
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
				if c < '0' || c > '9' {
					allNumeric = false
				}
				continue
			}
			return false
		}
	}
	if allNumeric {
		// Dotted-numeric strings that are not valid IPv4 addresses (for example
		// 999.999.999.999) are not valid hostnames.
		return false
	}
	return true
}

func validateC2GlobalSettings(s C2GlobalSettings) *C2FieldError {
	if s.ListenPort < 1 || s.ListenPort > 65535 {
		return newC2FieldError(400, "listen_port", "listen_port must be between 1 and 65535")
	}
	if s.ListenPort == 8787 || s.ListenPort == 8788 {
		return newC2FieldError(400, "listen_port", fmt.Sprintf("listen_port must not collide with ARTIFEX (:8787) or proxy (:8788)"))
	}
	if !validateC2TargetHost(s.TargetHost) {
		return newC2FieldError(400, "target_host", "target_host must be a valid hostname or IP address")
	}
	if s.TargetPort < 1 || s.TargetPort > 65535 {
		return newC2FieldError(400, "target_port", "target_port must be between 1 and 65535")
	}
	if s.GlobalMaxSessions < 1 || s.GlobalMaxSessions > c2GlobalMaxLimit {
		return newC2FieldError(400, "global_max_sessions", "global_max_sessions must be between 1 and 4096")
	}
	if s.IdleTimeoutSeconds < c2MinIdleTimeout || s.IdleTimeoutSeconds > c2MaxIdleTimeout {
		return newC2FieldError(400, "idle_timeout_seconds", "idle_timeout_seconds must be between 60 and 604800")
	}
	return nil
}

// c2SandboxHandle abstracts the dedicated listener sandbox for tests.
type c2SandboxHandle interface {
	Close(ctx context.Context) error
}

type c2Manager struct {
	s       *Server
	pg      *db.DB
	dataDir string

	evidenceRoot string

	mu sync.Mutex // serializes listener start/stop and guards st
	st *c2ListenerState

	// lifecycleMu serializes session registration with teardown, task deletion
	// and token rotation so an in-flight handshake cannot outlive cleanup.
	lifecycleMu  sync.Mutex
	deletedTasks map[int64]struct{}

	// taskTokenHist holds plaintext tokens issued for a task (memory only) so
	// transcript redaction keeps hiding old tokens after Regenerate.
	tokenHistMu   sync.Mutex
	taskTokenHist map[int64][]string

	sessionsMu sync.Mutex
	sessions   map[int64]*c2LiveSession

	limiter *c2RateLimiter
	nowFn   func() time.Time

	sandboxConfig func() sandbox.Config
	sandboxStart  func(ctx context.Context, cfg sandbox.Config, opts sandbox.C2ListenerOptions) (c2SandboxHandle, error)

	listenerAuthTimeout time.Duration
	idleCheckInterval   time.Duration
	pingInterval        time.Duration
	maxTranscriptBytes  int64
	scrollbackCap       int

	nextSubID atomic.Uint64
}

func newC2Manager(s *Server) *c2Manager {
	dataDir := ""
	if s != nil && s.m != nil {
		dataDir = s.m.dir
	}
	m := &c2Manager{
		s:                   s,
		pg:                  s.m.pg,
		dataDir:             dataDir,
		evidenceRoot:        filepath.Join(dataDir, "c2-evidence"),
		deletedTasks:        map[int64]struct{}{},
		taskTokenHist:       map[int64][]string{},
		sessions:            map[int64]*c2LiveSession{},
		limiter:             newC2RateLimiter(),
		nowFn:               time.Now,
		listenerAuthTimeout: 30 * time.Second,
		idleCheckInterval:   5 * time.Second,
		pingInterval:        15 * time.Second,
		maxTranscriptBytes:  c2TranscriptCap,
		scrollbackCap:       c2ScrollbackCap,
	}
	m.sandboxConfig = func() sandbox.Config { return sandbox.ConfigFromEnv() }
	m.sandboxStart = func(ctx context.Context, cfg sandbox.Config, opts sandbox.C2ListenerOptions) (c2SandboxHandle, error) {
		l, err := sandbox.StartC2Listener(ctx, cfg, opts)
		if err != nil {
			return nil, err
		}
		return l, nil
	}
	return m
}

// ensureC2 lazily constructs the C2 manager for test servers that construct
// Server directly without New.
func (s *Server) ensureC2() *c2Manager {
	s.c2Once.Do(func() {
		if s.c2 == nil {
			s.c2 = newC2Manager(s)
		}
	})
	return s.c2
}

// initC2Runtime wires startup cleanup in New: stale runtime state is ephemeral,
// so any active metadata row left by a previous process is marked
// server_restart and the listener is not auto-recovered. The startup sweep is
// the task-cleanup sweep referenced by the plan (there is no periodic sweeper
// in Phase 0).
func (s *Server) initC2Runtime() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	m := s.ensureC2()
	if n, err := s.m.pg.MarkStaleC2Sessions("server_restart"); err == nil && n > 0 {
		log.Printf("[c2] marked %d stale session(s) closed after server restart", n)
	}
	if s.m.pg.GetBool(c2SettingEnabled, false) {
		_ = s.m.pg.SetBool(c2SettingEnabled, false)
	}
	m.audit("system", "startup_cleanup", 0, 0, "ok", map[string]any{"event": "stale_sessions_marked"})
	// Best-effort startup sweep: stale per-start runtime dirs and transcript
	// files/directories left behind by deleted tasks or sessions.
	if n := c2CleanupStaleRuntimeDirs(); n > 0 {
		m.audit("system", "startup_cleanup", 0, 0, "ok", map[string]any{"event": "runtime_dirs_removed", "count": n})
	}
	if dirs, files := m.sweepOrphanEvidence(); dirs+files > 0 {
		m.audit("system", "startup_cleanup", 0, 0, "ok", map[string]any{
			"event": "orphan_evidence_removed", "task_dirs": dirs, "transcript_files": files,
		})
	}
}

// sweepOrphanEvidence removes transcript directories whose task no longer
// exists and session log files whose session row no longer exists.
func (m *c2Manager) sweepOrphanEvidence() (taskDirs, files int64) {
	root := filepath.Join(m.evidenceRoot, "tasks")
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, 0
	}
	for _, ent := range entries {
		if !ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		taskID, perr := strconv.ParseInt(ent.Name(), 10, 64)
		if perr != nil || taskID <= 0 {
			continue
		}
		exists, err := m.pg.C2TaskExists(taskID)
		if err != nil {
			continue
		}
		dir := filepath.Join(root, ent.Name())
		if !exists {
			if os.RemoveAll(dir) == nil {
				taskDirs++
			}
			continue
		}
		logs, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, le := range logs {
			if le.IsDir() || filepath.Ext(le.Name()) != ".log" {
				continue
			}
			base := strings.TrimSuffix(le.Name(), ".log")
			sid, serr := strconv.ParseInt(base, 10, 64)
			if serr != nil || sid <= 0 {
				continue
			}
			var sessionExists bool
			if err := m.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM c2_sessions WHERE id=$1 AND task_id=$2)`, sid, taskID).Scan(&sessionExists); err != nil {
				continue
			}
			if !sessionExists {
				if os.Remove(filepath.Join(dir, le.Name())) == nil {
					files++
				}
			}
		}
	}
	return taskDirs, files
}

// c2Enabled reports the persisted opt-in flag. PUT /api/c2/settings with
// enabled=true persists this flag without starting the listener (only Start
// Listener starts it), so c2Enabled()/requireEnabled may be true while
// listener.running is false.
func (m *c2Manager) c2Enabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(c2SettingEnabled, false)
}

// audit writes one structured C2 audit line through the normal application
// logger. Plaintext tokens must never be placed in meta by callers.
func (m *c2Manager) audit(actor, action string, taskID, sessionID int64, result string, meta map[string]any) {
	entry := map[string]any{
		"timestamp":  time.Now().UTC().Format(time.RFC3339Nano),
		"actor":      actor,
		"action":     action,
		"task_id":    taskID,
		"session_id": sessionID,
		"result":     result,
	}
	if len(meta) > 0 {
		entry["metadata"] = meta
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	log.Printf("[c2] %s", b)
}

func c2RandomID(prefix string) (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}

func c2RandomSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// c2RateLimiter enforces 20 failed handshakes/min/IP with throttled log events.
// Because target TCP passes through the app/egress relay, the listener observes
// the egress relay's IP rather than the target's real IP; all handshakes
// collapse into one per-IP bucket unless the relay supplies trusted peer
// metadata (e.g. PROXY protocol).
type c2RateLimiter struct {
	mu      sync.Mutex
	events  map[string][]time.Time
	lastLog map[string]time.Time
}

func newC2RateLimiter() *c2RateLimiter {
	return &c2RateLimiter{events: map[string][]time.Time{}, lastLog: map[string]time.Time{}}
}

// c2PeerIP extracts the host IP from peerAddr for rate limiting. Through the
// app/egress relay without trusted peer metadata, peerAddr is the relay's
// address so failed-handshake rate limiting collapses into one bucket.
func c2PeerIP(peerAddr string) string {
	peerAddr = strings.TrimSpace(peerAddr)
	if peerAddr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(peerAddr); err == nil {
		return host
	}
	return peerAddr
}

func (r *c2RateLimiter) pruneLocked(ip string, now time.Time) []time.Time {
	cutoff := now.Add(-c2RateWindow)
	list := r.events[ip]
	kept := list[:0]
	for _, t := range list {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(r.events, ip)
		return nil
	}
	r.events[ip] = kept
	return kept
}

// allowed reports whether the IP is still under its failed-attempt cap.
func (r *c2RateLimiter) allowed(ip string, now time.Time) bool {
	if ip == "" {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pruneLocked(ip, now)) < c2FailedRatePerMinute
}

func (r *c2RateLimiter) recordFailure(ip string, now time.Time) int {
	if ip == "" {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	kept := r.pruneLocked(ip, now)
	kept = append(kept, now)
	r.events[ip] = kept
	return len(kept)
}

// allowLog throttles repeated failed-handshake log lines to one per throttle
// window per IP.
func (r *c2RateLimiter) allowLog(ip string, now time.Time, throttle time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	last, ok := r.lastLog[ip]
	if ok && now.Sub(last) < throttle {
		return false
	}
	r.lastLog[ip] = now
	return true
}

// C2SandboxConfig exposes the effective sandbox config used for C2 startup.
func (m *c2Manager) sandboxCfg() sandbox.Config {
	if m.sandboxConfig != nil {
		return m.sandboxConfig()
	}
	return sandbox.ConfigFromEnv()
}

// ensureC2RuntimeRoot validates and tightens one runtime root directory. It
// refuses symlinks, non-directories, and roots owned by another UID (for
// example a pre-created /tmp path).
func ensureC2RuntimeRoot(path string) error {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) {
		return fmt.Errorf("c2 runtime root must be an absolute path")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("c2 runtime root %s is not a real directory", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Getuid() {
			return fmt.Errorf("c2 runtime root %s is owned by uid %d, not %d", path, st.Uid, os.Getuid())
		}
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// c2RuntimeRoot resolves the configured/default runtime root. Preference order:
// ARTIFEX_C2_RUN_DIR, /run/artifex-c2, /tmp/artifex-c2-<uid>.
func c2RuntimeRoot() (string, error) {
	if env := strings.TrimSpace(os.Getenv("ARTIFEX_C2_RUN_DIR")); env != "" {
		if err := ensureC2RuntimeRoot(env); err != nil {
			return "", err
		}
		return env, nil
	}
	if err := ensureC2RuntimeRoot("/run/artifex-c2"); err == nil {
		return "/run/artifex-c2", nil
	}
	fallback := filepath.Join("/tmp", fmt.Sprintf("artifex-c2-%d", os.Getuid()))
	if err := ensureC2RuntimeRoot(fallback); err != nil {
		return "", err
	}
	return fallback, nil
}

// c2CleanupStaleRuntimeDirs removes leftover per-start directories under the
// runtime root. Called at server startup before any listener can be active.
func c2CleanupStaleRuntimeDirs() int {
	root, err := c2RuntimeRoot()
	if err != nil {
		return 0
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0
	}
	removed := 0
	for _, ent := range entries {
		if !strings.HasPrefix(ent.Name(), "run-") || ent.Type()&os.ModeSymlink != 0 || !ent.IsDir() {
			continue
		}
		if os.RemoveAll(filepath.Join(root, ent.Name())) == nil {
			removed++
		}
	}
	return removed
}

// c2PrepareRuntimeDir creates a fresh per-start 0700 runtime directory with a
// 0600 secret file beneath the validated runtime root.
func c2PrepareRuntimeDir() (dir, secretPath, sockPath string, err error) {
	root, err := c2RuntimeRoot()
	if err != nil {
		return "", "", "", err
	}
	dir, err = os.MkdirTemp(root, "run-")
	if err != nil {
		return "", "", "", err
	}
	if err := ensureC2RuntimeRoot(dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", "", err
	}
	secretPath = filepath.Join(dir, "secret")
	sockPath = filepath.Join(dir, "control.sock")
	return dir, secretPath, sockPath, nil
}

func c2WriteSecretFile(path, secret string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteString(secret + "\n"); err != nil {
		return err
	}
	return f.Chmod(0o600)
}
