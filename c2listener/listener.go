// Package c2listener implements the thin sandboxed raw-TCP C2 listener process.
//
// The listener has no database or master-key access: it accepts target TCP
// connections, reads the first token line (bounded 512 bytes, 5s deadline),
// hashes it immediately, asks the ARTIFEX control plane over the framed control
// socket whether the hash is valid, and then forwards raw bytes in both
// directions. Authentication state, session ids, transcripts and audit logging
// all live in the control plane.
package c2listener

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sebastianmkk/artifex/c2proto"
)

const (
	// MaxTokenLine is the maximum token line length in bytes before the newline.
	MaxTokenLine = 512
	// SessionSendBufferCap bounds per-session queued bytes awaiting control
	// writes; once full, the listener stops reading the target socket and lets
	// TCP backpressure reach the target.
	SessionSendBufferCap = 1 << 20
	// readChunk is the target read size per data frame.
	readChunk = 32 * 1024
)

var (
	// HandshakeDeadline is the fixed deadline for the target token line (5s).
	HandshakeDeadline = 5 * time.Second
	// authReplyTimeout bounds how long a handshake waits for accepted/reject.
	authReplyTimeout = 10 * time.Second
)

// Config configures one listener instance.
type Config struct {
	// ControlNetwork is "unix" (default) or "tcp" (documented fallback).
	ControlNetwork string
	// ControlAddr is the control socket path or host:port.
	ControlAddr string
	// Secret is the per-start control secret. SecretFile takes precedence when set.
	Secret string
	// SecretFile points to the mounted per-start secret file.
	SecretFile string
	// ListenAddr is the raw TCP listen address (always 0.0.0.0:<internal port>).
	ListenAddr string
	// HandshakeTimeout bounds the target token line; zero uses HandshakeDeadline.
	HandshakeTimeout time.Duration
	// AuthReplyTimeout bounds the control-plane auth reply wait; zero uses
	// authReplyTimeout.
	AuthReplyTimeout time.Duration
	// OnAddress is called once the raw TCP listener is bound (tests/discovery).
	OnAddress func(net.Addr)
	// Logf receives local startup diagnostics only (podman logs). Never tokens.
	Logf func(format string, args ...any)
}

type writeReq struct {
	frame   c2proto.Frame
	release func()
}

type pendingAuth struct {
	ch chan c2proto.AuthResponse
}

type session struct {
	id   uint64
	conn net.Conn
	br   *bufio.Reader

	// Control-plane writes are queued to a per-session writer goroutine so a
	// target that is not reading can never stall the control read loop.
	outQ     chan []byte
	done     chan struct{}
	doneOnce sync.Once

	bufMu   sync.Mutex
	bufCond *sync.Cond
	pending int64
	closed  bool
}

func newSession(id uint64, conn net.Conn, br *bufio.Reader) *session {
	s := &session{id: id, conn: conn, br: br, outQ: make(chan []byte, 64), done: make(chan struct{})}
	s.bufCond = sync.NewCond(&s.bufMu)
	return s
}

func (s *session) enqueue(data []byte) bool {
	select {
	case <-s.done:
		return false
	default:
	}
	select {
	case s.outQ <- data:
		return true
	default:
		// The target stopped draining its socket and the queue is full. Close
		// this connection so the reader reports it closed instead of blocking
		// control frames for other sessions.
		_ = s.conn.Close()
		return false
	}
}

func (s *session) writePump() {
	for {
		select {
		case <-s.done:
			return
		case data := <-s.outQ:
			if err := s.write(data); err != nil {
				_ = s.conn.Close()
				return
			}
		}
	}
}

// acquire reserves up to SessionSendBufferCap bytes for queued frames and
// blocks once the budget is exhausted (TCP backpressure to the target).
func (s *session) acquire(n int64) bool {
	if n <= 0 {
		return true
	}
	s.bufMu.Lock()
	defer s.bufMu.Unlock()
	for !s.closed && s.pending+n > SessionSendBufferCap {
		s.bufCond.Wait()
	}
	if s.closed {
		return false
	}
	s.pending += n
	return true
}

func (s *session) release(n int64) {
	if n <= 0 {
		return
	}
	s.bufMu.Lock()
	s.pending -= n
	if s.pending < 0 {
		s.pending = 0
	}
	s.bufCond.Broadcast()
	s.bufMu.Unlock()
}

func (s *session) markClosed() {
	s.doneOnce.Do(func() { close(s.done) })
	s.bufMu.Lock()
	s.closed = true
	s.bufCond.Broadcast()
	s.bufMu.Unlock()
}

func (s *session) write(data []byte) error {
	_ = s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	for len(data) > 0 {
		n, err := s.conn.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	_ = s.conn.SetWriteDeadline(time.Time{})
	return nil
}

type client struct {
	cfg               Config
	ctrl              net.Conn
	ln                net.Listener
	writeCh           chan writeReq
	pongCh            chan struct{}
	done              chan struct{}
	handshakeDeadline time.Duration
	authReplyTimeout  time.Duration
	stopOnce          sync.Once
	stopMu            sync.Mutex
	stopErr           error

	sessMu   sync.Mutex
	sessions map[uint64]*session
	// earlyWrites buffers control writes that race ahead of the listener
	// registering a just-accepted session (the control plane can attach a
	// browser terminal as soon as it replies accepted).
	earlyWrites map[uint64][][]byte
	earlyBytes  map[uint64]int
	// earlyClosed tombstones a session that was closed before handleConn
	// registered it, plus bounded ordering for cleanup.
	earlyClosed      map[uint64]struct{}
	earlyClosedOrder []uint64

	connsMu sync.Mutex
	conns   map[net.Conn]struct{}
	connWG  sync.WaitGroup

	pendMu  sync.Mutex
	pending map[uint64]*pendingAuth
	connSeq atomic.Uint64
}

func (c *client) logf(format string, args ...any) {
	if c.cfg.Logf != nil {
		c.cfg.Logf(format, args...)
	}
}

// Run starts the listener and blocks until ctx is cancelled or the control
// connection is lost. It returns an error on control loss.
func Run(ctx context.Context, cfg Config) error {
	if cfg.ControlNetwork == "" {
		cfg.ControlNetwork = "unix"
	}
	secret, err := loadSecret(cfg)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = "0.0.0.0:19001"
	}
	ctrl, err := dialControl(ctx, cfg)
	if err != nil {
		return fmt.Errorf("control dial: %w", err)
	}
	if err := controlAuth(ctrl, secret); err != nil {
		_ = ctrl.Close()
		return err
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		_ = ctrl.Close()
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}
	hsDeadline := cfg.HandshakeTimeout
	if hsDeadline <= 0 {
		hsDeadline = HandshakeDeadline
	}
	replyTimeout := cfg.AuthReplyTimeout
	if replyTimeout <= 0 {
		replyTimeout = authReplyTimeout
	}
	c := &client{
		cfg:               cfg,
		ctrl:              ctrl,
		ln:                ln,
		writeCh:           make(chan writeReq, 512),
		pongCh:            make(chan struct{}, 1),
		done:              make(chan struct{}),
		handshakeDeadline: hsDeadline,
		authReplyTimeout:  replyTimeout,
		sessions:          map[uint64]*session{},
		earlyWrites:       map[uint64][][]byte{},
		earlyBytes:        map[uint64]int{},
		earlyClosed:       map[uint64]struct{}{},
		conns:             map[net.Conn]struct{}{},
		pending:           map[uint64]*pendingAuth{},
	}
	if cfg.OnAddress != nil {
		cfg.OnAddress(ln.Addr())
	}
	c.logf("c2 listener ready on %s", ln.Addr().String())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); c.writeLoop() }()
	go func() { defer wg.Done(); c.readLoop() }()
	go func() {
		select {
		case <-ctx.Done():
			c.stop(nil)
		case <-c.done:
		}
	}()
	// Startup event is sent after the control secret was accepted.
	c.send(c2proto.Frame{Type: c2proto.TypeEvent, Payload: mustEvent("info", "c2 listener ready")}, nil)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				select {
				case <-c.done:
					c.connWG.Wait()
					wg.Wait()
					return c.err()
				case <-time.After(50 * time.Millisecond):
					continue
				}
			}
			select {
			case <-c.done:
				c.connWG.Wait()
				wg.Wait()
				return c.err()
			default:
			}
			c.stop(err)
			c.connWG.Wait()
			wg.Wait()
			return err
		}
		c.connsMu.Lock()
		c.conns[conn] = struct{}{}
		c.connsMu.Unlock()
		c.connWG.Add(1)
		go func(conn net.Conn) {
			defer c.connWG.Done()
			defer func() {
				c.connsMu.Lock()
				delete(c.conns, conn)
				c.connsMu.Unlock()
			}()
			c.handleConn(conn)
		}(conn)
	}
}

func (c *client) err() error {
	c.stopMu.Lock()
	defer c.stopMu.Unlock()
	return c.stopErr
}

func (c *client) stop(cause error) {
	c.stopOnce.Do(func() {
		c.stopMu.Lock()
		c.stopErr = cause
		c.stopMu.Unlock()
		close(c.done)
		_ = c.ln.Close()
		_ = c.ctrl.Close()
		c.connsMu.Lock()
		conns := make([]net.Conn, 0, len(c.conns))
		for conn := range c.conns {
			conns = append(conns, conn)
		}
		c.connsMu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		c.sessMu.Lock()
		sessions := make([]*session, 0, len(c.sessions))
		for _, s := range c.sessions {
			sessions = append(sessions, s)
		}
		c.sessions = map[uint64]*session{}
		c.earlyWrites = map[uint64][][]byte{}
		c.earlyBytes = map[uint64]int{}
		c.earlyClosed = map[uint64]struct{}{}
		c.earlyClosedOrder = nil
		c.sessMu.Unlock()
		for _, s := range sessions {
			s.markClosed()
			_ = s.conn.Close()
		}
		c.pendMu.Lock()
		for id, entry := range c.pending {
			select {
			case entry.ch <- c2proto.AuthResponse{ConnID: id, Reason: "control_lost"}:
			default:
			}
			delete(c.pending, id)
		}
		c.pendMu.Unlock()
	})
}

func (c *client) send(f c2proto.Frame, release func()) bool {
	select {
	case c.writeCh <- writeReq{frame: f, release: release}:
		return true
	case <-c.done:
		if release != nil {
			release()
		}
		return false
	}
}

func (c *client) writeFrame(f c2proto.Frame) error {
	_ = c.ctrl.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := c2proto.WriteFrame(c.ctrl, f)
	_ = c.ctrl.SetWriteDeadline(time.Time{})
	return err
}

func (c *client) queuePong() {
	select {
	case c.pongCh <- struct{}{}:
	default:
	}
}

func (c *client) writeLoop() {
	writePong := func() bool {
		if err := c.writeFrame(c2proto.Frame{Type: c2proto.TypePong}); err != nil {
			c.stop(fmt.Errorf("control write: %w", err))
			return false
		}
		return true
	}
	for {
		// Prioritize heartbeat replies ahead of queued data frames.
		select {
		case <-c.done:
			return
		case <-c.pongCh:
			if !writePong() {
				return
			}
			continue
		default:
		}
		select {
		case <-c.done:
			return
		case <-c.pongCh:
			if !writePong() {
				return
			}
		case req := <-c.writeCh:
			err := c.writeFrame(req.frame)
			if req.release != nil {
				req.release()
			}
			if err != nil {
				c.stop(fmt.Errorf("control write: %w", err))
				return
			}
		}
	}
}

func (c *client) readLoop() {
	for {
		f, err := c2proto.ReadFrame(c.ctrl)
		if err != nil {
			c.stop(fmt.Errorf("control read: %w", err))
			return
		}
		switch f.Type {
		case c2proto.TypeAccepted, c2proto.TypeReject:
			c.deliverAuth(f)
		case c2proto.TypeWrite:
			c.enqueueSession(f.SessionID, f.Payload)
		case c2proto.TypeInterrupt:
			c.enqueueSession(f.SessionID, []byte{0x03})
		case c2proto.TypeClose:
			c.closeFromControl(f.SessionID)
		case c2proto.TypePing:
			c.queuePong()
		case c2proto.TypeControlError:
			c.stop(fmt.Errorf("control error: %s", string(f.Payload)))
			return
		}
	}
}

func (c *client) enqueueSession(id uint64, data []byte) {
	c.sessMu.Lock()
	if _, closed := c.earlyClosed[id]; closed {
		c.sessMu.Unlock()
		return
	}
	s := c.sessions[id]
	if s == nil {
		if len(c.earlyWrites) < 256 && len(c.earlyWrites[id]) < 16 && c.earlyBytes[id]+len(data) <= 1<<20 {
			c.earlyWrites[id] = append(c.earlyWrites[id], append([]byte(nil), data...))
			c.earlyBytes[id] += len(data)
		}
		c.sessMu.Unlock()
		return
	}
	c.sessMu.Unlock()
	s.enqueue(data)
}

// recordEarlyClosedLocked records a tombstone for a session id closed before
// its connection handler registered the session. m.st must be held.
func (c *client) recordEarlyClosedLocked(id uint64) {
	if _, ok := c.earlyClosed[id]; ok {
		return
	}
	if len(c.earlyClosed) >= 512 && len(c.earlyClosedOrder) > 0 {
		old := c.earlyClosedOrder[0]
		c.earlyClosedOrder = c.earlyClosedOrder[1:]
		delete(c.earlyClosed, old)
	}
	c.earlyClosed[id] = struct{}{}
	c.earlyClosedOrder = append(c.earlyClosedOrder, id)
}

func (c *client) closeFromControl(id uint64) {
	c.sessMu.Lock()
	s := c.sessions[id]
	delete(c.sessions, id)
	delete(c.earlyWrites, id)
	delete(c.earlyBytes, id)
	if s == nil {
		c.recordEarlyClosedLocked(id)
	}
	c.sessMu.Unlock()
	if s != nil {
		s.markClosed()
		_ = s.conn.Close()
	}
}

func (c *client) removeIfPresent(s *session) bool {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	if cur, ok := c.sessions[s.id]; ok && cur == s {
		delete(c.sessions, s.id)
		delete(c.earlyWrites, s.id)
		delete(c.earlyBytes, s.id)
		s.markClosed()
		return true
	}
	return false
}

func (c *client) deliverAuth(f c2proto.Frame) {
	var resp c2proto.AuthResponse
	if err := c2proto.UnmarshalPayload(f.Payload, &resp); err != nil {
		return
	}
	c.pendMu.Lock()
	entry := c.pending[resp.ConnID]
	if entry != nil {
		delete(c.pending, resp.ConnID)
		select {
		case entry.ch <- resp:
		default:
		}
		c.pendMu.Unlock()
		return
	}
	c.pendMu.Unlock()
	// A late Accepted reply whose handshake already timed out: tell the
	// control plane to close the orphaned session it created.
	if resp.Reason == "" && resp.SessionID != 0 {
		c.send(c2proto.Frame{Type: c2proto.TypeClosed, SessionID: resp.SessionID, Payload: []byte("remote_eof")}, nil)
	}
}

func (c *client) handleConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReaderSize(conn, 1024)
	line, reason := readTokenLine(conn, br, c.handshakeDeadline)
	connID := c.connSeq.Add(1)
	req := c2proto.AuthRequest{ConnID: connID, PeerAddr: conn.RemoteAddr().String(), Reason: reason}
	if reason == "" {
		sum := sha256.Sum256([]byte(line))
		req.TokenHash = hex.EncodeToString(sum[:])
	}
	payload, err := c2proto.MarshalPayload(req, 8*1024)
	if err != nil {
		return
	}
	entry := &pendingAuth{ch: make(chan c2proto.AuthResponse, 1)}
	c.pendMu.Lock()
	c.pending[connID] = entry
	c.pendMu.Unlock()
	defer func() {
		c.pendMu.Lock()
		if cur, ok := c.pending[connID]; ok && cur == entry {
			delete(c.pending, connID)
		}
		c.pendMu.Unlock()
	}()
	if !c.send(c2proto.Frame{Type: c2proto.TypeAuth, Payload: payload}, nil) {
		return
	}
	var resp c2proto.AuthResponse
	select {
	case resp = <-entry.ch:
	case <-time.After(c.authReplyTimeout):
		// Agreement under pendMu: if the entry was still pending we delete it,
		// so a later Accepted reply sends TypeClosed itself. If deliverAuth
		// already removed it, the reply is in entry.ch and we close the
		// accepted session here.
		c.pendMu.Lock()
		_, stillPending := c.pending[connID]
		if stillPending {
			delete(c.pending, connID)
		}
		c.pendMu.Unlock()
		if !stillPending {
			select {
			case late := <-entry.ch:
				if late.Reason == "" && late.SessionID != 0 {
					c.send(c2proto.Frame{Type: c2proto.TypeClosed, SessionID: late.SessionID, Payload: []byte("remote_eof")}, nil)
				}
			default:
			}
		}
		return
	case <-c.done:
		return
	}
	if resp.Reason != "" || resp.SessionID == 0 {
		return
	}
	s := newSession(resp.SessionID, conn, br)
	c.sessMu.Lock()
	select {
	case <-c.done:
		c.sessMu.Unlock()
		return
	default:
	}
	if _, closed := c.earlyClosed[s.id]; closed {
		delete(c.earlyWrites, s.id)
		delete(c.earlyBytes, s.id)
		c.sessMu.Unlock()
		return
	}
	if _, exists := c.sessions[s.id]; exists {
		c.sessMu.Unlock()
		return
	}
	c.sessions[s.id] = s
	// Move any early queued writes into the session while still holding
	// sessMu so later control writes cannot overtake them.
	early := c.earlyWrites[s.id]
	delete(c.earlyWrites, s.id)
	delete(c.earlyBytes, s.id)
	for _, data := range early {
		select {
		case s.outQ <- data:
		default:
			_ = s.conn.Close()
		}
	}
	c.sessMu.Unlock()
	go s.writePump()

	// Raw stream pump: the token line is consumed; any bytes already buffered
	// after the newline stay in br and are forwarded first.
	buf := make([]byte, readChunk)
	for {
		n, err := br.Read(buf)
		if n > 0 {
			if !s.acquire(int64(n)) {
				break
			}
			payload, perr := c2proto.EncodeDataPayload(c2proto.DirectionOutput, buf[:n])
			if perr != nil {
				s.release(int64(n))
				break
			}
			if !c.send(c2proto.Frame{Type: c2proto.TypeData, SessionID: s.id, Payload: payload}, func() { s.release(int64(n)) }) {
				break
			}
		}
		if err != nil {
			break
		}
	}
	if c.removeIfPresent(s) {
		_ = s.conn.SetWriteDeadline(time.Time{})
		_ = s.conn.Close()
		c.send(c2proto.Frame{Type: c2proto.TypeClosed, SessionID: s.id, Payload: []byte("remote_eof")}, nil)
	}
}

// readTokenLine reads the first line (max MaxTokenLine bytes before the line
// ending, with an optional trailing \r accepted at that boundary) under the
// fixed handshake deadline. It returns the token line without the optional
// trailing \r or the reason the handshake failed.
func readTokenLine(conn net.Conn, br *bufio.Reader, deadline time.Duration) (string, string) {
	if deadline <= 0 {
		deadline = HandshakeDeadline
	}
	_ = conn.SetReadDeadline(time.Now().Add(deadline))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	line := make([]byte, 0, 64)
	for {
		b, err := br.ReadByte()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return "", "timeout"
			}
			return "", "malformed"
		}
		if b == '\n' {
			break
		}
		line = append(line, b)
		// Allow one extra byte for an optional trailing \r at the boundary.
		if len(line) > MaxTokenLine+1 {
			return "", "oversized"
		}
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	if len(line) > MaxTokenLine {
		return "", "oversized"
	}
	if len(line) == 0 {
		return "", "empty"
	}
	return string(line), ""
}

func loadSecret(cfg Config) (string, error) {
	var secret string
	if strings.TrimSpace(cfg.SecretFile) != "" {
		raw, err := os.ReadFile(cfg.SecretFile)
		if err != nil {
			return "", fmt.Errorf("read control secret: %w", err)
		}
		secret = strings.TrimSpace(string(raw))
	} else {
		secret = strings.TrimSpace(cfg.Secret)
	}
	if secret == "" || len(secret) > 4096 {
		return "", errors.New("c2 listener: control secret is missing or invalid")
	}
	return secret, nil
}

func dialControl(ctx context.Context, cfg Config) (net.Conn, error) {
	deadline := time.Now().Add(15 * time.Second)
	var last error
	for {
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(ctx, cfg.ControlNetwork, cfg.ControlAddr)
		if err == nil {
			return conn, nil
		}
		last = err
		if time.Now().After(deadline) || ctx.Err() != nil {
			if last == nil {
				last = ctx.Err()
			}
			return nil, last
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func controlAuth(ctrl net.Conn, secret string) error {
	if len(secret) > 4096 {
		return errors.New("control secret too large")
	}
	_ = ctrl.SetDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = ctrl.SetDeadline(time.Time{}) }()
	if err := c2proto.WriteFrame(ctrl, c2proto.Frame{Type: c2proto.TypeControlAuth, Payload: []byte(secret)}); err != nil {
		return fmt.Errorf("control auth write: %w", err)
	}
	f, err := c2proto.ReadFrame(ctrl)
	if err != nil {
		return fmt.Errorf("control auth reply: %w", err)
	}
	if f.Type == c2proto.TypeControlError {
		return fmt.Errorf("control rejected secret: %s", strings.TrimSpace(string(f.Payload)))
	}
	if f.Type != c2proto.TypeControlOK {
		return fmt.Errorf("control auth: unexpected frame type %d", f.Type)
	}
	return nil
}

func mustEvent(level, msg string) []byte {
	b, _ := c2proto.MarshalPayload(c2proto.EventMessage{Level: level, Message: msg}, 1024)
	return b
}
