package c2listener

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastianmkk/artifex/c2proto"
)

type fakeCtrl struct {
	t       *testing.T
	ln      net.Listener
	secret  string
	connMu  sync.Mutex
	conn    net.Conn
	writeMu sync.Mutex
	authCh  chan c2proto.AuthRequest
	dataCh  chan c2proto.Frame
	closeCh chan c2proto.Frame
	eventCh chan c2proto.EventMessage
	pongCh  chan struct{}
	lostCh  chan error
}

func startFakeCtrl(t *testing.T, network, addr, secret string) *fakeCtrl {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("fake control listen: %v", err)
	}
	fc := &fakeCtrl{
		t: t, ln: ln, secret: secret,
		authCh:  make(chan c2proto.AuthRequest, 16),
		dataCh:  make(chan c2proto.Frame, 64),
		closeCh: make(chan c2proto.Frame, 16),
		eventCh: make(chan c2proto.EventMessage, 16),
		pongCh:  make(chan struct{}, 16),
		lostCh:  make(chan error, 1),
	}
	go fc.serve()
	return fc
}

func (fc *fakeCtrl) serve() {
	conn, err := fc.ln.Accept()
	if err != nil {
		fc.lostCh <- err
		return
	}
	fc.connMu.Lock()
	fc.conn = conn
	fc.connMu.Unlock()
	f, err := c2proto.ReadFrame(conn)
	if err != nil || f.Type != c2proto.TypeControlAuth {
		fc.lostCh <- errors.New("missing control auth")
		_ = conn.Close()
		return
	}
	if string(f.Payload) != fc.secret {
		payload, _ := c2proto.MarshalPayload(map[string]string{"error": "bad secret"}, 256)
		_ = c2proto.WriteFrame(conn, c2proto.Frame{Type: c2proto.TypeControlError, Payload: payload})
		_ = conn.Close()
		fc.lostCh <- errors.New("wrong secret")
		return
	}
	fc.writeRaw(c2proto.Frame{Type: c2proto.TypeControlOK})
	fc.writeRaw(c2proto.Frame{Type: c2proto.TypePing})
	for {
		fr, err := c2proto.ReadFrame(conn)
		if err != nil {
			fc.lostCh <- err
			_ = conn.Close()
			return
		}
		switch fr.Type {
		case c2proto.TypePong:
			fc.pongCh <- struct{}{}
		case c2proto.TypeAuth:
			var req c2proto.AuthRequest
			if err := c2proto.UnmarshalPayload(fr.Payload, &req); err != nil {
				fc.t.Errorf("bad auth payload: %v", err)
				continue
			}
			fc.authCh <- req
		case c2proto.TypeData:
			fc.dataCh <- fr
		case c2proto.TypeClosed:
			fc.closeCh <- fr
		case c2proto.TypeEvent:
			var ev c2proto.EventMessage
			if err := c2proto.UnmarshalPayload(fr.Payload, &ev); err == nil {
				fc.eventCh <- ev
			}
		default:
			fc.t.Logf("unexpected frame type %d", fr.Type)
		}
	}
}

func (fc *fakeCtrl) writeRaw(f c2proto.Frame) {
	fc.writeMu.Lock()
	defer fc.writeMu.Unlock()
	fc.connMu.Lock()
	conn := fc.conn
	fc.connMu.Unlock()
	if conn == nil {
		return
	}
	if err := c2proto.WriteFrame(conn, f); err != nil {
		fc.t.Logf("fake control write: %v", err)
	}
}

func (fc *fakeCtrl) send(f c2proto.Frame) { fc.writeRaw(f) }

func (fc *fakeCtrl) respondAuth(connID uint64, accepted bool, sessionID uint64, reason string) {
	ft := c2proto.TypeReject
	if accepted {
		ft = c2proto.TypeAccepted
	}
	payload, _ := c2proto.MarshalPayload(c2proto.AuthResponse{ConnID: connID, SessionID: sessionID, Reason: reason}, 1024)
	fc.send(c2proto.Frame{Type: ft, SessionID: sessionID, Payload: payload})
}

func (fc *fakeCtrl) closeConn() {
	fc.connMu.Lock()
	conn := fc.conn
	fc.conn = nil
	fc.connMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (fc *fakeCtrl) cleanup() {
	fc.closeConn()
	_ = fc.ln.Close()
}

func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "c2t")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "c.sock")
}

func waitFrame[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		var zero T
		t.Fatalf("timeout waiting for %s", what)
		return zero
	}
}

func startTestListener(t *testing.T, fc *fakeCtrl, network, addr, secret string) (string, chan error, *[]string) {
	t.Helper()
	return startTestListenerWithTimeout(t, fc, network, addr, secret, 0)
}

func startTestListenerWithTimeout(t *testing.T, fc *fakeCtrl, network, addr, secret string, handshakeTimeout time.Duration) (string, chan error, *[]string) {
	t.Helper()
	var logs []string
	var logMu sync.Mutex
	addrCh := make(chan string, 1)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		err := Run(ctx, Config{
			ControlNetwork:   network,
			ControlAddr:      addr,
			Secret:           secret,
			ListenAddr:       "127.0.0.1:0",
			HandshakeTimeout: handshakeTimeout,
			OnAddress:        func(a net.Addr) { addrCh <- a.String() },
			Logf: func(format string, args ...any) {
				logMu.Lock()
				logs = append(logs, strings.TrimSpace(strings.ReplaceAll(format, "%", "%%")))
				logMu.Unlock()
			},
		})
		done <- err
	}()
	t.Cleanup(cancel)
	waitFrame(t, fc.pongCh, "pong")
	select {
	case a := <-addrCh:
		return a, done, &logs
	case err := <-done:
		t.Fatalf("listener exited early: %v", err)
		return "", nil, nil
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for listener address")
		return "", nil, nil
	}
}

func TestListenerRawHandshakeTrailingBytesAndFullDuplex(t *testing.T) {
	sock := shortSocketPath(t)
	const secret = "per-start-secret-abc"
	fc := startFakeCtrl(t, "unix", sock, secret)
	defer fc.cleanup()

	addr, done, _ := startTestListener(t, fc, "unix", sock, secret)
	ev := waitFrame(t, fc.eventCh, "listener ready event")
	if ev.Message != "c2 listener ready" {
		t.Fatalf("unexpected event: %+v", ev)
	}

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	defer conn.Close()

	// Token line and trailing bytes arrive together; the trailing bytes must be
	// forwarded after acceptance with no bytes injected into the stream.
	trailing := []byte("trailing\x00bytes\n")
	if _, err := conn.Write(append([]byte("token-abc\r\n"), trailing...)); err != nil {
		t.Fatal(err)
	}
	req := waitFrame(t, fc.authCh, "auth request")
	sum := sha256.Sum256([]byte("token-abc"))
	if req.TokenHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("token hash = %q", req.TokenHash)
	}
	if req.Reason != "" || req.ConnID == 0 || req.PeerAddr == "" {
		t.Fatalf("unexpected auth request: %+v", req)
	}
	fc.respondAuth(req.ConnID, true, 7, "")

	data := waitFrame(t, fc.dataCh, "trailing data frame")
	if data.SessionID != 7 || data.Type != c2proto.TypeData {
		t.Fatalf("unexpected data frame: %+v", data)
	}
	dir, payload, _ := c2proto.DecodeDataPayload(data.Payload)
	if dir != c2proto.DirectionOutput || !bytes.Equal(payload, trailing) {
		t.Fatalf("trailing payload dir=%q payload=%q", dir, payload)
	}

	// Control -> target write.
	fc.send(c2proto.Frame{Type: c2proto.TypeWrite, SessionID: 7, Payload: []byte("echo-data\n")})
	if err := readExact(conn, []byte("echo-data\n")); err != nil {
		t.Fatalf("target read write: %v", err)
	}
	// Interrupt sends 0x03.
	fc.send(c2proto.Frame{Type: c2proto.TypeInterrupt, SessionID: 7})
	if err := readExact(conn, []byte{0x03}); err != nil {
		t.Fatalf("target read interrupt: %v", err)
	}
	// Binary target output including NUL and 0xff round-trips.
	bin := []byte{0x00, 0x01, 0xff, 'a', 'b'}
	if _, err := conn.Write(bin); err != nil {
		t.Fatal(err)
	}
	data = waitFrame(t, fc.dataCh, "binary data frame")
	_, payload, _ = c2proto.DecodeDataPayload(data.Payload)
	if !bytes.Equal(payload, bin) {
		t.Fatalf("binary payload = %v", payload)
	}

	// Target EOF closes the session and reports remote_eof.
	_ = conn.Close()
	cl := waitFrame(t, fc.closeCh, "closed frame")
	if cl.SessionID != 7 || string(cl.Payload) != "remote_eof" {
		t.Fatalf("closed frame: %+v", cl)
	}

	// Control loss stops the listener.
	fc.closeConn()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "control read") {
			t.Fatalf("listener exit err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not stop after control loss")
	}
}

func readExact(conn net.Conn, want []byte) error {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("byte mismatch")
	}
	return nil
}

func TestListenerWrongSecretAndMissingSecret(t *testing.T) {
	sock := shortSocketPath(t)
	dir := filepath.Dir(sock)
	fc := startFakeCtrl(t, "unix", sock, "right-secret")
	defer fc.cleanup()
	err := Run(context.Background(), Config{
		ControlNetwork: "unix", ControlAddr: sock, Secret: "wrong-secret",
		ListenAddr: "127.0.0.1:0",
	})
	if err == nil || !strings.Contains(err.Error(), "control rejected secret") {
		t.Fatalf("wrong secret err = %v", err)
	}
	// Listener closes after rejection; restart server for missing-secret cases.
	fc.cleanup()

	err = Run(context.Background(), Config{
		Secret: "", ListenAddr: "127.0.0.1:0",
	})
	if err == nil || !strings.Contains(err.Error(), "control secret is missing") {
		t.Fatalf("missing secret err = %v", err)
	}
	err = Run(context.Background(), Config{
		SecretFile: filepath.Join(dir, "nope"), ListenAddr: "127.0.0.1:0",
	})
	if err == nil || !strings.Contains(err.Error(), "read control secret") {
		t.Fatalf("missing secret file err = %v", err)
	}
	badFile := filepath.Join(dir, "bad-secret")
	if err := os.WriteFile(badFile, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), Config{SecretFile: badFile}); err == nil || !strings.Contains(err.Error(), "missing or invalid") {
		t.Fatalf("empty secret file err = %v", err)
	}
}

func TestListenerTCPFallbackTransport(t *testing.T) {
	fc := startFakeCtrl(t, "tcp", "127.0.0.1:0", "tcp-secret")
	defer fc.cleanup()
	addr, done, _ := startTestListener(t, fc, "tcp", fc.ln.Addr().String(), "tcp-secret")
	if addr == "" {
		t.Fatal("no listener address")
	}
	fc.writeRaw(c2proto.Frame{Type: c2proto.TypePing})
	waitFrame(t, fc.pongCh, "second pong")
	// Stop by cancelling via control close.
	fc.closeConn()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not stop")
	}
}

func TestListenerRejectedHandshakeClosesWithoutBytes(t *testing.T) {
	sock := shortSocketPath(t)
	fc := startFakeCtrl(t, "unix", sock, "s")
	defer fc.cleanup()
	addr, _, _ := startTestListener(t, fc, "unix", sock, "s")

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("bad-token\nhello")); err != nil {
		t.Fatal(err)
	}
	req := waitFrame(t, fc.authCh, "auth request")
	fc.respondAuth(req.ConnID, false, 0, "invalid_token")

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if n != 0 || err == nil {
		t.Fatalf("expected EOF without injected bytes, n=%d err=%v buf=%q", n, err, buf[:n])
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection stayed open after rejection")
	}

	// Listener keeps serving subsequent connections.
	conn2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	if _, err := conn2.Write([]byte("good-token\n")); err != nil {
		t.Fatal(err)
	}
	req2 := waitFrame(t, fc.authCh, "second auth request")
	if req2.ConnID == req.ConnID {
		t.Fatalf("conn ids must differ: %d", req2.ConnID)
	}
	fc.respondAuth(req2.ConnID, true, 8, "")
	if _, err := conn2.Write([]byte("after-accept")); err != nil {
		t.Fatal(err)
	}
	data := waitFrame(t, fc.dataCh, "second session data frame")
	if data.SessionID != 8 {
		t.Fatalf("second session id = %d", data.SessionID)
	}
	_, payload, _ := c2proto.DecodeDataPayload(data.Payload)
	if string(payload) != "after-accept" {
		t.Fatalf("second session payload = %q", payload)
	}
}

func TestListenerTokenLineCases(t *testing.T) {
	if testing.Short() {
		t.Skip("handshake deadline test skipped in -short")
	}
	sock := shortSocketPath(t)
	fc := startFakeCtrl(t, "unix", sock, "s")
	defer fc.cleanup()
	addr, _, _ := startTestListenerWithTimeout(t, fc, "unix", sock, "s", 200*time.Millisecond)

	runCase := func(name, send string, wantReason string, wantHashLine string, closeConn bool) {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("%s dial: %v", name, err)
		}
		defer conn.Close()
		if send != "" {
			if _, err := conn.Write([]byte(send)); err != nil {
				t.Fatalf("%s write: %v", name, err)
			}
		}
		if closeConn {
			_ = conn.Close()
		}
		req := waitFrame(t, fc.authCh, name+" auth request")
		if req.Reason != wantReason {
			t.Fatalf("%s reason = %q want %q", name, req.Reason, wantReason)
		}
		if wantHashLine != "" {
			sum := sha256.Sum256([]byte(wantHashLine))
			if req.TokenHash != hex.EncodeToString(sum[:]) {
				t.Fatalf("%s hash mismatch", name)
			}
		} else if req.TokenHash != "" {
			t.Fatalf("%s expected empty hash, got %q", name, req.TokenHash)
		}
		fc.respondAuth(req.ConnID, false, 0, "rejected")
	}

	runCase("oversized", strings.Repeat("a", MaxTokenLine+1)+"\n", "oversized", "", false)
	runCase("empty", "\n", "empty", "", false)
	runCase("malformed", "no-newline", "malformed", "", true)
	runCase("timeout", "", "timeout", "", false)
	runCase("max-length-accepted", strings.Repeat("b", MaxTokenLine)+"\n", "", strings.Repeat("b", MaxTokenLine), false)
	runCase("max-length-crlf-accepted", strings.Repeat("c", MaxTokenLine)+"\r\n", "", strings.Repeat("c", MaxTokenLine), false)
	runCase("oversized-crlf", strings.Repeat("d", MaxTokenLine+1)+"\r\n", "oversized", "", false)
	runCase("crlf", "tok-123\r\n", "", "tok-123", false)
}

func TestSessionSendBudgetBlocksAtCap(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	s := newSession(1, client, bufio.NewReader(client))

	if !s.acquire(SessionSendBufferCap - 1) {
		t.Fatal("initial acquire failed")
	}
	if !s.acquire(1) {
		t.Fatal("exact cap acquire failed")
	}
	blocked := make(chan bool, 1)
	go func() { blocked <- s.acquire(1) }()
	select {
	case ok := <-blocked:
		t.Fatalf("acquire did not block at cap: ok=%v", ok)
	case <-time.After(100 * time.Millisecond):
	}
	s.release(1)
	select {
	case ok := <-blocked:
		if !ok {
			t.Fatal("acquire returned false after release")
		}
	case <-time.After(time.Second):
		t.Fatal("acquire did not unblock after release")
	}

	// Closing unblocks waiters with false.
	blocked2 := make(chan bool, 1)
	go func() { blocked2 <- s.acquire(1) }()
	select {
	case <-blocked2:
		t.Fatal("second acquire did not block at cap")
	case <-time.After(100 * time.Millisecond):
	}
	s.markClosed()
	select {
	case ok := <-blocked2:
		if ok {
			t.Fatal("acquire succeeded on closed session")
		}
	case <-time.After(time.Second):
		t.Fatal("acquire did not unblock after close")
	}
}

func TestListenerStatusEventAndLogsDoNotLeakToken(t *testing.T) {
	sock := shortSocketPath(t)
	fc := startFakeCtrl(t, "unix", sock, "s")
	defer fc.cleanup()
	var logs []string
	var mu sync.Mutex
	addrCh := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{
			ControlNetwork: "unix", ControlAddr: sock, Secret: "s",
			ListenAddr: "127.0.0.1:0",
			OnAddress:  func(a net.Addr) { addrCh <- a.String() },
			Logf: func(format string, args ...any) {
				mu.Lock()
				logs = append(logs, format)
				mu.Unlock()
			},
		})
	}()
	waitFrame(t, fc.pongCh, "pong")
	addr := waitFrame(t, addrCh, "address")
	token := "c2t_secret_token_must_not_appear"
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte(token + "\n")); err != nil {
		t.Fatal(err)
	}
	req := waitFrame(t, fc.authCh, "auth")
	fc.respondAuth(req.ConnID, true, 1, "")
	_ = conn.Close()
	waitFrame(t, fc.closeCh, "closed")
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	for _, l := range logs {
		if strings.Contains(l, token) {
			t.Fatalf("listener log leaked token: %q", l)
		}
	}
	if len(logs) == 0 {
		t.Fatal("expected startup log line")
	}
}

func TestControlReadLoopNotBlockedBySlowTargetWrites(t *testing.T) {
	sock := shortSocketPath(t)
	fc := startFakeCtrl(t, "unix", sock, "s")
	defer fc.cleanup()
	addr, _, _ := startTestListener(t, fc, "unix", sock, "s")

	// Target 1 never reads and has a tiny receive buffer so its socket write
	// blocks quickly.
	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	if tc, ok := c1.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(1024)
	}
	if _, err := c1.Write([]byte("tok1\n")); err != nil {
		t.Fatal(err)
	}
	req1 := waitFrame(t, fc.authCh, "auth1")
	fc.respondAuth(req1.ConnID, true, 1, "")

	// Flood session 1 with control writes while it is not draining.
	big := make([]byte, 32*1024)
	for i := 0; i < 160; i++ {
		fc.send(c2proto.Frame{Type: c2proto.TypeWrite, SessionID: 1, Payload: big})
	}
	// The control read loop must still service a second handshake promptly.
	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial target2: %v", err)
	}
	defer c2.Close()
	if _, err := c2.Write([]byte("tok2\n")); err != nil {
		t.Fatal(err)
	}
	req2 := waitFrame(t, fc.authCh, "auth2 after blocked writes")
	fc.respondAuth(req2.ConnID, true, 2, "")
	// And the second session's write must be delivered.
	if err := c2.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	fc.send(c2proto.Frame{Type: c2proto.TypeWrite, SessionID: 2, Payload: []byte("reply2")})
	buf := make([]byte, 6)
	if _, err := io.ReadFull(c2, buf); err != nil {
		t.Fatalf("read target2 reply: %v", err)
	}
	if string(buf) != "reply2" {
		t.Fatalf("target2 reply = %q", buf)
	}
	// Heartbeat processing stays responsive too.
	fc.send(c2proto.Frame{Type: c2proto.TypePing})
	waitFrame(t, fc.pongCh, "pong while target1 blocked")
	// Target 1's queue overflow closes it and the reader reports closed.
	waitFrame(t, fc.closeCh, "target1 closed frame")
}

func TestEarlyWritesPreserveOrderBeforeRegistration(t *testing.T) {
	sock := shortSocketPath(t)
	fc := startFakeCtrl(t, "unix", sock, "s")
	defer fc.cleanup()
	addr, _, _ := startTestListener(t, fc, "unix", sock, "s")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("tok-order\n")); err != nil {
		t.Fatal(err)
	}
	req := waitFrame(t, fc.authCh, "auth")
	fc.respondAuth(req.ConnID, true, 31, "")
	fc.send(c2proto.Frame{Type: c2proto.TypeWrite, SessionID: 31, Payload: []byte("first")})
	fc.send(c2proto.Frame{Type: c2proto.TypeWrite, SessionID: 31, Payload: []byte("second")})
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len("firstsecond"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read ordered early writes: %v", err)
	}
	if string(buf) != "firstsecond" {
		t.Fatalf("early writes order = %q", buf)
	}
}

func TestEarlyCloseBeforeSessionRegistrationClosesTarget(t *testing.T) {
	sock := shortSocketPath(t)
	fc := startFakeCtrl(t, "unix", sock, "s")
	defer fc.cleanup()
	addr, _, _ := startTestListener(t, fc, "unix", sock, "s")
	for i := 0; i < 20; i++ {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte(fmt.Sprintf("tok-close-%d\n", i))); err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
		req := waitFrame(t, fc.authCh, "auth")
		sid := uint64(100 + i)
		fc.respondAuth(req.ConnID, true, sid, "")
		fc.send(c2proto.Frame{Type: c2proto.TypeClose, SessionID: sid})
		_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		buf := make([]byte, 1)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if n != 0 || err == nil {
			t.Fatalf("iteration %d: target still open after early close n=%d err=%v", i, n, err)
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("iteration %d: target left open after early close (read timeout)", i)
		}
	}
}

func TestLateAcceptedAfterAuthTimeoutSendsClosed(t *testing.T) {
	sock2 := shortSocketPath(t)
	fc2 := startFakeCtrl(t, "unix", sock2, "s")
	defer fc2.cleanup()
	addr2, _, _ := startTestListenerWithAuthTimeout(t, fc2, "unix", sock2, "s", 30*time.Millisecond)
	for i := 0; i < 10; i++ {
		conn, err := net.Dial("tcp", addr2)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte(fmt.Sprintf("tok-late-%d\n", i))); err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
		req := waitFrame(t, fc2.authCh, "auth")
		// Let the listener auth reply timer expire.
		time.Sleep(60 * time.Millisecond)
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = conn.Read(make([]byte, 1))
		_ = conn.Close()
		sid := uint64(500 + i)
		fc2.respondAuth(req.ConnID, true, sid, "")
		f := waitFrame(t, fc2.closeCh, "late accepted TypeClosed")
		if f.Type != c2proto.TypeClosed || f.SessionID != sid || string(f.Payload) != "remote_eof" {
			t.Fatalf("late accepted close frame = type %d sid %d payload %q", f.Type, f.SessionID, f.Payload)
		}
	}
}

func startTestListenerWithAuthTimeout(t *testing.T, fc *fakeCtrl, network, addr, secret string, authTimeout time.Duration) (string, chan error, *[]string) {
	t.Helper()
	var logs []string
	var logMu sync.Mutex
	addrCh := make(chan string, 1)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		err := Run(ctx, Config{
			ControlNetwork:   network,
			ControlAddr:      addr,
			Secret:           secret,
			ListenAddr:       "127.0.0.1:0",
			AuthReplyTimeout: authTimeout,
			OnAddress:        func(a net.Addr) { addrCh <- a.String() },
			Logf: func(format string, args ...any) {
				logMu.Lock()
				logs = append(logs, strings.TrimSpace(strings.ReplaceAll(format, "%", "%%")))
				logMu.Unlock()
			},
		})
		done <- err
	}()
	t.Cleanup(cancel)
	waitFrame(t, fc.pongCh, "pong")
	select {
	case a := <-addrCh:
		return a, done, &logs
	case err := <-done:
		t.Fatalf("listener exited early: %v", err)
		return "", nil, nil
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for listener address")
		return "", nil, nil
	}
}
