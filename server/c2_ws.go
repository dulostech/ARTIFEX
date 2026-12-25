package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// c2Subscriber is one attached browser terminal WebSocket. Messages are JSON
// text frames: output, display-only terminal_input (agent writes), status.
type c2Subscriber struct {
	id     uint64
	conn   *websocket.Conn
	out    chan []byte
	done   chan struct{}
	mu     sync.Mutex
	closed bool
	once   sync.Once
}

func newC2Subscriber(id uint64, conn *websocket.Conn) *c2Subscriber {
	return &c2Subscriber{id: id, conn: conn, out: make(chan []byte, 128), done: make(chan struct{})}
}

func (sub *c2Subscriber) markClosedLocked() {
	sub.closed = true
	sub.once.Do(func() { close(sub.done) })
}

func (sub *c2Subscriber) send(msg []byte) bool {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if sub.closed {
		return false
	}
	select {
	case sub.out <- msg:
		return true
	default:
		sub.markClosedLocked()
		return false
	}
}

// finish enqueues a final status message and closes the subscriber after it.
func (sub *c2Subscriber) finish(msg []byte) {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if sub.closed {
		return
	}
	if msg != nil {
		select {
		case sub.out <- msg:
		default:
		}
	}
	sub.markClosedLocked()
}

func (sub *c2Subscriber) close() {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if !sub.closed {
		sub.markClosedLocked()
	}
}

func (sub *c2Subscriber) writePump() {
	defer sub.conn.Close()
	for {
		select {
		case msg := <-sub.out:
			_ = sub.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
			if err := sub.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				sub.close()
				return
			}
		case <-sub.done:
			for {
				select {
				case msg := <-sub.out:
					_ = sub.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
					_ = sub.conn.WriteMessage(websocket.TextMessage, msg)
				default:
					_ = sub.conn.WriteMessage(websocket.CloseMessage,
						websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
					return
				}
			}
		}
	}
}

func wsOriginOK(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func decodeC2Base64(s string) ([]byte, error) {
	if out, err := base64.StdEncoding.DecodeString(s); err == nil {
		return out, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func (s *Server) c2TerminalWS(w http.ResponseWriter, r *http.Request) {
	m := s.ensureC2()
	if m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	if !m.requireEnabled(w) {
		return
	}
	if !wsOriginOK(r) {
		writeC2FieldError(w, http.StatusForbidden, "origin", "cross-origin WebSocket rejected")
		return
	}
	id, ok := c2PathInt(r, "id")
	if !ok || id <= 0 {
		writeC2FieldError(w, http.StatusBadRequest, "id", "invalid session id")
		return
	}
	row, err := m.pg.GetC2Session(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if row == nil {
		writeC2FieldError(w, http.StatusNotFound, "session", "session not found")
		return
	}
	live := m.getLiveSession(id)
	if live == nil {
		writeC2FieldError(w, http.StatusConflict, "session", "session is not live")
		return
	}
	live.mu.Lock()
	alreadyClosed := live.closed
	live.mu.Unlock()
	if alreadyClosed {
		writeC2FieldError(w, http.StatusConflict, "session", "session is not live")
		return
	}
	upgrader := websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 4096,
		CheckOrigin:     func(r *http.Request) bool { return wsOriginOK(r) },
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	sub := newC2Subscriber(m.nextSubID.Add(1), conn)

	// Attach and replay the bounded scrollback under the session lock so no
	// live output can interleave before the replay completes.
	live.mu.Lock()
	if live.closed {
		reason := live.closeReason
		live.mu.Unlock()
		if msg, err := json.Marshal(map[string]any{"type": "status", "status": "closed", "close_reason": reason}); err == nil {
			sub.finish(msg)
		} else {
			sub.close()
		}
		go sub.writePump()
		return
	}
	live.subs[sub] = struct{}{}
	if ready, err := json.Marshal(map[string]any{
		"type": "ready", "session_id": live.id, "task_id": live.taskID, "status": "active",
	}); err == nil {
		sub.send(ready)
	}
	replay := live.scrollback.Bytes()
	for off := 0; off < len(replay); off += c2WSOutputChunk {
		end := off + c2WSOutputChunk
		if end > len(replay) {
			end = len(replay)
		}
		if ev, err := json.Marshal(map[string]any{
			"type": "output",
			"data": base64.StdEncoding.EncodeToString(replay[off:end]),
		}); err == nil {
			sub.send(ev)
		}
	}
	live.mu.Unlock()
	go sub.writePump()

	conn.SetReadLimit(c2MaxWSFrame)
	sendError := func(msg string) {
		if ev, err := json.Marshal(map[string]any{"type": "error", "error": msg}); err == nil {
			sub.send(ev)
		}
	}
	readClosed := false
	for !readClosed {
		mt, data, err := conn.ReadMessage()
		if err != nil {
			break
		}
		switch mt {
		case websocket.TextMessage:
			var msg struct {
				Type string `json:"type"`
				Data string `json:"data"`
			}
			if json.Unmarshal(data, &msg) != nil {
				continue
			}
			switch msg.Type {
			case "input":
				raw, derr := decodeC2Base64(msg.Data)
				if derr != nil {
					sendError("invalid base64 input")
					continue
				}
				if len(raw) > c2MaxWSFrame {
					sendError("input exceeds 64 KiB")
					continue
				}
				if werr := m.writeSessionInput(live, raw, "browser"); werr != nil {
					if errors.Is(werr, errC2SessionClosed) {
						readClosed = true
						continue
					}
					sendError(werr.Error())
				}
			case "ping":
				if ev, err := json.Marshal(map[string]any{"type": "pong"}); err == nil {
					sub.send(ev)
				}
			}
		case websocket.BinaryMessage:
			if len(data) > c2MaxWSFrame {
				sendError("input exceeds 64 KiB")
				continue
			}
			if werr := m.writeSessionInput(live, data, "browser"); werr != nil {
				if errors.Is(werr, errC2SessionClosed) {
					readClosed = true
					continue
				}
				sendError(werr.Error())
			}
		}
	}
	live.mu.Lock()
	delete(live.subs, sub)
	live.mu.Unlock()
	sub.close()
	_ = conn.Close()
}

func c2PathInt(r *http.Request, name string) (int64, bool) {
	raw := strings.TrimSpace(r.PathValue(name))
	if raw == "" {
		return 0, false
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	return id, err == nil
}
