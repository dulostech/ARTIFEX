// Package c2proto implements the bounded framed protocol spoken between the
// sandboxed C2 listener and the in-process ARTIFEX control plane.
//
// Frame wire format (big-endian):
//
//	uint32 length            number of bytes after this field (type + session + payload)
//	uint8  type
//	uint64 session id
//	byte[len(payload)] payload   at most MaxFramePayload bytes
//
// The first frame the listener sends carries the per-start control secret
// (TypeControlAuth). Established sessions are addressed by the control-plane
// assigned session id; handshake requests carry a listener-local conn_id inside
// the JSON payload so concurrent handshakes stay correlated.
package c2proto

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// HeaderSize is the fixed part of a frame (4 length + 1 type + 8 session).
	HeaderSize = 13
	// MaxFramePayload bounds the payload of any frame (64 KiB).
	MaxFramePayload = 64 * 1024
	// MaxDataBytes is the largest raw byte chunk in a TypeData frame (one
	// direction byte is part of the payload).
	MaxDataBytes = MaxFramePayload - 1
)

var (
	ErrFrameTooLarge = errors.New("c2proto: frame payload exceeds 64 KiB")
	ErrFrameTooSmall = errors.New("c2proto: malformed frame length")
	ErrUnknownFrame  = errors.New("c2proto: unknown frame type")
)

// Frame types.
const (
	TypeControlAuth  byte = 1 // listener -> control: magic/secret bytes
	TypeControlOK    byte = 2 // control -> listener: secret accepted
	TypeControlError byte = 3 // control -> listener: secret rejected
	TypePing         byte = 4
	TypePong         byte = 5
	TypeAuth         byte = 6  // listener -> control: JSON AuthRequest
	TypeAccepted     byte = 7  // control -> listener: JSON AuthResponse (ok)
	TypeReject       byte = 8  // control -> listener: JSON AuthResponse (reject cause)
	TypeData         byte = 9  // listener -> control: direction byte + raw output bytes
	TypeWrite        byte = 10 // control -> listener: raw input bytes for target
	TypeInterrupt    byte = 11 // control -> listener: send 0x03 to target
	TypeClose        byte = 12 // control -> listener: close target connection
	TypeClosed       byte = 13 // listener -> control: target closed, payload reason
	TypeEvent        byte = 14 // listener -> control: JSON audit/event line
)

// Direction byte carried in TypeData payloads.
const (
	DirectionOutput byte = 'o' // bytes read from the target (terminal output)
	DirectionInput  byte = 'i' // reserved for future listener-side input reports
)

// Frame is one protocol message.
type Frame struct {
	Type      byte
	SessionID uint64
	Payload   []byte
}

// WriteFrame serializes one frame to w. Callers must serialize calls to w.
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxFramePayload {
		return ErrFrameTooLarge
	}
	length := 1 + 8 + len(f.Payload)
	buf := make([]byte, HeaderSize+len(f.Payload))
	binary.BigEndian.PutUint32(buf[0:4], uint32(length))
	buf[4] = f.Type
	binary.BigEndian.PutUint64(buf[5:13], f.SessionID)
	copy(buf[13:], f.Payload)
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}

// ReadFrame reads one frame from r. Short reads are retried with io.ReadFull so
// partial frames split across TCP/unix-socket writes are handled.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:4]); err != nil {
		return Frame{}, err
	}
	length := binary.BigEndian.Uint32(hdr[:4])
	if length < 9 || length > 9+MaxFramePayload {
		if length > 9+MaxFramePayload {
			return Frame{}, ErrFrameTooLarge
		}
		return Frame{}, ErrFrameTooSmall
	}
	if _, err := io.ReadFull(r, hdr[4:]); err != nil {
		return Frame{}, err
	}
	f := Frame{Type: hdr[4], SessionID: binary.BigEndian.Uint64(hdr[5:13])}
	if !validType(f.Type) {
		return Frame{}, fmt.Errorf("%w: %d", ErrUnknownFrame, f.Type)
	}
	payloadLen := int(length) - 9
	if payloadLen > 0 {
		f.Payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(r, f.Payload); err != nil {
			return Frame{}, err
		}
	}
	return f, nil
}

func validType(t byte) bool {
	return t >= TypeControlAuth && t <= TypeEvent
}

// AuthRequest is the JSON payload of a TypeAuth frame.
type AuthRequest struct {
	ConnID    uint64 `json:"conn_id"`
	TokenHash string `json:"token_hash"`
	PeerAddr  string `json:"peer_addr"`
	Reason    string `json:"reason,omitempty"`
}

// AuthResponse is the JSON payload of TypeAccepted / TypeReject / control error.
type AuthResponse struct {
	ConnID    uint64 `json:"conn_id"`
	SessionID uint64 `json:"session_id,omitempty"`
	TaskID    int64  `json:"task_id,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// EventMessage is the JSON payload of a TypeEvent frame.
type EventMessage struct {
	Level    string `json:"level"`
	Message  string `json:"message"`
	PeerAddr string `json:"peer_addr,omitempty"`
}

// MarshalPayload JSON-encodes v into a frame payload bounded by max bytes.
func MarshalPayload(v any, max int) ([]byte, error) {
	if max <= 0 || max > MaxFramePayload {
		max = MaxFramePayload
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, fmt.Errorf("c2proto: payload %d bytes exceeds %d", len(b), max)
	}
	return b, nil
}

// UnmarshalPayload decodes a JSON frame payload into v.
func UnmarshalPayload(payload []byte, v any) error {
	if len(payload) > MaxFramePayload {
		return ErrFrameTooLarge
	}
	return json.Unmarshal(payload, v)
}

// EncodeDataPayload prefixes direction to raw bytes, enforcing MaxDataBytes.
func EncodeDataPayload(direction byte, data []byte) ([]byte, error) {
	if len(data) > MaxDataBytes {
		return nil, ErrFrameTooLarge
	}
	out := make([]byte, 1+len(data))
	out[0] = direction
	copy(out[1:], data)
	return out, nil
}

// DecodeDataPayload splits a data payload into direction and bytes.
func DecodeDataPayload(payload []byte) (byte, []byte, error) {
	if len(payload) < 1 {
		return 0, nil, errors.New("c2proto: empty data payload")
	}
	return payload[0], payload[1:], nil
}
