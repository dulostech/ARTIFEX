package c2proto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

func TestFrameRoundTrip(t *testing.T) {
	cases := []Frame{
		{Type: TypeControlAuth, SessionID: 0, Payload: []byte("secret")},
		{Type: TypePing},
		{Type: TypePong},
		{Type: TypeAuth, SessionID: 0, Payload: []byte(`{"conn_id":1}`)},
		{Type: TypeAccepted, SessionID: 99, Payload: []byte(`{"session_id":99}`)},
		{Type: TypeReject, SessionID: 0, Payload: []byte(`{"reason":"invalid_token"}`)},
		{Type: TypeData, SessionID: 7, Payload: append([]byte{DirectionOutput}, bytes.Repeat([]byte{0, 1, 2, 0xff}, 100)...)},
		{Type: TypeWrite, SessionID: 7, Payload: []byte("ls -la\n")},
		{Type: TypeInterrupt, SessionID: 7},
		{Type: TypeClose, SessionID: 7},
		{Type: TypeClosed, SessionID: 7, Payload: []byte("remote_eof")},
		{Type: TypeEvent, Payload: []byte(`{"level":"info"}`)},
	}
	var buf bytes.Buffer
	for _, want := range cases {
		buf.Reset()
		if err := WriteFrame(&buf, want); err != nil {
			t.Fatalf("WriteFrame(%v): %v", want.Type, err)
		}
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("ReadFrame(%v): %v", want.Type, err)
		}
		if got.Type != want.Type || got.SessionID != want.SessionID || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("round trip mismatch: got %+v want %+v", got, want)
		}
	}
}

func TestReadFrameOneByteAtATime(t *testing.T) {
	var wire bytes.Buffer
	want := Frame{Type: TypeData, SessionID: 42, Payload: append([]byte{DirectionOutput}, bytes.Repeat([]byte("abc"), 1000)...)}
	if err := WriteFrame(&wire, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(iotest.OneByteReader(&wire))
	if err != nil {
		t.Fatalf("ReadFrame one byte at a time: %v", err)
	}
	if got.Type != want.Type || got.SessionID != want.SessionID || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatal("partial-frame read mismatch")
	}
}

func TestFrameSizeBoundaries(t *testing.T) {
	// Maximum payload round-trips.
	maxPayload := bytes.Repeat([]byte("x"), MaxFramePayload)
	var buf bytes.Buffer
	if err := WriteFrame(&buf, Frame{Type: TypeWrite, SessionID: 1, Payload: maxPayload}); err != nil {
		t.Fatalf("max payload WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf)
	if err != nil || !bytes.Equal(got.Payload, maxPayload) {
		t.Fatalf("max payload ReadFrame: err=%v len=%d", err, len(got.Payload))
	}

	// Payload over 64 KiB is rejected by WriteFrame.
	if err := WriteFrame(&buf, Frame{Type: TypeWrite, Payload: append(maxPayload, 'y')}); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized WriteFrame err = %v", err)
	}

	// Length field claims more than 9+MaxFramePayload.
	hdr := make([]byte, HeaderSize)
	binary.BigEndian.PutUint32(hdr[:4], 9+MaxFramePayload+1)
	if _, err := ReadFrame(bytes.NewReader(hdr)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized header err = %v", err)
	}

	// Length field smaller than type+session id (9).
	binary.BigEndian.PutUint32(hdr[:4], 8)
	if _, err := ReadFrame(bytes.NewReader(hdr)); !errors.Is(err, ErrFrameTooSmall) {
		t.Fatalf("undersized header err = %v", err)
	}

	// Empty payload exactly 9 bytes is valid.
	binary.BigEndian.PutUint32(hdr[:4], 9)
	hdr[4] = TypePing
	got, err = ReadFrame(bytes.NewReader(hdr))
	if err != nil || got.Type != TypePing {
		t.Fatalf("min payload frame: got=%+v err=%v", got, err)
	}

	// Unknown type rejected.
	hdr[4] = 99
	if _, err := ReadFrame(bytes.NewReader(hdr)); !errors.Is(err, ErrUnknownFrame) {
		t.Fatalf("unknown type err = %v", err)
	}
}

func TestReadFrameTruncated(t *testing.T) {
	var wire bytes.Buffer
	if err := WriteFrame(&wire, Frame{Type: TypeWrite, SessionID: 3, Payload: []byte("hello")}); err != nil {
		t.Fatal(err)
	}
	full := wire.Bytes()
	if _, err := ReadFrame(bytes.NewReader(full[:len(full)-1])); err == nil {
		t.Fatal("expected error for truncated frame")
	}
	if _, err := ReadFrame(bytes.NewReader(nil)); err == nil {
		t.Fatal("expected error for empty reader")
	}
}

func TestDataPayloadBoundaries(t *testing.T) {
	pattern := []byte{0x00, 0x7f, 0xff, 'a'}
	data := bytes.Repeat(pattern, MaxDataBytes/len(pattern))
	data = append(data, pattern[:MaxDataBytes%len(pattern)]...)
	if len(data) != MaxDataBytes {
		t.Fatalf("test data setup: %d", len(data))
	}
	payload, err := EncodeDataPayload(DirectionOutput, data)
	if err != nil {
		t.Fatalf("EncodeDataPayload max: %v", err)
	}
	if len(payload) != MaxFramePayload {
		t.Fatalf("payload len = %d", len(payload))
	}
	dir, decoded, err := DecodeDataPayload(payload)
	if err != nil || dir != DirectionOutput || !bytes.Equal(decoded, data) {
		t.Fatalf("DecodeDataPayload mismatch dir=%q err=%v", dir, err)
	}
	if _, err := EncodeDataPayload(DirectionOutput, append(data, 'x')); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized data err = %v", err)
	}
	if _, _, err := DecodeDataPayload(nil); err == nil {
		t.Fatal("expected error for empty data payload")
	}
}

func TestPayloadJSONBounds(t *testing.T) {
	p, err := MarshalPayload(AuthRequest{ConnID: 1, TokenHash: strings.Repeat("a", 64), PeerAddr: "127.0.0.1:1234"}, 1024)
	if err != nil {
		t.Fatalf("MarshalPayload: %v", err)
	}
	var req AuthRequest
	if err := UnmarshalPayload(p, &req); err != nil || req.ConnID != 1 || len(req.TokenHash) != 64 {
		t.Fatalf("UnmarshalPayload: %+v err=%v", req, err)
	}
	if _, err := MarshalPayload(AuthRequest{TokenHash: strings.Repeat("a", 2000)}, 1024); err == nil {
		t.Fatal("expected payload too large error")
	}
	if err := UnmarshalPayload(bytes.Repeat([]byte("x"), MaxFramePayload+1), &req); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("UnmarshalPayload oversized err = %v", err)
	}
}
