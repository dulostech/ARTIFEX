package db

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/sebastianmkk/artifex/sidequestion"
)

func TestRedactC2TokensMasksTokenShapesOnly(t *testing.T) {
	const tok = "c2t_RedactionFixture_1234"
	cases := []struct {
		in   string
		want string
	}{
		{"plain " + tok + " tail", "plain [REDACTED] tail"},
		{`{"command":"echo ` + tok + `"}`, `{"command":"echo [REDACTED]"}`},
		{"no token here c2t_", "no token here c2t_"},
		{"short c2t_abc", "short c2t_abc"},
		{"two " + tok + " and c2t_anotherToken99", "two [REDACTED] and [REDACTED]"},
	}
	for _, tc := range cases {
		if got := RedactC2Tokens(tc.in); got != tc.want {
			t.Fatalf("RedactC2Tokens(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := string(RedactC2TokensBytes([]byte("bytes " + tok))); got != "bytes [REDACTED]" {
		t.Fatalf("RedactC2TokensBytes = %q", got)
	}
}

func TestRedactedSideSnapshotRemovesC2Tokens(t *testing.T) {
	const tok = "c2t_sideSnapshotToken_55"
	snap := sidequestion.Snapshot{
		RunID:   1,
		Version: 2,
		Request: llm.CompletionRequest{
			Messages: []llm.Message{llm.UserText("tool result " + tok)},
		},
	}
	b, err := redactedSideSnapshot(snap)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(tok)) || !bytes.Contains(b, []byte("[REDACTED]")) {
		t.Fatalf("snapshot bytes not redacted: %s", b)
	}
	var parsed sidequestion.Snapshot
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatalf("redacted snapshot is not valid JSON: %v", err)
	}
	if len(parsed.Request.Messages) != 1 || !strings.Contains(parsed.Request.Messages[0].Text(), "[REDACTED]") {
		t.Fatalf("snapshot message missing redaction: %+v", parsed.Request.Messages)
	}
}

func TestRedactedSideMemoryRemovesC2Tokens(t *testing.T) {
	const tok = "c2t_sideMemoryToken_77"
	raw, err := redactedSideMemory(sidequestion.Memory{
		History:         "history " + tok,
		SnapshotSummary: "summary " + tok,
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(tok)) || bytes.Contains(raw, []byte("sideMemoryToken")) {
		t.Fatalf("memory bytes not redacted: %s", raw)
	}
	if bytes.Count(raw, []byte("[REDACTED]")) != 2 {
		t.Fatalf("expected both memory fields redacted: %s", raw)
	}
}
