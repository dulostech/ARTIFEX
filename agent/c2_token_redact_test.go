package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"github.com/sebastianmkk/artifex/db"
)

func TestRedactC2TaskTokenActivity(t *testing.T) {
	raw := `{"task_id":1,"token":"c2t_fixturetok123","token_status":"active","target_host":"127.0.0.1"}`
	r := redactC2TaskTokenActivity(db.Activity{Kind: "tool_result", Tool: "c2_task_token", Summary: raw, Detail: raw})
	if strings.Contains(r.Detail, "c2t_fixturetok123") || strings.Contains(r.Summary, "c2t_fixturetok123") {
		t.Fatalf("token leaked into activity: %+v", r)
	}
	if !strings.Contains(r.Detail, `"token":"[REDACTED]"`) || !strings.Contains(r.Detail, `"target_host":"127.0.0.1"`) {
		t.Fatalf("redacted detail = %q", r.Detail)
	}
	// A token embedded in another tool's command/output is redacted as well.
	other := redactC2TaskTokenActivity(db.Activity{
		Kind:    "tool_result",
		Tool:    "Bash",
		Summary: "printf 'c2t_abcdefghijk\\n' >&3",
		Detail:  "exec 3<>/dev/tcp/127.0.0.1/9001; printf '%s\\n' 'c2t_abcdefghijk' >&3",
	})
	if strings.Contains(other.Detail, "c2t_abcdefghijk") || strings.Contains(other.Summary, "c2t_abcdefghijk") {
		t.Fatalf("token leaked into non-c2 tool activity: %+v", other)
	}
	if !strings.Contains(other.Detail, "[REDACTED]") {
		t.Fatalf("bootstrap token not redacted: %q", other.Detail)
	}
	// Assistant text carrying the token is redacted too.
	text := redactC2TaskTokenActivity(db.Activity{Kind: "text", Summary: "token c2t_abcdefghijk"})
	if strings.Contains(text.Summary, "c2t_abcdefghijk") || !strings.Contains(text.Summary, "[REDACTED]") {
		t.Fatalf("text redaction = %q", text.Summary)
	}
	// Details without a token pass through untouched; a bare prefix is kept.
	plain := redactC2TaskTokenActivity(db.Activity{Kind: "text", Summary: "c2t_", Detail: "not-json"})
	if plain.Summary != "c2t_" || plain.Detail != "not-json" {
		t.Fatalf("non-token text modified: %+v", plain)
	}
}

type chatC2TokenProvider struct{ call int }

const chatC2FixtureToken = "c2t_chatfixturetoken987"

func (p *chatC2TokenProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.call++
	if p.call == 1 {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "c2-token-1", Name: "c2_task_token", Input: json.RawMessage(`{}`)},
		}}, "tool_use", llm.Usage{}, nil
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		llm.TextBlock("bootstrap with " + chatC2FixtureToken),
	}}, "end_turn", llm.Usage{}, nil
}

func (p *chatC2TokenProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, errors.New("test expects non-streaming"))
	}
}

// TestChatTranscriptRedactsC2TaskToken drives a real ChatAgent turn whose
// c2_task_token result and assistant echo carry the token, then asserts the
// persisted JSONL transcript contains only [REDACTED].
func TestChatTranscriptRedactsC2TaskToken(t *testing.T) {
	dir := t.TempDir()
	const sessionID = "conv-c2-token"

	oldAugment, oldResolve := ToolAugment, ToolResolve
	ToolAugment = func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{actool.Build(actool.Spec{
			Name:   "c2_task_token",
			Schema: map[string]any{"type": "object"},
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				return actool.Text(`{"task_id":5,"token":"` + chatC2FixtureToken + `","target_host":"127.0.0.1"}`), nil
			},
		})}, DeferredInfo{}, func() {}
	}
	ToolResolve = nil
	t.Cleanup(func() { ToolAugment, ToolResolve = oldAugment, oldResolve })

	tx := transcript.NewStore(filepath.Join(dir, "transcripts"))
	chat := NewChatAgent(&chatC2TokenProvider{}, "fixture", dir, tx, 100000)
	chat.SetNonStreaming(func() bool { return true })
	if _, err := chat.Chat(t.Context(), "pentest", sessionID, "get the token", 4, time.Minute, false, nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(tx.MainPath(sessionID))
	if err != nil {
		t.Fatalf("read transcript: %v", err)
	}
	s := string(data)
	if strings.Contains(s, chatC2FixtureToken) {
		t.Fatalf("transcript still contains plaintext token: %s", s)
	}
	if !strings.Contains(s, "[REDACTED]") {
		t.Fatalf("transcript lacks redaction marker: %s", s)
	}
}

func TestTranscriptRedactionRescansLateAppendedTokens(t *testing.T) {
	dir := t.TempDir()
	tx := transcript.NewStore(filepath.Join(dir, "transcripts"))
	const sessionID = "conv-late-append"
	path := tx.MainPath(sessionID)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"text":"clean"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	newTranscriptRedactor(tx, sessionID).redact()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"text":"late c2t_lateAppendToken_88"}` + "\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	newTranscriptRedactor(tx, sessionID).redact()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "c2t_lateAppendToken_88") || !strings.Contains(string(data), "[REDACTED]") {
		t.Fatalf("late appended token not redacted: %s", data)
	}
}

func TestTranscriptRedactionKeepsPartialTokenLineForRescan(t *testing.T) {
	dir := t.TempDir()
	tx := transcript.NewStore(filepath.Join(dir, "transcripts"))
	const sessionID = "conv-split-token"
	path := tx.MainPath(sessionID)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"text":"prefix c2t_`), 0o600); err != nil {
		t.Fatal(err)
	}
	// First run sees only the token prefix (no newline, suffix too short).
	newTranscriptRedactor(tx, sessionID).redact()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("abcdefgh123\"}\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	newTranscriptRedactor(tx, sessionID).redact()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "c2t_abcdefgh123") || !strings.Contains(string(data), "[REDACTED]") {
		t.Fatalf("split token not redacted: %s", data)
	}
}

func TestTranscriptRedactionKeepsPartialPrefixLineForRescan(t *testing.T) {
	dir := t.TempDir()
	tx := transcript.NewStore(filepath.Join(dir, "transcripts"))
	const sessionID = "conv-split-prefix"
	path := tx.MainPath(sessionID)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	// First write ends before the underscore: no "c2t_" is present yet.
	if err := os.WriteFile(path, []byte(`{"text":"c2`), 0o600); err != nil {
		t.Fatal(err)
	}
	newTranscriptRedactor(tx, sessionID).redact()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`t_abcdefgh123"}` + "\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	newTranscriptRedactor(tx, sessionID).redact()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "c2t_abcdefgh123") || !strings.Contains(string(data), "[REDACTED]") {
		t.Fatalf("split prefix token not redacted: %s", data)
	}
}
