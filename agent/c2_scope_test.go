package agent

import (
	"strings"
	"testing"

	"github.com/sebastianmkk/artifex/locale"
)

func TestC2ScopeContextAndPromptBlock(t *testing.T) {
	scope := C2Scope{TaskID: 5, SessionID: 7, ConversationID: 9}
	if !scope.Valid() {
		t.Fatal("scope should be valid")
	}
	ctx := WithC2Scope(t.Context(), scope)
	if got := C2ScopeFrom(ctx); got != scope {
		t.Fatalf("scope roundtrip = %+v", got)
	}
	if C2ScopeFrom(t.Context()).Valid() {
		t.Fatal("empty ctx should hold zero scope")
	}
	block := c2ScopeChatBlock(scope, locale.En)
	for _, want := range []string{"session #7", "task #5", "c2_session_read", "c2_session_write", "c2_task_token", "untrusted"} {
		if !strings.Contains(block, want) {
			t.Fatalf("prompt block missing %q: %s", want, block)
		}
	}
}

func TestC2ScopeTaskOnlyPromptBlock(t *testing.T) {
	scope := C2Scope{TaskID: 5, ConversationID: 9}
	if !scope.Valid() {
		t.Fatal("task-only scope should be valid")
	}
	block := c2ScopeChatBlock(scope, locale.En)
	for _, want := range []string{"task #5", "c2_task_token", "c2_session_list", "c2_session_write", "do not attempt to start", "untrusted"} {
		if !strings.Contains(block, want) {
			t.Fatalf("task-only prompt block missing %q: %s", want, block)
		}
	}
	if strings.Contains(block, "session #0") {
		t.Fatalf("task-only prompt block should not name session #0: %s", block)
	}
	if strings.Contains(block, "C2 watch mode") {
		t.Fatalf("task-only prompt block used the session-bound block: %s", block)
	}
}
