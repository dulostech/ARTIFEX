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
