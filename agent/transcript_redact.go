package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"

	"github.com/Autumn-27/norma/transcript"
	"github.com/sebastianmkk/artifex/db"
)

// The agentcore transcript store has no write hook, so persisted JSONL records
// are post-processed after each Prompt. Files containing a c2t_ token are
// rewritten in place with the token masked so the ephemeral C2 task token never
// survives in a transcript.

type transcriptRedactKey struct{}

type transcriptRedactionTarget struct {
	tx        *transcript.Store
	sessionID string
}

func withTranscriptRedaction(ctx context.Context, tx *transcript.Store, sessionID string) context.Context {
	if tx == nil || sessionID == "" {
		return ctx
	}
	return context.WithValue(ctx, transcriptRedactKey{}, transcriptRedactionTarget{tx: tx, sessionID: sessionID})
}

func transcriptRedactionTargetFrom(ctx context.Context) (*transcript.Store, string) {
	t, _ := ctx.Value(transcriptRedactKey{}).(transcriptRedactionTarget)
	return t.tx, t.sessionID
}

// scannedOffsets remembers how many bytes of each transcript path have already
// been checked, so a later turn re-scans bytes appended after an earlier
// redaction returned (e.g. background SDK/subagent writes) without re-reading
// the whole capped transcript every turn.
var (
	scannedMu      sync.Mutex
	scannedOffsets = map[string]int64{}
)

func transcriptScannedOffset(path string) int64 {
	scannedMu.Lock()
	defer scannedMu.Unlock()
	return scannedOffsets[path]
}

func setTranscriptScannedOffset(path string, offset int64) {
	scannedMu.Lock()
	scannedOffsets[path] = offset
	scannedMu.Unlock()
}

type transcriptRedactor struct {
	tx        *transcript.Store
	sessionID string
}

func newTranscriptRedactor(tx *transcript.Store, sessionID string) *transcriptRedactor {
	return &transcriptRedactor{tx: tx, sessionID: sessionID}
}

func transcriptSessionFiles(tx *transcript.Store, sessionID string) []string {
	main := tx.MainPath(sessionID)
	files := []string{main}
	sub := filepath.Join(filepath.Dir(main), sessionID)
	_ = filepath.WalkDir(sub, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		files = append(files, path)
		return nil
	})
	return files
}

func (r *transcriptRedactor) redact() {
	if r == nil || r.tx == nil || r.sessionID == "" {
		return
	}
	for _, path := range transcriptSessionFiles(r.tx, r.sessionID) {
		st, err := os.Stat(path)
		if err != nil {
			if !os.IsNotExist(err) {
				log.Printf("c2 token redaction: stat %s: %v", path, err)
			}
			continue
		}
		offset := transcriptScannedOffset(path)
		if st.Size() < offset {
			offset = 0
		}
		f, err := os.Open(path)
		if err != nil {
			log.Printf("c2 token redaction: open %s: %v", path, err)
			continue
		}
		if offset > 0 {
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				_ = f.Close()
				log.Printf("c2 token redaction: seek %s: %v", path, err)
				continue
			}
		}
		tail, err := io.ReadAll(f)
		_ = f.Close()
		if err != nil {
			log.Printf("c2 token redaction: read %s: %v", path, err)
			continue
		}
		if !bytes.Contains(tail, []byte("c2t_")) {
			setTranscriptScannedOffset(path, offset+completeLineEnd(tail))
			continue
		}
		if size, ok := r.rewrite(path); ok {
			setTranscriptScannedOffset(path, size)
		}
	}
}

// completeLineEnd returns the byte offset just after the last newline. A trailing
// partial line is left unscanned so a token split across two writes is re-read
// once the rest of the line lands.
func completeLineEnd(data []byte) int64 {
	if i := bytes.LastIndexByte(data, '\n'); i >= 0 {
		return int64(i + 1)
	}
	return 0
}

// rewrite replaces token-bearing transcript bytes with REDACTED. The transcript
// store has no write hook, so the file is re-read and replaced atomically with a
// tmp+rename; a concurrent append changes size/mtime and triggers a bounded
// retry, and failures are logged because a silent miss would leave plaintext.
// A narrow stat-to-rename race with an external appender remains possible; the
// scanner offset is intentionally left unchanged on failure so the next run
// retries the same bytes.
func (r *transcriptRedactor) rewrite(path string) (int64, bool) {
	for attempt := 0; attempt < 3; attempt++ {
		before, err := os.Stat(path)
		if err != nil {
			log.Printf("c2 token redaction: stat %s: %v", path, err)
			return 0, false
		}
		data, err := os.ReadFile(path)
		if err != nil {
			log.Printf("c2 token redaction: read %s: %v", path, err)
			return 0, false
		}
		redacted := db.RedactC2TokensBytes(data)
		if bytes.Equal(redacted, data) {
			return completeLineEnd(data), true
		}
		afterRead, err := os.Stat(path)
		if err != nil || afterRead.Size() != before.Size() || !afterRead.ModTime().Equal(before.ModTime()) {
			continue
		}
		tmp := fmt.Sprintf("%s.redact.%d.tmp", path, os.Getpid())
		if err := os.WriteFile(tmp, redacted, before.Mode().Perm()); err != nil {
			log.Printf("c2 token redaction: write %s: %v", tmp, err)
			_ = os.Remove(tmp)
			return 0, false
		}
		afterWrite, err := os.Stat(path)
		if err != nil || afterWrite.Size() != int64(len(data)) || !afterWrite.ModTime().Equal(before.ModTime()) {
			_ = os.Remove(tmp)
			continue
		}
		if err := os.Rename(tmp, path); err != nil {
			log.Printf("c2 token redaction: rename %s: %v", path, err)
			_ = os.Remove(tmp)
			return 0, false
		}
		return completeLineEnd(redacted), true
	}
	log.Printf("c2 token redaction: %s changed concurrently on every attempt; plaintext token may remain", path)
	return 0, false
}
