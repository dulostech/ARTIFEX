package db

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sebastianmkk/artifex/locale"
)

const (
	C2DefaultMaxSessions = 4
	C2MaxSessionsLimit   = 16

	c2TokenPrefix = "c2t_"
)

var (
	c2TokenRedactRe = regexp.MustCompile(`c2t_[A-Za-z0-9_-]{8,}`)

	ErrC2TaskNotFound    = locale.NewError("task not found")
	ErrC2TokenRevoked    = locale.NewError("c2 task token is revoked")
	ErrC2TokenInvalid    = locale.NewError("c2 task token is invalid")
	ErrC2MasterKey       = locale.NewError("c2 token master key is unavailable")
	ErrC2TokenDecrypt    = locale.NewError("c2 task token cannot be decrypted")
	ErrC2SessionNotFound = locale.NewError("c2 session not found")
)

// RedactC2Tokens masks every C2 task token-looking substring in s. Persisted
// activity, transcripts, and intercept audits use it so the ephemeral task
// token never lands in a stored artifact.
func RedactC2Tokens(s string) string {
	if !strings.Contains(s, c2TokenPrefix) {
		return s
	}
	return c2TokenRedactRe.ReplaceAllString(s, "[REDACTED]")
}

// RedactC2TokensBytes is RedactC2Tokens over raw bytes (e.g. JSON payloads).
func RedactC2TokensBytes(b []byte) []byte {
	if !bytes.Contains(b, []byte(c2TokenPrefix)) {
		return b
	}
	return c2TokenRedactRe.ReplaceAll(b, []byte("[REDACTED]"))
}

// C2TaskTokenStatus describes the persisted state of a task's C2 token.
type C2TaskTokenStatus struct {
	TaskID  int64
	Status  string // active | revoked | missing
	Hash    string
	Created time.Time
	Updated time.Time
}

// C2Session is one c2_sessions row plus its same-task finding links.
type C2Session struct {
	ID          int64
	TaskID      int64
	AssetID     *int64
	FootholdID  *int64
	Channel     string
	Origin      string
	Status      string
	CloseReason string
	// PeerAddr is the TCP peer address observed by the sandboxed C2 listener.
	// Because target TCP passes through the app/egress relay, this is the egress
	// relay's address rather than the target's real IP (unless the relay adds
	// PROXY protocol or trusted peer metadata). Treat it as a best-effort hint
	// only — never use it for authorization. Failed-handshake per-IP rate
	// limiting also keys on this relay peer address, collapsing all handshakes
	// into one bucket unless the relay supplies a trusted peer header.
	PeerAddr string
	// PeerHostnameHint is an operator-supplied best-effort hostname hint; never
	// use it for authorization.
	PeerHostnameHint string
	TranscriptPath   string
	LeaseHolder      string
	BytesIn          int64
	BytesOut         int64
	CreatedAt        time.Time
	LastActiveAt     time.Time
	ClosedAt         *time.Time
	FindingIDs       []int64
}

// C2TokenHash returns the lowercase SHA-256 hex digest used for listener lookup.
func C2TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func c2TokenAAD(taskID int64) string {
	return fmt.Sprintf("c2_task_tokens:v1:%d", taskID)
}

func newC2Token() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return c2TokenPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

func (d *DB) c2SealToken(taskID int64, token string) (string, error) {
	vault := d.CredentialVault()
	if vault == nil || vault.keys == nil || len(vault.keys.active) != CredentialKeySize {
		return "", ErrC2MasterKey
	}
	return sealSecret(vault.keys.active, c2TokenAAD(taskID), []byte(token))
}

func (d *DB) c2OpenToken(taskID int64, ciphertext string) (string, error) {
	vault := d.CredentialVault()
	if vault == nil || vault.keys == nil || len(vault.keys.active) != CredentialKeySize {
		return "", ErrC2MasterKey
	}
	plain, err := openSecret(vault.keys.active, c2TokenAAD(taskID), ciphertext)
	if err != nil {
		if err == ErrCredentialVaultKey {
			return "", ErrC2MasterKey
		}
		return "", ErrC2TokenDecrypt
	}
	return string(plain), nil
}

// C2TaskExists reports whether a task exists for C2 purposes. Live tasks and
// archived tasks (where archive compaction sets both archived_at and deleted_at)
// remain resolvable until final archive deletion; ordinary soft-deleted tasks
// (deleted_at IS NOT NULL with archived_at IS NULL) return false.
func (d *DB) C2TaskExists(taskID int64) (bool, error) {
	var ok bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND (deleted_at IS NULL OR archived_at IS NOT NULL))`, taskID).Scan(&ok); err != nil {
		return false, err
	}
	return ok, nil
}

// EnsureC2TaskToken lazily backfills a task token when the task has no row.
// A row with NULL token_hash is a manual revoke and is left untouched.
// The returned status is active or revoked.
func (d *DB) EnsureC2TaskToken(taskID int64) (status string, err error) {
	if taskID <= 0 {
		return "", ErrC2TaskNotFound
	}
	ok, err := d.C2TaskExists(taskID)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrC2TaskNotFound
	}
	var hash sql.NullString
	err = d.QueryRow(`SELECT token_hash FROM c2_task_tokens WHERE task_id=$1`, taskID).Scan(&hash)
	if err == sql.ErrNoRows {
		token, gerr := newC2Token()
		if gerr != nil {
			return "", gerr
		}
		cipher, serr := d.c2SealToken(taskID, token)
		if serr != nil {
			return "", serr
		}
		res, ierr := d.Exec(`
INSERT INTO c2_task_tokens(task_id, token_hash, token_ciphertext)
SELECT $1, $2, $3 FROM tasks WHERE id=$1 AND (deleted_at IS NULL OR archived_at IS NOT NULL)
ON CONFLICT (task_id) DO NOTHING`, taskID, C2TokenHash(token), cipher)
		if ierr != nil {
			return "", ierr
		}
		if n, _ := res.RowsAffected(); n == 0 {
			// Either the task vanished or a concurrent insert won the race.
			err = d.QueryRow(`SELECT token_hash FROM c2_task_tokens WHERE task_id=$1`, taskID).Scan(&hash)
			if err == sql.ErrNoRows {
				return "", ErrC2TaskNotFound
			}
			if err != nil {
				return "", err
			}
		} else {
			return "active", nil
		}
	} else if err != nil {
		return "", err
	}
	if !hash.Valid || strings.TrimSpace(hash.String) == "" {
		return "revoked", nil
	}
	return "active", nil
}

// GenerateC2TaskToken creates or replaces the task token and returns the
// plaintext exactly once to the caller. The database stores only the hash and
// AES-256-GCM ciphertext bound to the task id.
func (d *DB) GenerateC2TaskToken(taskID int64) (string, error) {
	ok, err := d.C2TaskExists(taskID)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrC2TaskNotFound
	}
	token, err := newC2Token()
	if err != nil {
		return "", err
	}
	cipher, err := d.c2SealToken(taskID, token)
	if err != nil {
		return "", err
	}
	if _, err := d.Exec(`
INSERT INTO c2_task_tokens(task_id, token_hash, token_ciphertext)
VALUES ($1, $2, $3)
ON CONFLICT (task_id) DO UPDATE
SET token_hash=EXCLUDED.token_hash, token_ciphertext=EXCLUDED.token_ciphertext, updated_at=now()`,
		taskID, C2TokenHash(token), cipher); err != nil {
		return "", err
	}
	return token, nil
}

// RevokeC2TaskToken clears the active token while preserving a revoked row so
// lazy backfill does not silently resurrect a revoked token.
func (d *DB) RevokeC2TaskToken(taskID int64) error {
	ok, err := d.C2TaskExists(taskID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrC2TaskNotFound
	}
	_, err = d.Exec(`
INSERT INTO c2_task_tokens(task_id, token_hash, token_ciphertext)
VALUES ($1, NULL, NULL)
ON CONFLICT (task_id) DO UPDATE
SET token_hash=NULL, token_ciphertext=NULL, updated_at=now()`, taskID)
	return err
}

// GetC2TaskToken returns the decrypted active task token, lazily backfilling a
// missing row. A revoked row returns ErrC2TokenRevoked.
func (d *DB) GetC2TaskToken(taskID int64) (string, error) {
	status, err := d.EnsureC2TaskToken(taskID)
	if err != nil {
		return "", err
	}
	if status == "revoked" {
		return "", ErrC2TokenRevoked
	}
	var cipher, hash sql.NullString
	if err := d.QueryRow(`SELECT token_ciphertext, token_hash FROM c2_task_tokens WHERE task_id=$1`, taskID).Scan(&cipher, &hash); err != nil {
		if err == sql.ErrNoRows {
			return "", ErrC2TaskNotFound
		}
		return "", err
	}
	if !cipher.Valid || cipher.String == "" {
		return "", ErrC2TokenDecrypt
	}
	token, err := d.c2OpenToken(taskID, cipher.String)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(token, c2TokenPrefix) || len(token) > 512 {
		return "", ErrC2TokenDecrypt
	}
	if !hash.Valid || !strings.EqualFold(hash.String, C2TokenHash(token)) {
		return "", ErrC2TokenDecrypt
	}
	return token, nil
}

// C2TaskTokenStatus reports active/revoked/missing without modifying state.
func (d *DB) C2TaskTokenStatus(taskID int64) (C2TaskTokenStatus, error) {
	out := C2TaskTokenStatus{TaskID: taskID, Status: "missing"}
	var hash sql.NullString
	err := d.QueryRow(`SELECT token_hash, created_at, updated_at FROM c2_task_tokens WHERE task_id=$1`, taskID).Scan(&hash, &out.Created, &out.Updated)
	if err == sql.ErrNoRows {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if hash.Valid && strings.TrimSpace(hash.String) != "" {
		out.Status = "active"
		out.Hash = hash.String
	} else {
		out.Status = "revoked"
	}
	return out, nil
}

// LookupC2TaskByTokenHash resolves a presented token hash to its task. Archived
// tasks stay resolvable until final archive deletion; missing, revoked, or
// soft-deleted (non-archived) task tokens yield ErrC2TokenInvalid.
func (d *DB) LookupC2TaskByTokenHash(hash string) (int64, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if len(hash) != 64 {
		return 0, ErrC2TokenInvalid
	}
	var taskID int64
	err := d.QueryRow(`
SELECT t.task_id FROM c2_task_tokens t
JOIN tasks k ON k.id=t.task_id AND (k.deleted_at IS NULL OR k.archived_at IS NOT NULL)
WHERE t.token_hash=$1`, hash).Scan(&taskID)
	if err == sql.ErrNoRows {
		return 0, ErrC2TokenInvalid
	}
	if err != nil {
		return 0, err
	}
	return taskID, nil
}

// GetC2TaskMaxSessions returns the per-task session cap (default 4).
func (d *DB) GetC2TaskMaxSessions(taskID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT max_sessions FROM c2_task_settings WHERE task_id=$1`, taskID).Scan(&n)
	if err == sql.ErrNoRows {
		return C2DefaultMaxSessions, nil
	}
	if err != nil {
		return 0, err
	}
	return n, nil
}

// SetC2TaskMaxSessions validates 1..16 and upserts the per-task cap.
func (d *DB) SetC2TaskMaxSessions(taskID int64, max int) error {
	if max < 1 || max > C2MaxSessionsLimit {
		return locale.NewError("max_sessions must be between 1 and 16")
	}
	ok, err := d.C2TaskExists(taskID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrC2TaskNotFound
	}
	_, err = d.Exec(`
INSERT INTO c2_task_settings(task_id, max_sessions) VALUES ($1, $2)
ON CONFLICT (task_id) DO UPDATE SET max_sessions=EXCLUDED.max_sessions, updated_at=now()`, taskID, max)
	return err
}

// CreateC2Session inserts a new active session row with origin unknown.
//
// Because target TCP passes through the app/egress relay, peerAddr is the
// egress relay's address rather than the target's real IP (unless the relay
// supplies PROXY protocol/trusted peer metadata). It is recorded as a
// best-effort hint only and must never be used for authorization; failed
// handshake per-IP rate limiting also collapses to the relay peer address
// without trusted peer metadata.
func (d *DB) CreateC2Session(taskID int64, peerAddr, transcriptPath string) (*C2Session, error) {
	out := &C2Session{}
	err := d.QueryRow(`
INSERT INTO c2_sessions(task_id, peer_addr, transcript_path)
VALUES ($1, $2, $3)
RETURNING id, task_id, asset_id, foothold_id, channel, origin, status, close_reason,
          peer_addr, peer_hostname_hint, transcript_path, lease_holder,
          bytes_in, bytes_out, created_at, last_active_at, closed_at`,
		taskID, peerAddr, transcriptPath).Scan(
		&out.ID, &out.TaskID, &out.AssetID, &out.FootholdID, &out.Channel, &out.Origin,
		&out.Status, &out.CloseReason, &out.PeerAddr, &out.PeerHostnameHint,
		&out.TranscriptPath, &out.LeaseHolder, &out.BytesIn, &out.BytesOut,
		&out.CreatedAt, &out.LastActiveAt, &out.ClosedAt)
	if err != nil {
		return nil, err
	}
	return out, nil
}

const c2SessionCols = `id, task_id, asset_id, foothold_id, channel, origin, status, close_reason,
 peer_addr, peer_hostname_hint, transcript_path, lease_holder,
 bytes_in, bytes_out, created_at, last_active_at, closed_at`

func scanC2Session(sc interface{ Scan(...any) error }) (*C2Session, error) {
	s := &C2Session{}
	if err := sc.Scan(&s.ID, &s.TaskID, &s.AssetID, &s.FootholdID, &s.Channel, &s.Origin,
		&s.Status, &s.CloseReason, &s.PeerAddr, &s.PeerHostnameHint, &s.TranscriptPath,
		&s.LeaseHolder, &s.BytesIn, &s.BytesOut, &s.CreatedAt, &s.LastActiveAt, &s.ClosedAt); err != nil {
		return nil, err
	}
	return s, nil
}

// GetC2Session loads one session row and its finding links.
func (d *DB) GetC2Session(id int64) (*C2Session, error) {
	s, err := scanC2Session(d.QueryRow(`SELECT `+c2SessionCols+` FROM c2_sessions WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ids, err := d.C2SessionFindingIDs(id)
	if err != nil {
		return nil, err
	}
	s.FindingIDs = ids
	return s, nil
}

// ListC2Sessions returns session rows, newest first. A nil taskID lists all tasks.
func (d *DB) ListC2Sessions(taskID *int64, limit int) ([]*C2Session, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var rows *sql.Rows
	var err error
	if taskID != nil {
		rows, err = d.Query(`SELECT `+c2SessionCols+` FROM c2_sessions WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, *taskID, limit)
	} else {
		rows, err = d.Query(`SELECT `+c2SessionCols+` FROM c2_sessions ORDER BY id DESC LIMIT $1`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*C2Session
	for rows.Next() {
		s, err := scanC2Session(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, s := range out {
		ids, err := d.C2SessionFindingIDs(s.ID)
		if err != nil {
			return nil, err
		}
		s.FindingIDs = ids
	}
	return out, nil
}

// CloseC2Session marks an active session closed with one of the documented reasons.
func (d *DB) CloseC2Session(id int64, reason string, bytesIn, bytesOut int64) error {
	if !validC2CloseReason(reason) || reason == "" {
		return fmt.Errorf("invalid close reason %q", reason)
	}
	_, err := d.Exec(`
UPDATE c2_sessions SET status='closed', close_reason=$2, closed_at=now(), bytes_in=$3, bytes_out=$4
WHERE id=$1 AND status='active'`, id, reason, bytesIn, bytesOut)
	return err
}

func validC2CloseReason(reason string) bool {
	switch reason {
	case "remote_eof", "idle_timeout", "listener_stopped", "task_deleted",
		"sandbox_lost", "operator_closed", "agent_closed", "server_restart":
		return true
	}
	return false
}

// FlushC2SessionActivity persists in-memory counters and last_active_at.
func (d *DB) FlushC2SessionActivity(id, bytesIn, bytesOut int64, lastActive time.Time) error {
	_, err := d.Exec(`
UPDATE c2_sessions SET bytes_in=$2, bytes_out=$3, last_active_at=$4
WHERE id=$1 AND status='active'`, id, bytesIn, bytesOut, lastActive)
	return err
}

// SetC2SessionLease persists the advisory last-writer hint.
func (d *DB) SetC2SessionLease(id int64, holder string) error {
	_, err := d.Exec(`UPDATE c2_sessions SET lease_holder=$2 WHERE id=$1`, id, holder)
	return err
}

// SetC2SessionOrigin persists the explicit triage origin.
func (d *DB) SetC2SessionOrigin(id int64, origin string) error {
	_, err := d.Exec(`UPDATE c2_sessions SET origin=$2 WHERE id=$1`, id, origin)
	return err
}

// SetC2SessionAsset links/replaces (nil unlinks) the session asset.
func (d *DB) SetC2SessionAsset(id int64, assetID *int64) error {
	_, err := d.Exec(`UPDATE c2_sessions SET asset_id=$2 WHERE id=$1`, id, assetID)
	return err
}

// SetC2SessionFoothold links/unlinks the session foothold.
func (d *DB) SetC2SessionFoothold(id int64, footholdID *int64) error {
	_, err := d.Exec(`UPDATE c2_sessions SET foothold_id=$2 WHERE id=$1`, id, footholdID)
	return err
}

// SetC2SessionHint updates the operator-supplied hostname hint.
func (d *DB) SetC2SessionHint(id int64, hint string) error {
	_, err := d.Exec(`UPDATE c2_sessions SET peer_hostname_hint=$2 WHERE id=$1`, id, hint)
	return err
}

// SetC2SessionTranscriptPath records the transcript file path.
func (d *DB) SetC2SessionTranscriptPath(id int64, path string) error {
	_, err := d.Exec(`UPDATE c2_sessions SET transcript_path=$2 WHERE id=$1`, id, path)
	return err
}

// C2AttachFindings links one or more findings to a session (idempotent).
func (d *DB) C2AttachFindings(sessionID int64, findingIDs []int64) error {
	for _, fid := range findingIDs {
		if _, err := d.Exec(`INSERT INTO c2_session_findings(session_id, finding_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, sessionID, fid); err != nil {
			return err
		}
	}
	return nil
}

// C2DetachFindings removes the given session-finding links.
func (d *DB) C2DetachFindings(sessionID int64, findingIDs []int64) error {
	for _, fid := range findingIDs {
		if _, err := d.Exec(`DELETE FROM c2_session_findings WHERE session_id=$1 AND finding_id=$2`, sessionID, fid); err != nil {
			return err
		}
	}
	return nil
}

// C2SessionFindingIDs returns the linked finding ids ascending.
func (d *DB) C2SessionFindingIDs(sessionID int64) ([]int64, error) {
	rows, err := d.Query(`SELECT finding_id FROM c2_session_findings WHERE session_id=$1 ORDER BY finding_id`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// C2TaskAssetInScope reports whether assetID belongs to taskID's scope.
func (d *DB) C2TaskAssetInScope(taskID, assetID int64) (bool, error) {
	var ok bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM assets WHERE id=$2 AND $1=ANY(task_ids))`, taskID, assetID).Scan(&ok)
	return ok, err
}

// C2AssetExists reports whether an asset row exists.
func (d *DB) C2AssetExists(assetID int64) (bool, error) {
	var ok bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1)`, assetID).Scan(&ok)
	return ok, err
}

// MarkStaleC2Sessions closes all active sessions left over from a previous
// process. Best-effort audit/UI metadata; live runtime state is never resumed.
func (d *DB) MarkStaleC2Sessions(reason string) (int64, error) {
	if !validC2CloseReason(reason) {
		reason = "server_restart"
	}
	res, err := d.Exec(`
UPDATE c2_sessions SET status='closed', close_reason=$1, closed_at=now()
WHERE status='active'`, reason)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CreateC2Finding inserts a pending same-task finding and links it to the C2
// session atomically, so a failed link never leaves an unlinked orphan finding.
func (d *DB) CreateC2Finding(taskID, sessionID int64, vulnclass, name, severity, summary, evidence, worker string, assetIDs []int64) (int64, error) {
	aidsJSON, err := json.Marshal(assetIDs)
	if err != nil {
		return 0, err
	}
	if assetIDs == nil {
		aidsJSON = []byte("[]")
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var id int64
	if err := tx.QueryRow(`
INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids)
VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
		taskID, vulnclass, name, severity, summary, evidence, worker, string(aidsJSON)).Scan(&id); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`INSERT INTO c2_session_findings(session_id, finding_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, sessionID, id); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}
