package db

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func c2TestTask(t *testing.T, d *DB, desc string) *Task {
	t.Helper()
	task, err := d.CreateTask(desc, "goal "+desc, nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask(%q): %v", desc, err)
	}
	return task
}

func TestC2SchemaIdempotentAndConstraints(t *testing.T) {
	d, _ := openFreshVaultDBWithDSN(t)
	vault, err := initCredentialVault(t.TempDir(), d, testVaultGetenv)
	if err != nil {
		t.Fatal(err)
	}
	d.SetCredentialVault(vault)
	if err := d.SetBool(SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := d.Exec(schemaSQL); err != nil {
			t.Fatalf("schema re-apply #%d: %v", i+1, err)
		}
	}

	t1 := c2TestTask(t, d, "c2-schema-1")
	t2 := c2TestTask(t, d, "c2-schema-2")
	t3 := c2TestTask(t, d, "c2-schema-3")

	// Task creation issued active tokens for both tasks.
	for _, id := range []int64{t1.ID, t2.ID, t3.ID} {
		st, err := d.C2TaskTokenStatus(id)
		if err != nil || st.Status != "active" || len(st.Hash) != 64 {
			t.Fatalf("task %d token status = %+v err=%v", id, st, err)
		}
	}
	// Hash length/format constraint.
	if _, err := d.Exec(`UPDATE c2_task_tokens SET token_hash='abc' WHERE task_id=$1`, t3.ID); err == nil {
		t.Fatal("short token_hash accepted")
	}
	// Ciphertext bound.
	if _, err := d.Exec(`UPDATE c2_task_tokens SET token_ciphertext=$2 WHERE task_id=$1`, t3.ID, strings.Repeat("x", 4097)); err == nil {
		t.Fatal("oversized token_ciphertext accepted")
	}
	// Unique active token hash across tasks.
	if _, err := d.Exec(`UPDATE c2_task_tokens SET token_hash=(SELECT token_hash FROM c2_task_tokens WHERE task_id=$1) WHERE task_id=$2`, t1.ID, t2.ID); err == nil {
		t.Fatal("duplicate token_hash accepted")
	}

	// Per-task max_sessions CHECK and API validation.
	if n, err := d.GetC2TaskMaxSessions(t1.ID); err != nil || n != C2DefaultMaxSessions {
		t.Fatalf("default max_sessions = %d err=%v", n, err)
	}
	if _, err := d.Exec(`INSERT INTO c2_task_settings(task_id, max_sessions) VALUES ($1, 0)`, t1.ID); err == nil {
		t.Fatal("max_sessions=0 accepted")
	}
	if _, err := d.Exec(`INSERT INTO c2_task_settings(task_id, max_sessions) VALUES ($1, 17)`, t2.ID); err == nil {
		t.Fatal("max_sessions=17 accepted")
	}
	if err := d.SetC2TaskMaxSessions(t1.ID, 0); err == nil || !strings.Contains(err.Error(), "between 1 and 16") {
		t.Fatalf("SetC2TaskMaxSessions(0) err=%v", err)
	}
	if err := d.SetC2TaskMaxSessions(t1.ID, C2MaxSessionsLimit+1); err == nil {
		t.Fatal("SetC2TaskMaxSessions(17) accepted")
	}
	if err := d.SetC2TaskMaxSessions(t1.ID, 1); err != nil {
		t.Fatal(err)
	}
	if err := d.SetC2TaskMaxSessions(t1.ID, C2MaxSessionsLimit); err != nil {
		t.Fatal(err)
	}
	if n, _ := d.GetC2TaskMaxSessions(t1.ID); n != C2MaxSessionsLimit {
		t.Fatalf("max_sessions = %d", n)
	}
	if err := d.SetC2TaskMaxSessions(0, 4); !errors.Is(err, ErrC2TaskNotFound) {
		t.Fatalf("missing task err=%v", err)
	}
	if _, err := d.Exec(`INSERT INTO c2_task_settings(task_id, max_sessions) VALUES ($1, 3)`, int64(99999999)); err == nil {
		t.Fatal("settings FK not enforced")
	}

	// Session defaults and CHECK constraints.
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type, ip, task_ids) VALUES ('ip', '10.0.0.9', ARRAY[$1::bigint]) RETURNING id`, t1.ID).Scan(&assetID); err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	var footholdID int64
	if err := d.QueryRow(`INSERT INTO footholds(task_id, asset_id, label) VALUES ($1,$2,'h1') RETURNING id`, t1.ID, assetID).Scan(&footholdID); err != nil {
		t.Fatalf("insert foothold: %v", err)
	}
	row, err := d.CreateC2Session(t1.ID, "203.0.113.5:5555", "")
	if err != nil {
		t.Fatalf("CreateC2Session: %v", err)
	}
	if row.Channel != "shell.raw" || row.Origin != "unknown" || row.Status != "active" || row.LeaseHolder != "" || row.ClosedAt != nil || row.CloseReason != "" {
		t.Fatalf("unexpected session defaults: %+v", row)
	}
	badInserts := []struct {
		name string
		sql  string
		args []any
	}{
		{"bad channel", `INSERT INTO c2_sessions(task_id, channel) VALUES ($1,'shell.bad')`, []any{t1.ID}},
		{"bad origin", `INSERT INTO c2_sessions(task_id, origin) VALUES ($1,'magic')`, []any{t1.ID}},
		{"bad status", `INSERT INTO c2_sessions(task_id, status) VALUES ($1,'paused')`, []any{t1.ID}},
		{"bad close_reason", `INSERT INTO c2_sessions(task_id, status, close_reason, closed_at) VALUES ($1,'closed','exploded',now())`, []any{t1.ID}},
		{"bad lease", `INSERT INTO c2_sessions(task_id, lease_holder) VALUES ($1,'root')`, []any{t1.ID}},
		{"closed without closed_at", `INSERT INTO c2_sessions(task_id, status, close_reason) VALUES ($1,'closed','remote_eof')`, []any{t1.ID}},
		{"closed without reason", `INSERT INTO c2_sessions(task_id, status, closed_at) VALUES ($1,'closed',now())`, []any{t1.ID}},
		{"active with reason", `INSERT INTO c2_sessions(task_id, close_reason) VALUES ($1,'remote_eof')`, []any{t1.ID}},
		{"negative bytes", `INSERT INTO c2_sessions(task_id, bytes_in) VALUES ($1,-1)`, []any{t1.ID}},
		{"missing task FK", `INSERT INTO c2_sessions(task_id) VALUES (99999999)`, nil},
	}
	for _, tc := range badInserts {
		if _, err := d.Exec(tc.sql, tc.args...); err == nil {
			t.Fatalf("%s: insert unexpectedly succeeded", tc.name)
		}
	}

	// Asset/foothold FKs are SET NULL.
	if err := d.SetC2SessionAsset(row.ID, &assetID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetC2SessionFoothold(row.ID, &footholdID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
		t.Fatalf("delete asset: %v", err)
	}
	got, err := d.GetC2Session(row.ID)
	if err != nil || got == nil || got.AssetID != nil || got.FootholdID == nil || *got.FootholdID != footholdID {
		t.Fatalf("asset SET NULL failed: %+v err=%v", got, err)
	}
	if _, err := d.Exec(`DELETE FROM footholds WHERE id=$1`, footholdID); err != nil {
		t.Fatalf("delete foothold: %v", err)
	}
	got, _ = d.GetC2Session(row.ID)
	if got == nil || got.FootholdID != nil {
		t.Fatalf("foothold SET NULL failed: %+v", got)
	}

	// Finding links: composite PK, idempotent attach, cascade on finding delete.
	fid, err := d.AddFinding(t1.ID, 0, "sqli", "SQL injection", SeverityHigh, "summary", "evidence", "test", nil)
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	if err := d.C2AttachFindings(row.ID, []int64{fid}); err != nil {
		t.Fatal(err)
	}
	if err := d.C2AttachFindings(row.ID, []int64{fid}); err != nil {
		t.Fatalf("idempotent attach: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO c2_session_findings(session_id, finding_id) VALUES ($1,$2)`, row.ID, fid); err == nil {
		t.Fatal("duplicate composite PK accepted")
	}
	ids, err := d.C2SessionFindingIDs(row.ID)
	if err != nil || len(ids) != 1 || ids[0] != fid {
		t.Fatalf("finding ids = %v err=%v", ids, err)
	}
	if err := d.C2DetachFindings(row.ID, []int64{fid}); err != nil {
		t.Fatal(err)
	}
	if ids, _ = d.C2SessionFindingIDs(row.ID); len(ids) != 0 {
		t.Fatalf("detach failed: %v", ids)
	}
	if err := d.C2AttachFindings(row.ID, []int64{fid}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM findings WHERE id=$1`, fid); err != nil {
		t.Fatalf("delete finding: %v", err)
	}
	if ids, _ = d.C2SessionFindingIDs(row.ID); len(ids) != 0 {
		t.Fatalf("finding delete did not cascade link: %v", ids)
	}
	if s, _ := d.GetC2Session(row.ID); s == nil {
		t.Fatal("session should survive finding delete")
	}
	if _, err := d.Exec(`INSERT INTO c2_session_findings(session_id, finding_id) VALUES ($1, 99999999)`, row.ID); err == nil {
		t.Fatal("finding FK not enforced")
	}

	// Task cascade removes tokens, settings, sessions and links.
	s2, err := d.CreateC2Session(t3.ID, "198.51.100.7:1", "")
	if err != nil {
		t.Fatal(err)
	}
	fid3, err := d.AddFinding(t3.ID, 0, "x", "X", SeverityLow, "", "", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.C2AttachFindings(s2.ID, []int64{fid3}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteTaskCascade(t3.ID, false, true); err != nil {
		t.Fatalf("DeleteTaskCascade: %v", err)
	}
	for _, q := range []struct {
		name string
		sql  string
	}{
		{"tokens", `SELECT count(*) FROM c2_task_tokens WHERE task_id=$1`},
		{"settings", `SELECT count(*) FROM c2_task_settings WHERE task_id=$1`},
		{"sessions", `SELECT count(*) FROM c2_sessions WHERE task_id=$1`},
	} {
		var n int
		if err := d.QueryRow(q.sql, t3.ID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("task cascade %s count=%d err=%v", q.name, n, err)
		}
	}
	var links int
	if err := d.QueryRow(`SELECT count(*) FROM c2_session_findings WHERE session_id=$1`, s2.ID).Scan(&links); err != nil || links != 0 {
		t.Fatalf("session_findings cascade count=%d err=%v", links, err)
	}
}

func TestC2TaskTokenLifecycleAndAAD(t *testing.T) {
	d := openVaultTestDB(t)
	t1 := c2TestTask(t, d, "c2-token-1")
	t2 := c2TestTask(t, d, "c2-token-2")

	st, err := d.C2TaskTokenStatus(t1.ID)
	if err != nil || st.Status != "active" || len(st.Hash) != 64 {
		t.Fatalf("status = %+v err=%v", st, err)
	}
	token1, err := d.GetC2TaskToken(t1.ID)
	if err != nil {
		t.Fatalf("GetC2TaskToken: %v", err)
	}
	if !strings.HasPrefix(token1, "c2t_") || len(token1) < 40 || len(token1) > 512 {
		t.Fatalf("token shape = %q", token1)
	}
	if st.Hash != C2TokenHash(token1) {
		t.Fatalf("stored hash does not match token")
	}
	token1b, err := d.GetC2TaskToken(t1.ID)
	if err != nil || token1b != token1 {
		t.Fatalf("GetC2TaskToken not idempotent: %q vs %q err=%v", token1, token1b, err)
	}
	// At rest: ciphertext envelope only; plaintext token absent from DB columns.
	var cipher, hash string
	if err := d.QueryRow(`SELECT token_ciphertext, token_hash FROM c2_task_tokens WHERE task_id=$1`, t1.ID).Scan(&cipher, &hash); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cipher, "enc:v1:") || strings.Contains(cipher, token1) || hash == token1 {
		t.Fatalf("token not sealed at rest: cipher=%q hash=%q", cipher, hash)
	}

	// Lookup by hash resolves active tokens after lowercase normalization.
	if id, err := d.LookupC2TaskByTokenHash(strings.ToUpper(C2TokenHash(token1))); err != nil || id != t1.ID {
		t.Fatalf("LookupC2TaskByTokenHash = %d err=%v", id, err)
	}
	if _, err := d.LookupC2TaskByTokenHash("not-a-hash"); !errors.Is(err, ErrC2TokenInvalid) {
		t.Fatalf("short hash err=%v", err)
	}
	if _, err := d.LookupC2TaskByTokenHash(strings.Repeat("0", 64)); !errors.Is(err, ErrC2TokenInvalid) {
		t.Fatalf("unknown hash err=%v", err)
	}

	// Regenerate rotates token and hash.
	token2, err := d.GenerateC2TaskToken(t1.ID)
	if err != nil {
		t.Fatalf("GenerateC2TaskToken: %v", err)
	}
	if token2 == token1 {
		t.Fatal("regenerate returned same token")
	}
	if _, err := d.LookupC2TaskByTokenHash(C2TokenHash(token1)); !errors.Is(err, ErrC2TokenInvalid) {
		t.Fatalf("old token still valid: %v", err)
	}
	if id, err := d.LookupC2TaskByTokenHash(C2TokenHash(token2)); err != nil || id != t1.ID {
		t.Fatalf("new token lookup = %d err=%v", id, err)
	}
	if got, err := d.GetC2TaskToken(t1.ID); err != nil || got != token2 {
		t.Fatalf("Get after regenerate = %q err=%v", got, err)
	}

	// AAD binding: moving task1's ciphertext to task2 must fail decryption.
	cipher1 := ""
	if err := d.QueryRow(`SELECT token_ciphertext FROM c2_task_tokens WHERE task_id=$1`, t1.ID).Scan(&cipher1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE c2_task_tokens SET token_ciphertext=$2 WHERE task_id=$1`, t2.ID, cipher1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetC2TaskToken(t2.ID); !errors.Is(err, ErrC2TokenDecrypt) {
		t.Fatalf("cross-task ciphertext swap err=%v", err)
	}
	// Tampered ciphertext fails decryption.
	if _, err := d.GenerateC2TaskToken(t2.ID); err != nil {
		t.Fatal(err)
	}
	var cipher2 string
	if err := d.QueryRow(`SELECT token_ciphertext FROM c2_task_tokens WHERE task_id=$1`, t2.ID).Scan(&cipher2); err != nil {
		t.Fatal(err)
	}
	tampered := cipher2[:len(cipher2)-2] + "AA"
	if tampered == cipher2 {
		tampered = cipher2[:len(cipher2)-2] + "BB"
	}
	if _, err := d.Exec(`UPDATE c2_task_tokens SET token_ciphertext=$2 WHERE task_id=$1`, t2.ID, tampered); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetC2TaskToken(t2.ID); !errors.Is(err, ErrC2TokenDecrypt) {
		t.Fatalf("tampered ciphertext err=%v", err)
	}
	// Hash/ciphertext mismatch fails decryption.
	if _, err := d.GenerateC2TaskToken(t2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE c2_task_tokens SET token_hash=$2 WHERE task_id=$1`, t2.ID, C2TokenHash("c2t_wrong")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetC2TaskToken(t2.ID); !errors.Is(err, ErrC2TokenDecrypt) {
		t.Fatalf("hash mismatch err=%v", err)
	}

	// Revoke clears material, makes lookup invalid, and is not resurrected by Ensure.
	if err := d.RevokeC2TaskToken(t1.ID); err != nil {
		t.Fatalf("RevokeC2TaskToken: %v", err)
	}
	if st, _ := d.C2TaskTokenStatus(t1.ID); st.Status != "revoked" || st.Hash != "" {
		t.Fatalf("status after revoke = %+v", st)
	}
	if _, err := d.GetC2TaskToken(t1.ID); !errors.Is(err, ErrC2TokenRevoked) {
		t.Fatalf("Get after revoke err=%v", err)
	}
	if status, err := d.EnsureC2TaskToken(t1.ID); err != nil || status != "revoked" {
		t.Fatalf("Ensure after revoke status=%q err=%v", status, err)
	}
	if _, err := d.LookupC2TaskByTokenHash(C2TokenHash(token2)); !errors.Is(err, ErrC2TokenInvalid) {
		t.Fatalf("revoked token lookup err=%v", err)
	}
	if err := d.RevokeC2TaskToken(t1.ID); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	// Regenerate after revoke yields an active token again.
	token3, err := d.GenerateC2TaskToken(t1.ID)
	if err != nil || token3 == "" {
		t.Fatalf("regenerate after revoke: %q err=%v", token3, err)
	}
	if st, _ := d.C2TaskTokenStatus(t1.ID); st.Status != "active" {
		t.Fatalf("status after post-revoke regenerate = %+v", st)
	}

	// Missing task handlers.
	if _, err := d.EnsureC2TaskToken(99999999); !errors.Is(err, ErrC2TaskNotFound) {
		t.Fatalf("Ensure missing task err=%v", err)
	}
	if _, err := d.GenerateC2TaskToken(99999999); !errors.Is(err, ErrC2TaskNotFound) {
		t.Fatalf("Generate missing task err=%v", err)
	}
	if err := d.RevokeC2TaskToken(99999999); !errors.Is(err, ErrC2TaskNotFound) {
		t.Fatalf("Revoke missing task err=%v", err)
	}

	// Soft-deleted task tokens no longer resolve.
	token2b, err := d.GenerateC2TaskToken(t2.ID)
	if err != nil {
		t.Fatalf("repair t2 token: %v", err)
	}
	if id, err := d.LookupC2TaskByTokenHash(C2TokenHash(token2b)); err != nil || id != t2.ID {
		t.Fatalf("t2 token lookup = %d err=%v", id, err)
	}
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, t2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.LookupC2TaskByTokenHash(C2TokenHash(token2b)); !errors.Is(err, ErrC2TokenInvalid) {
		t.Fatalf("soft-deleted token lookup err=%v", err)
	}
	if err := d.SetC2TaskMaxSessions(t2.ID, 4); !errors.Is(err, ErrC2TaskNotFound) {
		t.Fatalf("soft-deleted task settings err=%v", err)
	}
	if _, err := d.GetC2TaskToken(t2.ID); !errors.Is(err, ErrC2TaskNotFound) {
		t.Fatalf("soft-deleted task token get err=%v", err)
	}

	// Archived tasks (archive compaction sets both archived_at and deleted_at)
	// keep their C2 token resolvable until final archive deletion removes the row.
	if _, err := d.Exec(`UPDATE tasks SET archived_at=now() WHERE id=$1`, t2.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.C2TaskExists(t2.ID); err != nil || !ok {
		t.Fatalf("archived C2TaskExists = %v err=%v", ok, err)
	}
	if id, err := d.LookupC2TaskByTokenHash(C2TokenHash(token2b)); err != nil || id != t2.ID {
		t.Fatalf("archived token lookup = %d err=%v", id, err)
	}
	if got, err := d.GetC2TaskToken(t2.ID); err != nil || got != token2b {
		t.Fatalf("archived task token get err=%v match=%v", err, got == token2b)
	}
	if err := d.SetC2TaskMaxSessions(t2.ID, 4); err != nil {
		t.Fatalf("archived task settings: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, t2.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.C2TaskExists(t2.ID); err != nil || ok {
		t.Fatalf("hard-deleted C2TaskExists = %v err=%v", ok, err)
	}
	if _, err := d.LookupC2TaskByTokenHash(C2TokenHash(token2b)); !errors.Is(err, ErrC2TokenInvalid) {
		t.Fatalf("hard-deleted task token lookup err=%v", err)
	}

	// Master key unavailable fails closed.
	d.SetCredentialVault(nil)
	if _, err := d.GenerateC2TaskToken(t1.ID); !errors.Is(err, ErrC2MasterKey) {
		t.Fatalf("Generate without vault err=%v", err)
	}
	if _, err := d.GetC2TaskToken(t1.ID); !errors.Is(err, ErrC2MasterKey) {
		t.Fatalf("Get without vault err=%v", err)
	}
	if err := d.RevokeC2TaskToken(t1.ID); err != nil {
		t.Fatalf("Revoke without vault: %v", err)
	}
	vault, err := initCredentialVault(t.TempDir(), d, testVaultGetenv)
	if err != nil {
		t.Fatal(err)
	}
	d.SetCredentialVault(vault)
}

func TestC2TaskCreationBestEffortAndLazyBackfill(t *testing.T) {
	d, _ := openFreshVaultDBWithDSN(t) // no vault yet
	task := c2TestTask(t, d, "c2-backfill")
	if st, err := d.C2TaskTokenStatus(task.ID); err != nil || st.Status != "missing" {
		t.Fatalf("expected missing token without vault, got %+v err=%v", st, err)
	}
	if _, err := d.GetC2TaskToken(task.ID); !errors.Is(err, ErrC2MasterKey) {
		t.Fatalf("Get without vault err=%v", err)
	}
	vault, err := initCredentialVault(t.TempDir(), d, testVaultGetenv)
	if err != nil {
		t.Fatal(err)
	}
	d.SetCredentialVault(vault)
	status, err := d.EnsureC2TaskToken(task.ID)
	if err != nil || status != "active" {
		t.Fatalf("lazy backfill status=%q err=%v", status, err)
	}
	token, err := d.GetC2TaskToken(task.ID)
	if err != nil || !strings.HasPrefix(token, "c2t_") {
		t.Fatalf("backfilled token=%q err=%v", token, err)
	}
	if id, err := d.LookupC2TaskByTokenHash(C2TokenHash(token)); err != nil || id != task.ID {
		t.Fatalf("backfilled token lookup = %d err=%v", id, err)
	}
	// Ensure is idempotent once active.
	status, err = d.EnsureC2TaskToken(task.ID)
	if err != nil || status != "active" {
		t.Fatalf("second Ensure status=%q err=%v", status, err)
	}
	if token2, _ := d.GetC2TaskToken(task.ID); token2 != token {
		t.Fatal("Ensure rotated an existing token")
	}
}

func TestC2SessionDBOperations(t *testing.T) {
	d := openVaultTestDB(t)
	t1 := c2TestTask(t, d, "c2-sessions-1")
	t2 := c2TestTask(t, d, "c2-sessions-2")
	now := time.Now().UTC().Truncate(time.Microsecond)

	s1, err := d.CreateC2Session(t1.ID, "192.0.2.10:4000", "/tmp/fake-transcript")
	if err != nil {
		t.Fatalf("CreateC2Session: %v", err)
	}
	if s1.ID == 0 || s1.TaskID != t1.ID || s1.TranscriptPath != "/tmp/fake-transcript" {
		t.Fatalf("created session = %+v", s1)
	}
	s2, err := d.CreateC2Session(t1.ID, "192.0.2.11:4001", "")
	if err != nil {
		t.Fatal(err)
	}
	s3, err := d.CreateC2Session(t2.ID, "192.0.2.12:4002", "")
	if err != nil {
		t.Fatal(err)
	}

	if got, err := d.GetC2Session(s1.ID); err != nil || got == nil || got.ID != s1.ID {
		t.Fatalf("GetC2Session = %+v err=%v", got, err)
	}
	if got, err := d.GetC2Session(99999999); err != nil || got != nil {
		t.Fatalf("missing GetC2Session = %+v err=%v", got, err)
	}
	all, err := d.ListC2Sessions(nil, 10)
	if err != nil || len(all) != 3 || all[0].ID != s3.ID {
		t.Fatalf("ListC2Sessions all = %d err=%v", len(all), err)
	}
	filtered, err := d.ListC2Sessions(&t1.ID, 10)
	if err != nil || len(filtered) != 2 {
		t.Fatalf("ListC2Sessions task = %d err=%v", len(filtered), err)
	}
	limited, err := d.ListC2Sessions(nil, 1)
	if err != nil || len(limited) != 1 {
		t.Fatalf("ListC2Sessions limit = %d err=%v", len(limited), err)
	}

	// Activity flush updates active rows only.
	if err := d.FlushC2SessionActivity(s1.ID, 11, 22, now); err != nil {
		t.Fatal(err)
	}
	got, _ := d.GetC2Session(s1.ID)
	if got.BytesIn != 11 || got.BytesOut != 22 || !got.LastActiveAt.Equal(now) {
		t.Fatalf("activity not persisted: %+v", got)
	}
	// Metadata updates.
	if err := d.SetC2SessionLease(s1.ID, "agent"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetC2SessionOrigin(s1.ID, "manual"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetC2SessionHint(s1.ID, "web-01.example"); err != nil {
		t.Fatal(err)
	}
	aid := int64(123)
	if err := d.SetC2SessionAsset(s1.ID, &aid); err == nil {
		// FK violation expected because asset 123 does not exist.
		t.Fatal("asset FK not enforced")
	}
	if err := d.SetC2SessionAsset(s1.ID, nil); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetC2Session(s1.ID)
	if got.LeaseHolder != "agent" || got.Origin != "manual" || got.PeerHostnameHint != "web-01.example" || got.AssetID != nil {
		t.Fatalf("metadata update failed: %+v", got)
	}
	if err := d.SetC2SessionOrigin(s1.ID, "not-an-origin"); err == nil {
		t.Fatal("invalid origin accepted by DB")
	}
	if err := d.SetC2SessionLease(s1.ID, "root"); err == nil {
		t.Fatal("invalid lease accepted by DB")
	}

	// Close validation and idempotence.
	if err := d.CloseC2Session(s1.ID, "bogus", 0, 0); err == nil {
		t.Fatal("invalid close reason accepted")
	}
	if err := d.CloseC2Session(s1.ID, "remote_eof", 33, 44); err != nil {
		t.Fatalf("CloseC2Session: %v", err)
	}
	got, _ = d.GetC2Session(s1.ID)
	if got.Status != "closed" || got.CloseReason != "remote_eof" || got.ClosedAt == nil || got.BytesIn != 33 || got.BytesOut != 44 {
		t.Fatalf("closed session = %+v", got)
	}
	// Flushing on closed rows leaves counters unchanged.
	if err := d.FlushC2SessionActivity(s1.ID, 999, 999, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetC2Session(s1.ID)
	if got.BytesIn != 33 || got.BytesOut != 44 {
		t.Fatalf("closed session counters changed: %+v", got)
	}
	// Closing an already closed row is a no-op.
	if err := d.CloseC2Session(s1.ID, "operator_closed", 1, 1); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetC2Session(s1.ID)
	if got.CloseReason != "remote_eof" || got.BytesIn != 33 {
		t.Fatalf("second close overwrote: %+v", got)
	}
	// Every documented close reason is accepted by the DB.
	for _, reason := range []string{"remote_eof", "idle_timeout", "listener_stopped", "task_deleted", "sandbox_lost", "operator_closed", "agent_closed", "server_restart"} {
		s, err := d.CreateC2Session(t1.ID, "", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CloseC2Session(s.ID, reason, 0, 0); err != nil {
			t.Fatalf("close reason %q: %v", reason, err)
		}
	}
	// Stale sweep closes active rows with server_restart.
	s4, err := d.CreateC2Session(t1.ID, "", "")
	if err != nil {
		t.Fatal(err)
	}
	n, err := d.MarkStaleC2Sessions("server_restart")
	if err != nil || n < 1 {
		t.Fatalf("MarkStaleC2Sessions n=%d err=%v", n, err)
	}
	got, _ = d.GetC2Session(s4.ID)
	if got.Status != "closed" || got.CloseReason != "server_restart" || got.ClosedAt == nil {
		t.Fatalf("stale session = %+v", got)
	}
	// Invalid reason falls back to server_restart.
	if _, err := d.MarkStaleC2Sessions("nonsense"); err != nil {
		t.Fatalf("fallback sweep: %v", err)
	}
	// Need at least one session from task2 for deletion cascade check below.
	if got, _ := d.GetC2Session(s2.ID); got.TaskID != t1.ID || got.ID != s2.ID {
		t.Fatalf("s2 mismatch: %+v", got)
	}
	if got, _ := d.GetC2Session(s3.ID); got.TaskID != t2.ID {
		t.Fatalf("s3 mismatch: %+v", got)
	}
}
