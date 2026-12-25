package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/sebastianmkk/artifex/db"
)

func TestC2SessionAPIsLinkageAndTriage(t *testing.T) {
	e := newC2TestEnv(t)
	port := e.configureAndStart(t)
	task1 := e.createTask(t, "c2-link-1")
	task2 := e.createTask(t, "c2-link-2")
	token1 := e.taskToken(t, task1.N)
	conn, sid := e.handshakeSession(t, port, token1)
	defer conn.Close()
	sidStr := fmtInt(sid)
	base := "/api/c2/sessions/" + sidStr

	// List and detail defaults.
	var list struct {
		Sessions []map[string]any `json:"sessions"`
		Count    int              `json:"count"`
	}
	w := e.req("GET", "/api/c2/sessions?task_id="+task1.ID, "")
	e.mustJSON(w, 200, &list)
	if list.Count != 1 || len(list.Sessions) != 1 {
		t.Fatalf("list sessions = %+v", list)
	}
	sess := list.Sessions[0]
	if sess["origin"] != "unknown" || sess["status"] != "active" || sess["channel"] != "shell.raw" ||
		sess["unlinked_asset"] != true || sess["pending_triage"] != true || sess["live"] != true {
		t.Fatalf("session DTO defaults = %v", sess)
	}
	w = e.req("GET", base, "")
	var detail map[string]any
	e.mustJSON(w, 200, &detail)
	if detail["id"].(float64) != float64(sid) || detail["origin"] != "unknown" || detail["unlinked_asset"] != true {
		t.Fatalf("session detail = %v", detail)
	}
	// List validation.
	for _, q := range []struct {
		url   string
		code  int
		field string
	}{
		{"/api/c2/sessions?task_id=abc", 400, "task_id"},
		{"/api/c2/sessions?limit=0", 400, "limit"},
		{"/api/c2/sessions?limit=1001", 400, "limit"},
	} {
		w = e.req("GET", q.url, "")
		if w.Code != q.code {
			t.Fatalf("%s code=%d", q.url, w.Code)
		}
		var f map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &f)
		if f["field"] != q.field {
			t.Fatalf("%s field=%v", q.url, f["field"])
		}
	}
	w = e.req("GET", "/api/c2/sessions/abc", "")
	if w.Code != 400 {
		t.Fatalf("bad session id code=%d", w.Code)
	}
	w = e.req("GET", "/api/c2/sessions/99999999", "")
	if w.Code != 404 {
		t.Fatalf("missing session code=%d", w.Code)
	}

	// Hints: valid, over-long, control characters.
	w = e.req("POST", base+"/hints", `{"peer_hostname_hint":"web-01.example"}`)
	e.mustJSON(w, 200, &detail)
	if detail["peer_hostname_hint"] != "web-01.example" {
		t.Fatalf("hint = %v", detail["peer_hostname_hint"])
	}
	longHint := strings.Repeat("a", 256)
	w = e.req("POST", base+"/hints", fmt.Sprintf(`{"peer_hostname_hint":%q}`, longHint))
	if w.Code != 400 {
		t.Fatalf("long hint code=%d", w.Code)
	}
	var ferr map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &ferr)
	if ferr["field"] != "peer_hostname_hint" {
		t.Fatalf("long hint field=%v", ferr["field"])
	}
	if w = e.req("POST", base+"/hints", `{"peer_hostname_hint":"bad\u0007host"}`); w.Code != 400 {
		t.Fatalf("control char hint code=%d body=%s", w.Code, w.Body.String())
	}
	// 255 runes accepted.
	maxHint := strings.Repeat("é", 255)
	w = e.req("POST", base+"/hints", fmt.Sprintf(`{"peer_hostname_hint":%q}`, maxHint))
	e.mustJSON(w, 200, nil)

	// Lease: advisory last-writer hint.
	for _, tc := range []struct {
		holder string
		code   int
	}{
		{"browser", 200}, {"agent", 200}, {"", 200}, {"root", 400},
	} {
		w = e.req("POST", base+"/lease", fmt.Sprintf(`{"lease_holder":%q}`, tc.holder))
		if w.Code != tc.code {
			t.Fatalf("lease %q code=%d body=%s", tc.holder, w.Code, w.Body.String())
		}
		if tc.code == 400 {
			_ = json.Unmarshal(w.Body.Bytes(), &ferr)
			if ferr["field"] != "lease_holder" {
				t.Fatalf("lease field=%v", ferr["field"])
			}
		}
	}

	// Assets: create one in scope and one out of scope.
	var asset1, asset2 int64
	if err := e.m.pg.QueryRow(`INSERT INTO assets(type, ip, task_ids) VALUES ('ip','10.10.0.1',ARRAY[$1::bigint]) RETURNING id`, task1.N).Scan(&asset1); err != nil {
		t.Fatal(err)
	}
	if err := e.m.pg.QueryRow(`INSERT INTO assets(type, ip, task_ids) VALUES ('ip','10.10.0.2',ARRAY[$1::bigint]) RETURNING id`, task2.N).Scan(&asset2); err != nil {
		t.Fatal(err)
	}
	w = e.req("POST", base+"/asset", fmt.Sprintf(`{"asset_id":%d}`, asset2))
	if w.Code != 400 {
		t.Fatalf("out-of-scope asset code=%d body=%s", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &ferr)
	if ferr["field"] != "asset_id" || !strings.Contains(strings.ToLower(fmt.Sprint(ferr["error"])), "scope") {
		t.Fatalf("out-of-scope asset error=%v", ferr)
	}
	w = e.req("POST", base+"/asset", `{"asset_id":99999999}`)
	if w.Code != 400 {
		t.Fatalf("missing asset code=%d", w.Code)
	}
	w = e.req("POST", base+"/asset", fmt.Sprintf(`{"asset_id":%d}`, asset1))
	e.mustJSON(w, 200, &detail)
	if detail["asset_id"] == nil || int64(detail["asset_id"].(float64)) != asset1 || detail["unlinked_asset"] != false {
		t.Fatalf("asset link detail = %v", detail)
	}
	w = e.req("POST", base+"/asset", `{"asset_id":null}`)
	e.mustJSON(w, 200, &detail)
	if detail["asset_id"] != nil || detail["unlinked_asset"] != true {
		t.Fatalf("asset unlink detail = %v", detail)
	}

	// Foothold link validates same task and infers asset.
	var foothold1, foothold2 int64
	if err := e.m.pg.QueryRow(`INSERT INTO footholds(task_id, asset_id, label) VALUES ($1,$2,'fh1') RETURNING id`, task1.N, asset1).Scan(&foothold1); err != nil {
		t.Fatal(err)
	}
	if err := e.m.pg.QueryRow(`INSERT INTO footholds(task_id, asset_id, label) VALUES ($1,$2,'fh2') RETURNING id`, task2.N, asset2).Scan(&foothold2); err != nil {
		t.Fatal(err)
	}
	w = e.req("POST", base+"/foothold", fmt.Sprintf(`{"foothold_id":%d}`, foothold2))
	if w.Code != 400 {
		t.Fatalf("cross-task foothold code=%d body=%s", w.Code, w.Body.String())
	}
	w = e.req("POST", base+"/foothold", fmt.Sprintf(`{"foothold_id":%d}`, foothold1))
	e.mustJSON(w, 200, &detail)
	if detail["foothold_id"] == nil || detail["asset_id"] == nil || int64(detail["asset_id"].(float64)) != asset1 {
		t.Fatalf("foothold link did not infer asset: %v", detail)
	}
	// origin=foothold now accepted.
	w = e.req("POST", base+"/origin", `{"origin":"foothold"}`)
	e.mustJSON(w, 200, &detail)
	if detail["origin"] != "foothold" || detail["pending_triage"] != false {
		t.Fatalf("origin foothold detail = %v", detail)
	}
	// Unlinking foothold keeps origin=foothold (warning only); link cannot be
	// re-validated by setting origin again without a foothold.
	w = e.req("POST", base+"/foothold", `{"foothold_id":null}`)
	e.mustJSON(w, 200, &detail)
	if detail["foothold_id"] != nil || detail["origin"] != "foothold" {
		t.Fatalf("unlink foothold detail = %v", detail)
	}
	w = e.req("POST", base+"/origin", `{"origin":"foothold"}`)
	if w.Code != 400 {
		t.Fatalf("origin=foothold without link code=%d body=%s", w.Code, w.Body.String())
	}
	// reset origin to manual/idle flow, then test invalid origin.
	if w = e.req("POST", base+"/origin", `{"origin":"manual"}`); w.Code != 200 {
		t.Fatalf("origin manual code=%d body=%s", w.Code, w.Body.String())
	}
	w = e.req("POST", base+"/origin", `{"origin":"magic"}`)
	if w.Code != 400 {
		t.Fatalf("invalid origin code=%d", w.Code)
	}

	// origin=rce requires a linked same-task finding.
	w = e.req("POST", base+"/origin", `{"origin":"rce"}`)
	if w.Code != 400 {
		t.Fatalf("rce without finding code=%d", w.Code)
	}
	_ = json.Unmarshal(w.Body.Bytes(), &ferr)
	if ferr["field"] != "origin" || !strings.Contains(strings.ToLower(fmt.Sprint(ferr["error"])), "finding") {
		t.Fatalf("rce without finding error=%v", ferr)
	}
	fid1, err := e.m.pg.AddFinding(task1.N, 0, "rce", "RCE", db.SeverityHigh, "s", "e", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid2, err := e.m.pg.AddFinding(task2.N, 0, "rce", "Other", db.SeverityLow, "s", "e", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Cross-task finding attach rejected.
	w = e.req("POST", base+"/findings", fmt.Sprintf(`{"attach":[%d]}`, fid2))
	if w.Code != 400 {
		t.Fatalf("cross-task finding code=%d body=%s", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &ferr)
	if ferr["field"] != "findings" || !strings.Contains(strings.ToLower(fmt.Sprint(ferr["error"])), "same task") {
		t.Fatalf("cross-task finding error=%v", ferr)
	}
	w = e.req("POST", base+"/findings", `{"attach":[99999999]}`)
	if w.Code != 400 {
		t.Fatalf("missing finding code=%d", w.Code)
	}
	w = e.req("POST", base+"/findings", fmt.Sprintf(`{"attach":[%d]}`, fid1))
	e.mustJSON(w, 200, &detail)
	ids := detail["finding_ids"].([]any)
	if len(ids) != 1 || int64(ids[0].(float64)) != fid1 {
		t.Fatalf("finding links = %v", detail["finding_ids"])
	}
	// Idempotent attach.
	w = e.req("POST", base+"/findings", fmt.Sprintf(`{"attach":[%d]}`, fid1))
	e.mustJSON(w, 200, nil)
	// origin=rce now accepted.
	w = e.req("POST", base+"/origin", `{"origin":"rce"}`)
	e.mustJSON(w, 200, &detail)
	if detail["origin"] != "rce" || detail["pending_triage"] != false {
		t.Fatalf("origin rce detail = %v", detail)
	}
	// detach then origin=rce fails re-validation.
	w = e.req("POST", base+"/findings", fmt.Sprintf(`{"detach":[%d]}`, fid1))
	e.mustJSON(w, 200, &detail)
	if len(detail["finding_ids"].([]any)) != 0 {
		t.Fatalf("detach failed: %v", detail["finding_ids"])
	}
	w = e.req("POST", base+"/origin", `{"origin":"rce"}`)
	if w.Code != 400 {
		t.Fatalf("rce after detach code=%d", w.Code)
	}
	// reattach and test create-finding validation and creation.
	_ = e.req("POST", base+"/findings", fmt.Sprintf(`{"attach":[%d]}`, fid1))
	_ = e.req("POST", base+"/asset", fmt.Sprintf(`{"asset_id":%d}`, asset1))
	for _, tc := range []struct {
		body  string
		field string
	}{
		{`{}`, "name"},
		{`{"name":"x","severity":"bogus"}`, "severity"},
		{`{"name":"x","summary":"` + strings.Repeat("s", 64*1024+1) + `"}`, "summary"},
		{`{"name":"x","evidence":"` + strings.Repeat("e", 64*1024+1) + `"}`, "evidence"},
		{`{"name":"x","vulnclass":"` + strings.Repeat("v", 301) + `"}`, "vulnclass"},
	} {
		w = e.req("POST", base+"/create-finding", tc.body)
		if w.Code != 400 {
			t.Fatalf("create-finding %s code=%d body=%s", tc.field, w.Code, w.Body.String())
		}
		_ = json.Unmarshal(w.Body.Bytes(), &ferr)
		if ferr["field"] != tc.field {
			t.Fatalf("create-finding field=%v want %q body=%s", ferr["field"], tc.field, w.Body.String())
		}
	}
	w = e.req("POST", base+"/create-finding", `{"name":"C2 shell","vulnclass":"rce","severity":"high","summary":"summary","evidence":"evidence"}`)
	var created struct {
		SessionID int64  `json:"session_id"`
		FindingID int64  `json:"finding_id"`
		Status    string `json:"status"`
		Linked    bool   `json:"linked"`
	}
	e.mustJSON(w, 200, &created)
	if created.SessionID != sid || created.FindingID == 0 || created.Status != db.FindingPending || !created.Linked {
		t.Fatalf("create-finding response = %+v", created)
	}
	f, err := e.m.pg.GetFinding(created.FindingID)
	if err != nil || f == nil || f.TaskID == nil || *f.TaskID != task1.N || f.Status != db.FindingPending {
		t.Fatalf("created finding = %+v err=%v", f, err)
	}
	var aidJSON string
	if err := e.m.pg.QueryRow(`SELECT asset_ids::text FROM findings WHERE id=$1`, created.FindingID).Scan(&aidJSON); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(aidJSON, fmt.Sprint(asset1)) {
		t.Fatalf("created finding asset_ids = %s want asset %d", aidJSON, asset1)
	}
	w = e.req("GET", base, "")
	e.mustJSON(w, 200, &detail)
	foundNew := false
	for _, v := range detail["finding_ids"].([]any) {
		if int64(v.(float64)) == created.FindingID {
			foundNew = true
		}
	}
	if !foundNew {
		t.Fatalf("create-finding did not link: %v", detail["finding_ids"])
	}
	_ = task2
}
