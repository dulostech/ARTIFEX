package db

import "testing"

func TestSandboxHostsForConversationC2TaskBinding(t *testing.T) {
	d, _ := openFreshVaultDBWithDSN(t)
	tk, err := d.CreateTask("c2-sandbox-scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if _, err := d.Assets().AddAgentScope(tk.ID, "ip", "198.51.100.10", "c2 lab target", "manual"); err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}

	// Task-only binding (the AI validator/operator conversation before a live
	// session exists) inherits the task's asset/scope hosts.
	conv, err := d.CreateConversationWithC2("pentest", "C2 validator", nil, nil, nil, &tk.ID)
	if err != nil {
		t.Fatalf("CreateConversationWithC2: %v", err)
	}
	hosts, err := d.SandboxHostsForConversation(conv.ID)
	if err != nil {
		t.Fatalf("SandboxHostsForConversation: %v", err)
	}
	found := false
	for _, h := range hosts {
		if h == "198.51.100.10/32" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("task-bound C2 conversation hosts = %v, want 198.51.100.10/32", hosts)
	}

	// A session-bound C2 conversation with the same task also inherits the scope
	// even if c2_task_id is absent (legacy/session-only rows).
	var sid int64
	if err := d.QueryRow(`INSERT INTO c2_sessions(task_id) VALUES ($1) RETURNING id`, tk.ID).Scan(&sid); err != nil {
		t.Fatalf("insert c2 session: %v", err)
	}
	if _, err := d.Exec(`UPDATE conversations SET c2_task_id=NULL, c2_session_id=$2 WHERE id=$1`, conv.ID, sid); err != nil {
		t.Fatal(err)
	}
	hosts, err = d.SandboxHostsForConversation(conv.ID)
	if err != nil {
		t.Fatalf("SandboxHostsForConversation session-only: %v", err)
	}
	found = false
	for _, h := range hosts {
		if h == "198.51.100.10/32" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("session-only C2 conversation hosts = %v, want 198.51.100.10/32", hosts)
	}

	// An unbound conversation and a missing conversation id return no hosts and
	// no error (the sandbox scope caller treats absent scope as empty).
	plain, err := d.CreateConversationWithC2("pentest", "plain", nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("CreateConversationWithC2 plain: %v", err)
	}
	if hosts, err := d.SandboxHostsForConversation(plain.ID); err != nil || len(hosts) != 0 {
		t.Fatalf("unbound conversation hosts = %v err=%v", hosts, err)
	}
	if hosts, err := d.SandboxHostsForConversation(99999999); err != nil || len(hosts) != 0 {
		t.Fatalf("missing conversation hosts = %v err=%v", hosts, err)
	}
}
