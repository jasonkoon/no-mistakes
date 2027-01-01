package db

import "testing"

func TestRexSessionIsImmutableAndRunBound(t *testing.T) {
	d := openTestDB(t)
	repo, err := d.InsertRepo("/tmp/rex-repo", "https://example.com/org/repo.git", "main")
	if err != nil {
		t.Fatal(err)
	}

	pinned, err := d.InsertRunWithRexSession(repo.ID, "feat", "head-1", "base-1", nil, "", "", "", "", false, nil, RunPRText{}, nil, nil, nil, "session:01a2-work")
	if err != nil {
		t.Fatalf("InsertRunWithRexSession: %v", err)
	}
	if pinned.RexSession == nil || *pinned.RexSession != "session:01a2-work" {
		t.Fatalf("inserted RexSession = %v, want session:01a2-work", pinned.RexSession)
	}

	reloaded, err := d.GetRun(pinned.ID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if reloaded.RexSession == nil || *reloaded.RexSession != "session:01a2-work" {
		t.Fatalf("reloaded RexSession = %v, want session:01a2-work", reloaded.RexSession)
	}

	if _, err := d.sql.Exec(`UPDATE runs SET rex_session = 'session:other' WHERE id = ?`, pinned.ID); err == nil {
		t.Fatal("expected runs_rex_session_immutable trigger to reject UPDATE")
	}

	unset, err := d.InsertRun(repo.ID, "other", "head-2", "base-2")
	if err != nil {
		t.Fatalf("InsertRun: %v", err)
	}
	if unset.RexSession != nil {
		t.Fatalf("plain run RexSession = %v, want nil", unset.RexSession)
	}
	if _, err := d.sql.Exec(`UPDATE runs SET rex_session = 'session:late' WHERE id = ?`, unset.ID); err == nil {
		t.Fatal("expected runs_rex_session_immutable trigger to reject late binding")
	}
}
