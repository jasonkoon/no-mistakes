package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kunchenguid/no-mistakes/internal/config"
	"github.com/kunchenguid/no-mistakes/internal/db"
	"github.com/kunchenguid/no-mistakes/internal/git"
	"github.com/kunchenguid/no-mistakes/internal/ipc"
	"github.com/spf13/cobra"
)

func TestRexSessionFlagsPushOptionAndEnvCapture(t *testing.T) {
	for _, cmd := range []*cobra.Command{newAxiRunCmd(), newRerunCmd()} {
		if err := cmd.ParseFlags([]string{"--rex-session", "session:01a2-work"}); err != nil {
			t.Fatalf("%s ParseFlags: %v", cmd.Name(), err)
		}
		got, explicit, err := rexSessionFromFlags(cmd, config.DefaultGlobalConfig())
		if err != nil || !explicit || got != "session:01a2-work" {
			t.Fatalf("%s rexSessionFromFlags = (%q, %v, %v)", cmd.Name(), got, explicit, err)
		}
	}

	// Reject empty or control-character --rex-session.
	for _, bad := range []string{"", "   ", "bad\nsession"} {
		cmd := newAxiRunCmd()
		if err := cmd.ParseFlags([]string{"--rex-session", bad}); err != nil {
			t.Fatalf("ParseFlags(%q): %v", bad, err)
		}
		if _, _, err := rexSessionFromFlags(cmd, config.DefaultGlobalConfig()); err == nil {
			t.Fatalf("expected error for --rex-session=%q", bad)
		}
	}

	// Ambient REX_BLOCK is NOT captured when rex_launcher.enabled is false.
	t.Setenv("REX_SESSION", "")
	t.Setenv("REX_BLOCK", "block:01a2-caller")
	cmd := newAxiRunCmd()
	got, explicit, err := rexSessionFromFlags(cmd, config.DefaultGlobalConfig())
	if err != nil || explicit || got != "" {
		t.Fatalf("disabled ambient capture = (%q, %v, %v), want empty", got, explicit, err)
	}

	// Ambient REX_BLOCK IS captured when rex_launcher.enabled is true and default session is empty.
	enabledCfg := config.DefaultGlobalConfig()
	enabledCfg.RexLauncher.Enabled = true
	got, explicit, err = rexSessionFromFlags(cmd, enabledCfg)
	if err != nil || explicit || got != "block:01a2-caller" {
		t.Fatalf("enabled ambient capture = (%q, %v, %v), want (block:01a2-caller, false, nil)", got, explicit, err)
	}

	// Push option round-trip and conflict rejection.
	encoded := formatRexSessionPushOption("session:01a2-work")
	decoded, err := parseRexSessionPushOptions([]string{encoded})
	if err != nil || decoded != "session:01a2-work" {
		t.Fatalf("parseRexSessionPushOptions = (%q, %v)", decoded, err)
	}
	if _, err := parseRexSessionPushOptions([]string{encoded, formatRexSessionPushOption("session:other")}); err == nil {
		t.Fatal("expected conflicting rex session push options to be refused")
	}
}

func TestRexSessionRefusesOlderDaemonWithoutProbeSupport(t *testing.T) {
	olderDaemonFixture(t, nil, func(srv *ipc.Server) {
		// Deliberately do NOT register MethodProbeRexSession.
	})
	writeGlobalConfig(t, "")
	out, err := executeCmd("axi", "run", "--rex-session", "work", "--intent", "validate")
	if err == nil {
		t.Fatalf("expected older daemon refusal, got output:\n%s", out)
	}
	if !strings.Contains(out, "does not support --rex-session") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

func TestRexSessionActiveRunConflictRefusesExplicitMismatch(t *testing.T) {
	olderDaemonFixture(t, nil, func(srv *ipc.Server) {
		srv.Handle(ipc.MethodProbeRexSession, func(_ context.Context, raw json.RawMessage) (interface{}, error) {
			var p ipc.ProbeRexSessionParams
			_ = json.Unmarshal(raw, &p)
			return &ipc.ProbeRexSessionResult{OK: true, SessionID: "session:new-target"}, nil
		})
		srv.Handle(ipc.MethodGetActiveRun, func(context.Context, json.RawMessage) (interface{}, error) {
			head, _ := git.HeadSHA(context.Background(), ".")
			return &ipc.GetActiveRunResult{Run: &ipc.RunInfo{
				ID:         "run-active",
				Branch:     "main",
				HeadSHA:    head,
				RexSession: "session:existing",
			}}, nil
		})
	})
	writeGlobalConfig(t, "")
	out, err := executeCmd("axi", "run", "--rex-session", "new-target", "--intent", "validate")
	if err == nil {
		t.Fatalf("expected active-run Rex session conflict refusal, got output:\n%s", out)
	}
	if !strings.Contains(out, "different Rex session") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

func TestRexSessionRenderedInStatusAndLaunchReceipt(t *testing.T) {
	pinned := "session:01a2-render"
	run := &db.Run{ID: "run-1", Branch: "feat", Status: "running", HeadSHA: "abc1234", RexSession: &pinned}
	for _, view := range []runView{
		runViewFromDB(run, nil, nil),
		runViewFromIPC(&ipc.RunInfo{ID: run.ID, Branch: run.Branch, Status: run.Status, HeadSHA: run.HeadSHA, RexSession: pinned}),
	} {
		var buf bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&buf)
		emitDoc(cmd, runObjectFieldWithKey("run", view))
		if !strings.Contains(buf.String(), `rex_session: "`+pinned+`"`) {
			t.Fatalf("status render missing rex_session:\n%s", buf.String())
		}
	}

	var receiptBuf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&receiptBuf)
	emitLaunchReceipt(cmd, ipc.LaunchReceipt{
		RunID:                "run-1",
		Disposition:          "created",
		LaunchNonce:          "nonce-1",
		ValidationGeneration: "gen-1",
		Branch:               "feat",
		HeadSHA:              "abc1234",
		SubmittedHeadSHA:     "abc1234",
		IntentDigest:         "deadbeef",
		RexSession:           pinned,
	})
	if !strings.Contains(receiptBuf.String(), `rex_session: "`+pinned+`"`) {
		t.Fatalf("launch receipt missing rex_session:\n%s", receiptBuf.String())
	}
}
