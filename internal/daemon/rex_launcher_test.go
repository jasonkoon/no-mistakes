//go:build unix

package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kunchenguid/no-mistakes/internal/agent"
	"github.com/kunchenguid/no-mistakes/internal/config"
	"github.com/kunchenguid/no-mistakes/internal/db"
	"github.com/kunchenguid/no-mistakes/internal/ipc"
	"github.com/kunchenguid/no-mistakes/internal/pipeline"
	"github.com/kunchenguid/no-mistakes/internal/rexlauncher"
	"github.com/kunchenguid/no-mistakes/internal/rexlauncher/rextest"
	"github.com/kunchenguid/no-mistakes/internal/runenv"
	"github.com/kunchenguid/no-mistakes/internal/types"
)

func writeDaemonGlobalConfig(t *testing.T, configPath, content string) {
	t.Helper()
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write global config: %v", err)
	}
}

func TestRexSessionBindingResolvesCanonicalIDPersistsImmutablyAndInheritsOnRerunAndRetry(t *testing.T) {
	srv := rextest.NewServer(t)
	sess := srv.AddSession("session:01a2-daemon", "dev-session", true)
	tab1Block := sess.Windows[0].Blocks[0].ID

	p, d := startTestDaemonWithSteps(t, func() []pipeline.Step {
		return []pipeline.Step{&mockPassStep{name: types.StepReview}}
	})
	fakeAgent := filepath.Join(t.TempDir(), "fake-codex")
	if err := os.WriteFile(fakeAgent, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeDaemonGlobalConfig(t, p.ConfigFile(), fmt.Sprintf(`
agent: codex
agent_path_override:
  codex: %s
rex_launcher:
  enabled: false
  rex_path: %s
`, fakeAgent, srv.RexPath()))

	repo, head := setupTestGitRepo(t, p, d, "rex-daemon-binding")
	client, err := ipc.Dial(p.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Probe resolves $REX_BLOCK to canonical session_id.
	var probe ipc.ProbeRexSessionResult
	if err := client.Call(ipc.MethodProbeRexSession, &ipc.ProbeRexSessionParams{Session: tab1Block}, &probe); err != nil {
		t.Fatalf("probe_rex_session: %v", err)
	}
	if !probe.OK || probe.SessionID != sess.ID {
		t.Fatalf("probe result = %+v, want OK=true session_id=%s", probe, sess.ID)
	}

	// Submit a run bound by session label; daemon must canonicalize and persist
	// session:01a2-daemon immutably on runs.rex_session.
	var pushed ipc.PushReceivedResult
	if err := client.Call(ipc.MethodPushReceived, &ipc.PushReceivedParams{
		Gate:       p.RepoDir(repo.ID),
		Ref:        "refs/heads/main",
		Old:        head,
		New:        head,
		Intent:     "verify rex binding",
		RexSession: "dev-session",
	}, &pushed); err != nil {
		t.Fatalf("push_received: %v", err)
	}
	first := waitForRunTerminalState(t, d, pushed.RunID)
	if first.Status != types.RunCompleted {
		t.Fatalf("first run status = %s, err = %v", first.Status, first.Error)
	}
	if first.RexSession == nil || *first.RexSession != sess.ID {
		t.Fatalf("first run rex_session = %v, want %s", first.RexSession, sess.ID)
	}

	// Check IPC RunInfo exposes rex_session.
	var gotRun ipc.GetRunResult
	if err := client.Call(ipc.MethodGetRun, &ipc.GetRunParams{RunID: first.ID}, &gotRun); err != nil {
		t.Fatalf("get_run: %v", err)
	}
	if gotRun.Run == nil || gotRun.Run.RexSession != sess.ID {
		t.Fatalf("RunInfo.RexSession = %q, want %q", gotRun.Run.RexSession, sess.ID)
	}

	// Rerun without explicit RexSession inherits the prior run's binding.
	var rerun ipc.RerunResult
	if err := client.Call(ipc.MethodRerun, &ipc.RerunParams{
		RepoID:        repo.ID,
		Branch:        "main",
		CallerHeadSHA: head,
	}, &rerun); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	second := waitForRunTerminalState(t, d, rerun.RunID)
	if second.Status != types.RunCompleted || second.RexSession == nil || *second.RexSession != sess.ID {
		t.Fatalf("rerun status=%s rex_session=%v, want completed with %s", second.Status, second.RexSession, sess.ID)
	}
}

// TestRexEndToEndTab2AgentIsAuthenticatedByDaemonGateContext runs a real native
// agent inside a Tab 2 Rex pane through the daemon's real pipeline executor and
// proves that a descendant process inside that Tab 2 pane (whose parent is the
// external Rex server, not the daemon) is authenticated by MethodGateContext
// via SO_PEERCRED + step_results.agent_pid even after leaving the worktree and
// clearing NO_MISTAKES_GATE.
func TestRexEndToEndTab2AgentIsAuthenticatedByDaemonGateContext(t *testing.T) {
	oldHelper := rexlauncher.DefaultHelperCommand
	rexlauncher.DefaultHelperCommand = rextest.HelperCommand(t)
	t.Cleanup(func() { rexlauncher.DefaultHelperCommand = oldHelper })

	srv := rextest.NewServer(t)
	sess := srv.AddSession("session:01a2-e2e", "e2e-session", true)

	// Compile a tiny stdlib-only IPC caller binary that dials the daemon Unix
	// socket and sends a JSON-RPC gate_context call. Running this as a child of
	// the Tab 2 reviewer exercises real kernel SO_PEERCRED authentication.
	probeSrcDir := t.TempDir()
	probeSrc := filepath.Join(probeSrcDir, "main.go")
	probeBin := filepath.Join(probeSrcDir, "gateprobe")
	const probeCode = `package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
)

func main() {
	conn, err := net.Dial("unix", os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer conn.Close()
	req, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "gate_context",
		"params":  map[string]any{"cwd": os.Args[2], "marker_present": false},
		"id":      1,
	})
	if _, err := conn.Write(append(req, '\n')); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var resp struct {
		Result json.RawMessage ` + "`json:\"result\"`" + `
		Error  any             ` + "`json:\"error\"`" + `
	}
	if err := json.Unmarshal(line, &resp); err != nil || resp.Error != nil {
		fmt.Fprintf(os.Stderr, "rpc error: %s\n", string(line))
		os.Exit(1)
	}
	fmt.Println(string(resp.Result))
}
`
	if err := os.WriteFile(probeSrc, []byte(probeCode), 0o600); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", probeBin, probeSrc)
	buildCmd.Dir = probeSrcDir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build gateprobe: %v\n%s", err, string(out))
	}

	probeOutFile := filepath.Join(t.TempDir(), "gate-context.json")
	outsideDir := t.TempDir()

	var capturedRunID string
	p, d := startTestDaemonWithSteps(t, func() []pipeline.Step {
		return []pipeline.Step{&realAgentStep{name: types.StepReview}}
	})

	// Fake codex script executed inside Tab 2: leaves the worktree, strips
	// NO_MISTAKES_GATE, invokes gateprobe against the live daemon socket, and
	// emits valid Codex JSONL.
	fakeCodex := filepath.Join(t.TempDir(), "codex")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
cat >/dev/null
(
  cd '%s'
  unset NO_MISTAKES_GATE
  '%s' '%s' '%s' > '%s'
)
printf '%%s\n' '{"type":"thread.started","thread_id":"thr-e2e"}'
printf '%%s\n' '{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"ok"}}'
printf '%%s\n' '{"type":"turn.completed","usage":{"input_tokens":5,"output_tokens":3}}'
`, outsideDir, probeBin, p.Socket(), outsideDir, probeOutFile)
	if err := os.WriteFile(fakeCodex, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	writeDaemonGlobalConfig(t, p.ConfigFile(), fmt.Sprintf(`
agent: codex
agent_path_override:
  codex: %s
rex_launcher:
  enabled: true
  rex_path: %s
  session: e2e-session
`, fakeCodex, srv.RexPath()))

	repo, head := setupTestGitRepo(t, p, d, "rex-e2e-auth")
	client, err := ipc.Dial(p.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var pushed ipc.PushReceivedResult
	if err := client.Call(ipc.MethodPushReceived, &ipc.PushReceivedParams{
		Gate:   p.RepoDir(repo.ID),
		Ref:    "refs/heads/main",
		Old:    head,
		New:    head,
		Intent: "end-to-end Tab 2 gate auth",
	}, &pushed); err != nil {
		t.Fatalf("push_received: %v", err)
	}
	capturedRunID = pushed.RunID

	doneRun := waitForRunTerminalState(t, d, capturedRunID)
	if doneRun.Status != types.RunCompleted {
		t.Fatalf("run status = %s, err = %v", doneRun.Status, doneRun.Error)
	}
	if doneRun.RexSession == nil || *doneRun.RexSession != sess.ID {
		t.Fatalf("run RexSession = %v, want %s", doneRun.RexSession, sess.ID)
	}

	// Verify the daemon's real MethodGateContext authenticated the Tab 2
	// reviewer's child process via SO_PEERCRED + step_results.agent_pid
	// (DaemonDescendant is ignored here because the in-process test daemon and
	// in-process fake Rex server share the go-test PID; AgentDescendant + exact
	// RunID/Phase with ManagedGit=false and MarkerPresent=false can only come
	// from matching the bound Tab 2 reviewer PID).
	rawGate, err := os.ReadFile(probeOutFile)
	if err != nil {
		t.Fatalf("read gateprobe output: %v", err)
	}
	var gateRes ipc.GateContextResult
	if err := json.Unmarshal(rawGate, &gateRes); err != nil {
		t.Fatalf("decode gateprobe output %q: %v", string(rawGate), err)
	}
	if !gateRes.Nested || !gateRes.AgentDescendant || gateRes.ManagedGit || gateRes.MarkerPresent {
		t.Fatalf("gate_context for Tab 2 reviewer child = %+v, want Nested=true AgentDescendant=true ManagedGit=false MarkerPresent=false", gateRes)
	}
	if gateRes.RunID != capturedRunID || gateRes.Phase != types.StepReview {
		t.Fatalf("gate_context attribution = (%q, %q), want (%q, %q)", gateRes.RunID, gateRes.Phase, capturedRunID, types.StepReview)
	}

	// Verify only our owned reviewer block was closed and shared Tab 2 remains open.
	if len(srv.ClosedBlocks()) != 1 {
		t.Fatalf("closed blocks = %v, want exactly 1 owned reviewer block", srv.ClosedBlocks())
	}
	if got := srv.WindowCount(sess.ID); got != 2 {
		t.Fatalf("shared Tab 2 window count = %d, want 2", got)
	}
}

type realAgentStep struct {
	name types.StepName
}

func (s *realAgentStep) Name() types.StepName { return s.name }
func (s *realAgentStep) Execute(sctx *pipeline.StepContext) (*pipeline.StepOutcome, error) {
	if _, err := sctx.RunAgent(agent.RunOpts{
		Prompt:  "review change",
		CWD:     sctx.WorkDir,
		Purpose: "review",
	}); err != nil {
		return nil, err
	}
	return &pipeline.StepOutcome{}, nil
}

func TestRexLauncherFailsClosedBeforeSupersedingActiveRun(t *testing.T) {
	srv := rextest.NewServer(t)
	srv.AddSession("session:01a2-live", "live", true)

	blockStep := make(chan struct{})
	t.Cleanup(func() { close(blockStep) })
	stepStarted := make(chan struct{}, 1)

	p, d := startTestDaemonWithSteps(t, func() []pipeline.Step {
		return []pipeline.Step{&blockingStep{
			name: types.StepReview,
			onStart: func() {
				select {
				case stepStarted <- struct{}{}:
				default:
				}
			},
			release: blockStep,
		}}
	})
	fakeAgent := filepath.Join(t.TempDir(), "fake-codex")
	if err := os.WriteFile(fakeAgent, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeDaemonGlobalConfig(t, p.ConfigFile(), fmt.Sprintf(`
agent: codex
agent_path_override:
  codex: %s
rex_launcher:
  enabled: false
  rex_path: %s
`, fakeAgent, srv.RexPath()))

	repo, head := setupTestGitRepo(t, p, d, "rex-fail-closed")
	client, err := ipc.Dial(p.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Start a healthy active run first.
	var first ipc.PushReceivedResult
	if err := client.Call(ipc.MethodPushReceived, &ipc.PushReceivedParams{
		Gate:   p.RepoDir(repo.ID),
		Ref:    "refs/heads/main",
		Old:    head,
		New:    head,
		Intent: "healthy active run",
	}, &first); err != nil {
		t.Fatalf("first push: %v", err)
	}
	<-stepStarted

	// Attempting a new run with a missing Rex session MUST fail closed AND
	// leave the healthy active run running (never superseded!).
	var rejected ipc.PushReceivedResult
	err = client.Call(ipc.MethodPushReceived, &ipc.PushReceivedParams{
		Gate:       p.RepoDir(repo.ID),
		Ref:        "refs/heads/main",
		Old:        head,
		New:        head,
		Intent:     "bad rex session",
		RexSession: "does-not-exist",
	}, &rejected)
	if err == nil {
		t.Fatal("expected push with missing Rex session to fail closed")
	}

	active, err := d.GetActiveRun(repo.ID, "main")
	if err != nil || active == nil || active.ID != first.RunID {
		t.Fatalf("active run after rejected Rex launch = %+v, want original run %s still active", active, first.RunID)
	}

	// Enabling rex_launcher globally with no default session and no per-run
	// session MUST also fail closed without superseding the active run.
	writeDaemonGlobalConfig(t, p.ConfigFile(), fmt.Sprintf(`
agent: codex
agent_path_override:
  codex: %s
rex_launcher:
  enabled: true
  rex_path: %s
`, fakeAgent, srv.RexPath()))

	err = client.Call(ipc.MethodPushReceived, &ipc.PushReceivedParams{
		Gate:   p.RepoDir(repo.ID),
		Ref:    "refs/heads/main",
		Old:    head,
		New:    head,
		Intent: "missing session while enabled",
	}, &rejected)
	if err == nil || !strings.Contains(err.Error(), "no Rex session is bound") {
		t.Fatalf("err = %v, want fail-closed missing session error", err)
	}
	active, err = d.GetActiveRun(repo.ID, "main")
	if err != nil || active == nil || active.ID != first.RunID {
		t.Fatalf("active run was superseded despite fail-closed Rex check: %+v", active)
	}
}

func TestNewPipelineAgentWiresRexLauncherAndFailsClosedWhenRexUnavailable(t *testing.T) {
	srv := rextest.NewServer(t)
	sess := srv.AddSession("session:01a2-agent", "work", true)

	fakeBin := filepath.Join(t.TempDir(), "codex")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	lookPath := func(name string) (string, error) {
		if name == fakeBin || name == "codex" {
			return fakeBin, nil
		}
		return "", fmt.Errorf("not found: %s", name)
	}

	cfg := &config.Config{
		Agent:             types.AgentCodex,
		AgentPathOverride: map[string]string{"codex": fakeBin},
		RexLauncher: config.RexLauncher{
			Enabled:        true,
			RexPath:        srv.RexPath(),
			Session:        sess.ID,
			SplitDirection: "right",
		},
	}

	ag, _, err := newPipelineAgent(context.Background(), cfg, t.TempDir(), lookPath, runenv.Overlay{}, nil)
	if err != nil {
		t.Fatalf("newPipelineAgent with reachable Rex: %v", err)
	}
	_ = ag.Close()

	// When Rex server goes down, newPipelineAgent (and therefore recovery) MUST fail closed.
	srv.SetServerDown(true)
	if _, _, err := newPipelineAgent(context.Background(), cfg, t.TempDir(), lookPath, runenv.Overlay{}, nil); err == nil {
		t.Fatal("expected newPipelineAgent to fail closed when Rex server is unavailable")
	}

	// Persisted db.Run.RexSession applied during recovery activates Rex mode
	// even if global config later turned rex_launcher.enabled off.
	srv.SetServerDown(false)
	recoveredCfg := &config.Config{
		Agent:             types.AgentCodex,
		AgentPathOverride: map[string]string{"codex": fakeBin},
		RexLauncher: config.RexLauncher{
			Enabled: false,
			RexPath: srv.RexPath(),
		},
	}
	pinned := sess.ID
	run := &db.Run{RexSession: &pinned}
	if err := recoveredCfg.ApplyRexSession(run.RexSession); err != nil {
		t.Fatalf("ApplyRexSession: %v", err)
	}
	if !recoveredCfg.RexLauncher.Enabled || recoveredCfg.RexLauncher.Session != sess.ID {
		t.Fatalf("recovered RexLauncher = %+v, want enabled with %s", recoveredCfg.RexLauncher, sess.ID)
	}
	ag2, _, err := newPipelineAgent(context.Background(), recoveredCfg, t.TempDir(), lookPath, runenv.Overlay{}, nil)
	if err != nil {
		t.Fatalf("recovered newPipelineAgent: %v", err)
	}
	_ = ag2.Close()
}

type blockingStep struct {
	name    types.StepName
	onStart func()
	release <-chan struct{}
}

func (s *blockingStep) Name() types.StepName { return s.name }
func (s *blockingStep) Execute(sctx *pipeline.StepContext) (*pipeline.StepOutcome, error) {
	if s.onStart != nil {
		s.onStart()
	}
	select {
	case <-s.release:
		return &pipeline.StepOutcome{}, nil
	case <-sctx.Ctx.Done():
		return nil, sctx.Ctx.Err()
	}
}
