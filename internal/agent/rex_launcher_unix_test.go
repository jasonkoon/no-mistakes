//go:build unix

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kunchenguid/no-mistakes/internal/rexlauncher"
	"github.com/kunchenguid/no-mistakes/internal/rexlauncher/rextest"
	"github.com/kunchenguid/no-mistakes/internal/types"
)

func writeFakeNativeAgent(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatalf("write fake %s: %v", name, err)
	}
	return path
}

func TestNativeAdaptersRunInRexTab2PreservingFindingsStreamsAndPreExecPIDBinding(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{"summary":{"type":"string"}},"required":["summary"]}`)

	cases := []struct {
		name  types.AgentName
		setup func(t *testing.T, boundFile string) string
	}{
		{
			name: types.AgentClaude,
			setup: func(t *testing.T, boundFile string) string {
				return writeFakeNativeAgent(t, "claude", fmt.Sprintf(`
BOUND=$(cat '%s')
PROMPT=$(cat)
if [ "$BOUND" != "$$" ]; then echo "pid mismatch: bound=$BOUND self=$$" >&2; exit 9; fi
printf '{"type":"assistant","session_id":"sess-1","message":{"id":"m1","model":"claude-test","usage":{"input_tokens":10,"output_tokens":5},"content":[{"type":"text","text":"reviewing"}]}}\n'
printf '{"type":"result","subtype":"success","is_error":false,"session_id":"sess-1","structured_output":{"summary":"claude-tab2-ok"},"usage":{"input_tokens":10,"output_tokens":5}}\n'
`, boundFile))
			},
		},
		{
			name: types.AgentCodex,
			setup: func(t *testing.T, boundFile string) string {
				return writeFakeNativeAgent(t, "codex", fmt.Sprintf(`
BOUND=$(cat '%s')
PROMPT=$(cat)
if [ "$BOUND" != "$$" ]; then echo "pid mismatch: bound=$BOUND self=$$" >&2; exit 9; fi
printf '%%s\n' '{"type":"thread.started","thread_id":"thr-1"}'
printf '%%s\n' '{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"{\"summary\":\"codex-tab2-ok\"}"}}'
printf '%%s\n' '{"type":"turn.completed","usage":{"input_tokens":12,"output_tokens":6}}'
`, boundFile))
			},
		},
		{
			name: types.AgentPi,
			setup: func(t *testing.T, boundFile string) string {
				return writeFakeNativeAgent(t, "pi", fmt.Sprintf(`
BOUND=$(cat '%s')
PROMPT=$(cat)
if [ "$BOUND" != "$$" ]; then echo "pid mismatch: bound=$BOUND self=$$" >&2; exit 9; fi
printf '%%s\n' '{"type":"session","id":"11111111-1111-1111-1111-111111111111"}'
printf '%%s\n' '{"type":"agent_end","messages":[{"role":"assistant","model":"pi-test","provider":"openai","content":[{"type":"text","text":"{\"summary\":\"pi-tab2-ok\"}"}],"usage":{"input":8,"output":4}}]}'
`, boundFile))
			},
		},
	}

	for _, tc := range cases {
		t.Run(string(tc.name), func(t *testing.T) {
			srv := rextest.NewServer(t)
			sess := srv.AddSession("session:01a2-"+string(tc.name), "work", true)
			boundFile := filepath.Join(t.TempDir(), "bound.pid")
			bin := tc.setup(t, boundFile)

			launcher, err := rexlauncher.New(rexlauncher.Config{
				RexPath:       srv.RexPath(),
				Session:       sess.ID,
				HelperCommand: rextest.HelperCommand(t),
			})
			if err != nil {
				t.Fatalf("rexlauncher.New: %v", err)
			}

			ag, err := NewWithOptions(tc.name, bin, nil, Options{NativeLauncher: launcher})
			if err != nil {
				t.Fatalf("NewWithOptions(%s): %v", tc.name, err)
			}
			defer ag.Close()

			var startedPID, exitedPID int
			res, err := ag.Run(context.Background(), RunOpts{
				Prompt:     "review the diff",
				CWD:        t.TempDir(),
				JSONSchema: schema,
				Purpose:    "review",
				OnLifecycle: func(ev LifecycleEvent) {
					switch ev.Phase {
					case LifecyclePhaseStart:
						startedPID = ev.PID
						_ = os.WriteFile(boundFile, []byte(strconv.Itoa(ev.PID)), 0o600)
					case LifecyclePhaseExit:
						exitedPID = ev.PID
					}
				},
			})
			if err != nil {
				t.Fatalf("%s Run: %v", tc.name, err)
			}
			if startedPID <= 1 || exitedPID != startedPID {
				t.Fatalf("lifecycle PIDs: start=%d exit=%d", startedPID, exitedPID)
			}
			var decoded struct {
				Summary string `json:"summary"`
			}
			if err := json.Unmarshal(res.Output, &decoded); err != nil {
				t.Fatalf("decode structured output %q: %v", string(res.Output), err)
			}
			want := string(tc.name) + "-tab2-ok"
			if decoded.Summary != want {
				t.Fatalf("summary = %q, want %q", decoded.Summary, want)
			}
			if len(srv.ClosedBlocks()) != 1 {
				t.Fatalf("closed blocks = %v, want 1 owned block", srv.ClosedBlocks())
			}
			if got := srv.WindowCount(sess.ID); got != 2 {
				t.Fatalf("shared Tab 2 window count = %d, want 2", got)
			}
		})
	}
}

func TestNativeAgentInRexTab2RefusesSurvivingOwnedChildrenAndReapsThem(t *testing.T) {
	srv := rextest.NewServer(t)
	sess := srv.AddSession("session:01a2-children", "work", true)

	childPIDFile := filepath.Join(t.TempDir(), "child.pid")
	bin := writeFakeNativeAgent(t, "codex", fmt.Sprintf(`
cat >/dev/null
sleep 30 >/dev/null 2>&1 </dev/null &
printf '%%s' "$!" > '%s'
printf '{"type":"thread.started","thread_id":"thr-1"}\n'
printf '{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"done"}}\n'
printf '{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}\n'
exit 0
`, childPIDFile))

	launcher, err := rexlauncher.New(rexlauncher.Config{
		RexPath:       srv.RexPath(),
		Session:       sess.ID,
		HelperCommand: rextest.HelperCommand(t),
	})
	if err != nil {
		t.Fatalf("rexlauncher.New: %v", err)
	}
	ag, err := NewWithOptions(types.AgentCodex, bin, nil, Options{NativeLauncher: launcher})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	defer ag.Close()

	_, err = ag.Run(context.Background(), RunOpts{
		Prompt:                   "verify live",
		CWD:                      t.TempDir(),
		Purpose:                  "test-evidence",
		RequireCompletedChildren: true,
	})
	if err == nil || !strings.Contains(err.Error(), "native check completion is unverified") {
		t.Fatalf("err = %v, want unverified completion error for surviving Tab 2 child", err)
	}

	raw, readErr := os.ReadFile(childPIDFile)
	if readErr != nil {
		t.Fatalf("read child pid: %v", readErr)
	}
	childPID, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	if childPID > 1 && !waitForPIDGone(childPID, 3*time.Second) {
		_ = syscall.Kill(childPID, syscall.SIGKILL)
		t.Fatalf("surviving Tab 2 child pid %d was not reaped", childPID)
	}
}

func TestRexLaunchErrorDoesNotRetryOrFallbackToAnotherAgent(t *testing.T) {
	srv := rextest.NewServer(t)
	srv.AddSession("session:01a2-fail", "work", false)
	srv.SetServerDown(true)

	launcher, err := rexlauncher.New(rexlauncher.Config{
		RexPath:       srv.RexPath(),
		Session:       "work",
		HelperCommand: rextest.HelperCommand(t),
	})
	if err != nil {
		t.Fatalf("rexlauncher.New: %v", err)
	}

	primary, err := NewWithOptions(types.AgentCodex, "/bin/true", nil, Options{NativeLauncher: launcher})
	if err != nil {
		t.Fatalf("primary: %v", err)
	}
	backupMarker := filepath.Join(t.TempDir(), "backup-ran")
	backupBin := writeFakeNativeAgent(t, "claude", fmt.Sprintf("touch '%s'\n", backupMarker))
	backup, err := NewWithOptions(types.AgentClaude, backupBin, nil, Options{})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}

	chain := NewFallback([]Agent{primary, backup})
	retries := 0
	fallbacks := 0
	_, runErr := chain.Run(context.Background(), RunOpts{
		Prompt: "review",
		CWD:    t.TempDir(),
		OnLifecycle: func(ev LifecycleEvent) {
			if ev.Phase == LifecyclePhaseRetry {
				retries++
			}
			if ev.Phase == LifecyclePhaseFallback {
				fallbacks++
			}
		},
	})
	if runErr == nil || !rexlauncher.IsLaunchError(runErr) {
		t.Fatalf("runErr = %v, want *rexlauncher.LaunchError", runErr)
	}
	if retries != 0 {
		t.Fatalf("retries = %d, want 0 (Rex launch errors must fail fast)", retries)
	}
	if fallbacks != 0 {
		t.Fatalf("fallbacks = %d, want 0 (must never fall back when Rex is unavailable)", fallbacks)
	}
	if _, statErr := os.Stat(backupMarker); !os.IsNotExist(statErr) {
		t.Fatal("backup background agent executed after Rex launch failure")
	}
}

func TestBackgroundServerAgentsRefuseRexForegroundMode(t *testing.T) {
	srv := rextest.NewServer(t)
	srv.AddSession("session:01a2-bg", "work", false)
	launcher, err := rexlauncher.New(rexlauncher.Config{
		RexPath:       srv.RexPath(),
		Session:       "work",
		HelperCommand: rextest.HelperCommand(t),
	})
	if err != nil {
		t.Fatalf("rexlauncher.New: %v", err)
	}

	for _, name := range []types.AgentName{types.AgentOpenCode, types.AgentRovoDev} {
		_, err := NewWithOptions(name, string(name), nil, Options{NativeLauncher: launcher})
		if err == nil || !rexlauncher.IsLaunchError(err) {
			t.Fatalf("NewWithOptions(%s) with NativeLauncher = %v, want *rexlauncher.LaunchError", name, err)
		}
	}
}

func waitForPIDGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return syscall.Kill(pid, 0) == syscall.ESRCH
}
