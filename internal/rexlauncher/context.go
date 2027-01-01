package rexlauncher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
)

// HelperArg is the internal command-line flag passed to the no-mistakes binary
// inside a newly created Rex Tab 2 terminal block so it can complete the
// authenticated PID/PGID handshake and exec directly into the pipeline agent.
const HelperArg = "--internal-rex-exec"

// PushOptionPrefix is the git push option prefix carrying a base64-encoded
// per-run Rex session binding through a managed gate push.
const PushOptionPrefix = "no-mistakes.rex-session="

// DefaultSplitDirection is used when splitting an existing Tab 2 in Rex.
const DefaultSplitDirection = "right"

// Config configures the trusted Rex Tab 2 foreground-pane launcher.
type Config struct {
	// RexPath is the path or executable name of the rex CLI (default "rex").
	RexPath string
	// Session is the bound Rex session target (canonical session ID, label, or
	// full block ID such as $REX_BLOCK).
	Session string
	// SplitDirection controls how an existing Tab 2 is split ("right", "left",
	// "above", or "below"; default "right").
	SplitDirection string
	// Focus controls whether creating or splitting Tab 2 focuses the new pane.
	// Defaults to false so automated pipeline agents do not steal keyboard
	// focus from Tab 1.
	Focus bool
	// HelperCommand optionally overrides how the launcher invokes the internal
	// helper inside the Rex block. Production callers leave it nil to invoke
	// the current no-mistakes executable with HelperArg.
	HelperCommand func(sockPath string) (string, []string, error)
}

// LaunchRequest describes one native pipeline/review agent command to run as
// the foreground process in its own pane on Tab 2 of the bound Rex session.
type LaunchRequest struct {
	Path      string
	Args      []string
	Dir       string
	Env       []string
	Stdin     io.Reader
	Stdout    *os.File
	Stderr    *os.File
	AgentName string
	Purpose   string
	Label     string
	WaitDelay time.Duration
	// OnBound is invoked synchronously after the Tab 2 pane process PID and
	// process group have been verified by kernel peer credentials and Rex, and
	// BEFORE the helper execs the agent binary. Callers use it to persist
	// step_results.agent_pid so PID/PGID ancestry authentication is active for
	// the agent's very first instruction.
	OnBound func(pid, pgid int)
	// OnExecFailed is invoked if OnBound already ran but execve of the agent
	// binary subsequently failed, allowing callers to clear agent_pid.
	OnExecFailed func(pid int, err error)
}

// LaunchError reports a fail-closed failure of the Rex foreground-pane launch
// infrastructure (missing rex binary, unreachable server, missing bound
// session, failed PID/PGID verification, or helper handshake failure). It is
// deliberately terminal so native retry and fallback loops do not spin or fall
// back to background execution.
type LaunchError struct {
	Err error
}

func (e *LaunchError) Error() string {
	if e == nil || e.Err == nil {
		return "rex launcher failed"
	}
	return "rex launcher: " + e.Err.Error()
}

func (e *LaunchError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// RexLaunchFailure identifies this error through error wrapping.
func (*LaunchError) RexLaunchFailure() bool { return true }

// TerminalProviderError prevents transient retry loops from retrying a broken
// or unavailable Rex session.
func (*LaunchError) TerminalProviderError() bool { return true }

func wrapLaunchError(err error) error {
	if err == nil {
		return nil
	}
	var le *LaunchError
	if errors.As(err, &le) {
		return err
	}
	return &LaunchError{Err: err}
}

// IsLaunchError reports whether err (or any wrapped cause) is a Rex launcher
// failure.
func IsLaunchError(err error) bool {
	var marker interface {
		RexLaunchFailure() bool
	}
	return errors.As(err, &marker) && marker.RexLaunchFailure()
}

// ExitError describes a non-zero or signal exit reported by Rex for the real
// foreground agent process in Tab 2.
type ExitError struct {
	Code   int
	Detail string
}

func (e *ExitError) Error() string {
	if e == nil {
		return ""
	}
	if strings.TrimSpace(e.Detail) != "" {
		return strings.TrimSpace(e.Detail)
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

// ExitCode returns the agent process's exit code, or -1 if terminated by a
// signal without a numeric status.
func (e *ExitError) ExitCode() int {
	if e == nil {
		return 0
	}
	return e.Code
}

// KilledBySIGKILL reports whether Rex recorded a SIGKILL / exit 137 termination
// so Linux cgroup OOM attribution works identically to direct exec.Cmd waits.
func (e *ExitError) KilledBySIGKILL() bool {
	if e == nil {
		return false
	}
	if e.Code == 137 {
		return true
	}
	lower := strings.ToLower(e.Detail)
	return strings.Contains(lower, "signal: killed") || strings.Contains(lower, "sigkill")
}

type launchSessionKey struct{}

// WithLaunchSession attaches a per-run Rex session binding to ctx as it flows
// through daemon launch and rerun handlers.
func WithLaunchSession(ctx context.Context, session string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, launchSessionKey{}, strings.TrimSpace(session))
}

// LaunchSession retrieves the per-run Rex session binding carried on ctx.
func LaunchSession(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(launchSessionKey{}).(string)
	return strings.TrimSpace(v)
}

// CaptureEnvSession returns the caller's ambient Rex session target from
// REX_SESSION or, failing that, REX_BLOCK (which Rex resolves to its owning
// session). Returns empty when neither is set.
func CaptureEnvSession() string {
	if v := strings.TrimSpace(os.Getenv("REX_SESSION")); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("REX_BLOCK"))
}

// ValidateSessionTarget validates a Rex session identifier or label.
func ValidateSessionTarget(value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return errors.New("rex session must not be empty")
	}
	if len(trimmed) > 256 {
		return errors.New("rex session must be 256 bytes or fewer")
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return fmt.Errorf("rex session contains control character %q", r)
		}
	}
	return nil
}

// ValidateSplitDirection normalizes and validates a Rex split direction.
func ValidateSplitDirection(dir string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(dir))
	if trimmed == "" {
		return DefaultSplitDirection, nil
	}
	switch trimmed {
	case "right", "left", "above", "below":
		return trimmed, nil
	default:
		return "", fmt.Errorf("invalid rex_launcher.split_direction %q (valid: right, left, above, below)", dir)
	}
}

// FormatPaneLabel builds a concise, readable Rex pane label for a pipeline
// agent invocation.
func FormatPaneLabel(agentName, purpose string) string {
	agentName = sanitizeLabelPart(agentName)
	purpose = sanitizeLabelPart(purpose)
	switch {
	case purpose != "" && agentName != "":
		return "nm-" + purpose + "-" + agentName
	case agentName != "":
		return "nm-" + agentName
	case purpose != "":
		return "nm-" + purpose
	default:
		return "nm-agent"
	}
}

func sanitizeLabelPart(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ':' || r == '/' || r == ' ':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}
