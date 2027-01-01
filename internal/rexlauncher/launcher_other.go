//go:build !unix

package rexlauncher

import (
	"context"
	"errors"
)

// RunHelper is a no-op on non-Unix platforms.
func RunHelper(args []string) (handled bool, exitCode int, err error) {
	if len(args) > 0 && args[0] == HelperArg {
		return true, 1, errors.New("rex foreground-pane launcher is only supported on Unix platforms")
	}
	return false, 0, nil
}

// Launcher is unavailable on non-Unix platforms and fails closed.
type Launcher struct {
	cfg Config
}

// New validates configuration and returns a fail-closed launcher stub.
func New(cfg Config) (*Launcher, error) {
	return nil, wrapLaunchError(errors.New("rex foreground-pane launcher is only supported on Unix platforms"))
}

// Config returns the launcher configuration.
func (l *Launcher) Config() Config {
	if l == nil {
		return Config{}
	}
	return l.cfg
}

// ResolveSession fails closed on non-Unix platforms.
func ResolveSession(_ context.Context, _, _ string) (string, error) {
	return "", wrapLaunchError(errors.New("rex foreground-pane launcher is only supported on Unix platforms"))
}

// Verify fails closed on non-Unix platforms.
func (*Launcher) Verify(context.Context) error {
	return wrapLaunchError(errors.New("rex foreground-pane launcher is only supported on Unix platforms"))
}

// StartedProcess is an unavailable stub on non-Unix platforms.
type StartedProcess struct{}

func (*StartedProcess) PID() int            { return 0 }
func (*StartedProcess) PGID() int           { return 0 }
func (*StartedProcess) BlockID() string     { return "" }
func (*StartedProcess) SessionID() string   { return "" }
func (*StartedProcess) MirrorOutput([]byte) {}
func (*StartedProcess) NotifyPipesDone()    {}
func (*StartedProcess) Wait() error         { return wrapLaunchError(errors.New("unsupported platform")) }
func (*StartedProcess) Terminate()          {}
func (*StartedProcess) Close()              {}

// Start fails closed on non-Unix platforms.
func (*Launcher) Start(context.Context, LaunchRequest) (*StartedProcess, error) {
	return nil, wrapLaunchError(errors.New("rex foreground-pane launcher is only supported on Unix platforms"))
}
