//go:build unix

package rexlauncher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kunchenguid/no-mistakes/internal/shellenv"
	"golang.org/x/sys/unix"
)

const (
	rexControlTimeout       = 15 * time.Second
	rexHandshakeTimeout     = 15 * time.Second
	rexExecConfirmTimeout   = 10 * time.Second
	rexVerifyProcessTimeout = 2 * time.Second
	rexVerifyProcessPoll    = 50 * time.Millisecond
	rexCancelWaitGrace      = 8 * time.Second
	rexExitPollInterval     = 50 * time.Millisecond
	maxUnixSocketPathBytes  = 96
)

var (
	sessionLocksMu sync.Mutex
	sessionLocks   = make(map[string]*sync.Mutex)
)

func sessionPlacementLock(sessionID string) *sync.Mutex {
	sessionLocksMu.Lock()
	defer sessionLocksMu.Unlock()
	mu, ok := sessionLocks[sessionID]
	if !ok {
		mu = &sync.Mutex{}
		sessionLocks[sessionID] = mu
	}
	return mu
}

// Launcher launches native pipeline/review agent commands as foreground jobs
// inside their own panes on Tab 2 of a bound Rex session.
type Launcher struct {
	cfg Config
}

// New constructs a validated Rex Tab 2 foreground-pane launcher.
func New(cfg Config) (*Launcher, error) {
	if err := ValidateSessionTarget(cfg.Session); err != nil {
		return nil, wrapLaunchError(err)
	}
	dir, err := ValidateSplitDirection(cfg.SplitDirection)
	if err != nil {
		return nil, wrapLaunchError(err)
	}
	rexPath := strings.TrimSpace(cfg.RexPath)
	if rexPath == "" {
		rexPath = "rex"
	}
	cfg.RexPath = rexPath
	cfg.Session = strings.TrimSpace(cfg.Session)
	cfg.SplitDirection = dir
	return &Launcher{cfg: cfg}, nil
}

// Config returns the normalized configuration of this launcher.
func (l *Launcher) Config() Config {
	if l == nil {
		return Config{}
	}
	return l.cfg
}

// ResolveSession verifies that rexPath is runnable and that target names an
// existing live session on the local Rex server (with --autostart=false so a
// missing server fails closed instead of spawning an empty one). It returns
// the canonical session_id (e.g. "session:<uuid>").
func ResolveSession(ctx context.Context, rexPath, target string) (string, error) {
	if err := ValidateSessionTarget(target); err != nil {
		return "", wrapLaunchError(err)
	}
	rexBin, err := resolveRexBinary(rexPath)
	if err != nil {
		return "", wrapLaunchError(err)
	}
	view, err := inspectSession(ctx, rexBin, strings.TrimSpace(target))
	if err != nil {
		return "", wrapLaunchError(err)
	}
	return view.SessionID, nil
}

// Verify confirms that the Rex binary and bound session are currently
// reachable without creating any panes or windows.
func (l *Launcher) Verify(ctx context.Context) error {
	if l == nil {
		return wrapLaunchError(errors.New("nil rex launcher"))
	}
	_, err := ResolveSession(ctx, l.cfg.RexPath, l.cfg.Session)
	return err
}

// StartedProcess represents a verified foreground agent running in its own
// Tab 2 Rex pane.
type StartedProcess struct {
	rexBin    string
	sessionID string
	blockID   string
	pid       int
	pgid      int
	tempDir   string

	pane *paneWriter

	waitCancel    context.CancelFunc
	resultCh      chan error
	pipesDoneCh   chan struct{}
	pipesDoneOnce sync.Once
	terminateOnce sync.Once
	closeOnce     sync.Once
	waitOnce      sync.Once
	waitErr       error
}

// PID returns the verified foreground agent PID inside Tab 2.
func (p *StartedProcess) PID() int {
	if p == nil {
		return 0
	}
	return p.pid
}

// PGID returns the verified foreground agent process group ID inside Tab 2.
func (p *StartedProcess) PGID() int {
	if p == nil {
		return 0
	}
	return p.pgid
}

// BlockID returns the owned Rex block ID on Tab 2.
func (p *StartedProcess) BlockID() string {
	if p == nil {
		return ""
	}
	return p.blockID
}

// SessionID returns the canonical Rex session ID hosting the pane.
func (p *StartedProcess) SessionID() string {
	if p == nil {
		return ""
	}
	return p.sessionID
}

// MirrorOutput streams a non-blocking copy of native stdout/stderr bytes into
// the Tab 2 Rex terminal pane so operators can observe live agent output
// without ever blocking or corrupting the native pipes.
func (p *StartedProcess) MirrorOutput(data []byte) {
	if p == nil || p.pane == nil || len(data) == 0 {
		return
	}
	p.pane.Write(data)
}

// NotifyPipesDone signals that both native stdout and stderr pipes reached EOF,
// allowing the exit watcher to close the PTY mirror immediately if the process
// has already exited.
func (p *StartedProcess) NotifyPipesDone() {
	if p == nil {
		return
	}
	p.pipesDoneOnce.Do(func() {
		close(p.pipesDoneCh)
	})
}

// Wait blocks until the foreground agent process in Tab 2 has exited and
// returns nil for exit code 0 or an *ExitError / failure error otherwise.
// It deliberately leaves the process group and owned block intact until the
// caller finishes any surviving-child verification (ProcessGroupActive) and
// calls Terminate / Close.
func (p *StartedProcess) Wait() error {
	if p == nil {
		return errors.New("nil rex process")
	}
	p.waitOnce.Do(func() {
		p.waitErr = <-p.resultCh
	})
	return p.waitErr
}

// Terminate stops the verified agent process group (-PGID) using no-mistakes'
// SIGTERM-then-SIGKILL contract and closes the pane display mirror.
func (p *StartedProcess) Terminate() {
	if p == nil {
		return
	}
	p.terminateOnce.Do(func() {
		if p.pane != nil {
			p.pane.Close()
		}
		shellenv.TerminateProcessGroup(p.pgid)
	})
}

// Close terminates any surviving process-group members, closes ONLY the owned
// Rex block (never unrelated panes or a shared Tab 2), stops any lingering
// wait subprocess, and removes the per-invocation handshake directory.
func (p *StartedProcess) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		p.Terminate()
		if p.waitCancel != nil {
			p.waitCancel()
		}
		if p.blockID != "" && p.sessionID != "" && p.rexBin != "" {
			closeCtx, cancel := context.WithTimeout(context.Background(), rexControlTimeout)
			_ = closeRexBlock(closeCtx, p.rexBin, p.sessionID, p.blockID)
			cancel()
		}
		if p.tempDir != "" {
			_ = os.RemoveAll(p.tempDir)
		}
	})
}

// Start creates a dedicated Tab 2 pane (creating Tab 2 when only Tab 1 exists,
// or splitting Tab 2 when Tab 2 is already present), verifies the real pane
// PID and PGID before execution, invokes req.OnBound, execs the agent binary
// directly in place, and returns a handle wired to cancellation and cleanup.
func (l *Launcher) Start(ctx context.Context, req LaunchRequest) (*StartedProcess, error) {
	if l == nil {
		return nil, wrapLaunchError(errors.New("nil rex launcher"))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.Stdout == nil || req.Stderr == nil {
		return nil, wrapLaunchError(errors.New("stdout and stderr pipes are required"))
	}
	rexBin, err := resolveRexBinary(l.cfg.RexPath)
	if err != nil {
		return nil, wrapLaunchError(err)
	}
	execPath, err := resolveExecutablePath(req.Path, req.Env)
	if err != nil {
		return nil, err
	}

	// Resolve canonical session ID first so per-session Tab 2 placement locks
	// coalesce labels, IDs, and $REX_BLOCK references to the same session.
	initialView, err := inspectSession(ctx, rexBin, l.cfg.Session)
	if err != nil {
		return nil, wrapLaunchError(err)
	}
	sessionID := initialView.SessionID

	tempDir, sockPath, err := newHandshakeSocketPath()
	if err != nil {
		return nil, wrapLaunchError(err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, wrapLaunchError(fmt.Errorf("listen handshake socket: %w", err))
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = listener.Close()
		_ = os.RemoveAll(tempDir)
		return nil, wrapLaunchError(fmt.Errorf("chmod handshake socket: %w", err))
	}

	helperBin, helperArgs, err := l.helperCommand(sockPath)
	if err != nil {
		_ = listener.Close()
		_ = os.RemoveAll(tempDir)
		return nil, wrapLaunchError(err)
	}

	var (
		blockID       string
		boundPID      int
		boundPGID     int
		boundNotified bool
		pane          *paneWriter
		waitCancel    context.CancelFunc
		cleanupNeeded = true
	)
	defer func() {
		_ = listener.Close()
		if !cleanupNeeded {
			return
		}
		if pane != nil {
			pane.Close()
		}
		if waitCancel != nil {
			waitCancel()
		}
		if boundPGID > 1 {
			shellenv.TerminateProcessGroup(boundPGID)
		}
		if blockID != "" {
			closeCtx, cancel := context.WithTimeout(context.Background(), rexControlTimeout)
			_ = closeRexBlock(closeCtx, rexBin, sessionID, blockID)
			cancel()
		}
		_ = os.RemoveAll(tempDir)
	}()

	// Serialize Tab 2 inspection + creation/splitting per canonical session so
	// concurrent agents never race to create duplicate Tab 2 / Tab 3 windows.
	lock := sessionPlacementLock(sessionID)
	lock.Lock()
	view, err := inspectSession(ctx, rexBin, sessionID)
	if err != nil {
		lock.Unlock()
		return nil, wrapLaunchError(err)
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = FormatPaneLabel(req.AgentName, req.Purpose)
	}
	blockID, err = createTab2Block(ctx, rexBin, view, l.cfg, req.Dir, label, helperBin, helperArgs)
	lock.Unlock()
	if err != nil {
		return nil, wrapLaunchError(err)
	}

	// Accept the helper connection from inside the new Tab 2 block.
	conn, err := acceptHandshakeConn(ctx, listener, rexHandshakeTimeout)
	if err != nil {
		return nil, wrapLaunchError(fmt.Errorf("wait for Tab 2 pane helper handshake (block %s): %w", blockID, err))
	}
	defer conn.Close()

	peerPID, peerUID, err := peerCredentials(conn)
	if err != nil {
		return nil, wrapLaunchError(fmt.Errorf("authenticate Tab 2 pane helper: %w", err))
	}
	if peerUID != os.Getuid() {
		return nil, wrapLaunchError(fmt.Errorf("Tab 2 pane helper uid %d does not match daemon uid %d", peerUID, os.Getuid()))
	}
	if peerPID <= 1 || peerPID == os.Getpid() {
		return nil, wrapLaunchError(fmt.Errorf("invalid Tab 2 pane helper pid %d", peerPID))
	}

	paneFile, err := recvHelloAndPaneFD(conn)
	if err != nil {
		return nil, wrapLaunchError(fmt.Errorf("read Tab 2 pane hello: %w", err))
	}
	if paneFile != nil {
		pane = newPaneWriter(paneFile)
	}

	// Cross-check Rex's own terminal process table for this exact block so a
	// rogue or misrouted process can never hijack the launch handshake.
	if err := verifyBlockProcess(ctx, rexBin, sessionID, blockID, peerPID); err != nil {
		return nil, wrapLaunchError(err)
	}

	pgid, err := syscall.Getpgid(peerPID)
	if err != nil {
		return nil, wrapLaunchError(fmt.Errorf("inspect Tab 2 process group for pid %d: %w", peerPID, err))
	}
	if pgid <= 1 || pgid != peerPID || pgid == syscall.Getpgrp() {
		return nil, wrapLaunchError(fmt.Errorf("Tab 2 pane process pid=%d has unsafe process group pgid=%d (want dedicated group pgid==pid)", peerPID, pgid))
	}
	boundPID = peerPID
	boundPGID = pgid
	shellenv.RaiseStepOOMScore(peerPID)

	// Start `rex wait` BEFORE releasing the helper to execve so even an
	// instantaneous agent exit can never outrun the wait subscription.
	waitCtx, cancelWait := context.WithCancel(context.Background())
	waitCancel = cancelWait
	waitCmd, waitDoneCh, err := startRexWait(waitCtx, rexBin, sessionID, blockID)
	if err != nil {
		return nil, wrapLaunchError(err)
	}
	_ = waitCmd

	// Bind step_results.agent_pid BEFORE the agent binary runs a single
	// instruction so gatecontext PID/PGID ancestry authentication is active
	// from instruction zero.
	if req.OnBound != nil {
		req.OnBound(boundPID, boundPGID)
		boundNotified = true
	}

	stdinFile, closeStdinAfterSend, err := prepareStdinFD(req.Stdin)
	if err != nil {
		if boundNotified && req.OnExecFailed != nil {
			req.OnExecFailed(boundPID, err)
		}
		return nil, wrapLaunchError(fmt.Errorf("prepare agent stdin: %w", err))
	}

	specEnv := buildPaneEnv(req.Env, sessionID, blockID)
	execArgs := req.Args
	if len(execArgs) == 0 {
		execArgs = []string{execPath}
	}
	spec := launchSpec{
		Path: execPath,
		Args: execArgs,
		Dir:  req.Dir,
		Env:  specEnv,
	}

	sendErr := sendGoAndSpec(conn, stdinFile, req.Stdout, req.Stderr, spec)
	if closeStdinAfterSend && stdinFile != nil {
		_ = stdinFile.Close()
	}
	if sendErr != nil {
		if boundNotified && req.OnExecFailed != nil {
			req.OnExecFailed(boundPID, sendErr)
		}
		return nil, wrapLaunchError(fmt.Errorf("dispatch agent spec to Tab 2 pane: %w", sendErr))
	}

	// Wait for the CLOEXEC handshake socket to close (proving execve succeeded)
	// or return the helper's exec error text.
	if execErr := awaitHelperExec(conn, rexExecConfirmTimeout); execErr != nil {
		if boundNotified && req.OnExecFailed != nil {
			req.OnExecFailed(boundPID, execErr)
		}
		return nil, fmt.Errorf("exec %s in Rex Tab 2 pane: %w", req.Path, execErr)
	}

	if pane != nil {
		pane.WriteString(formatStartBanner(req.AgentName, req.Purpose, boundPID, req.Dir))
	}

	proc := &StartedProcess{
		rexBin:      rexBin,
		sessionID:   sessionID,
		blockID:     blockID,
		pid:         boundPID,
		pgid:        boundPGID,
		tempDir:     tempDir,
		pane:        pane,
		waitCancel:  waitCancel,
		resultCh:    make(chan error, 1),
		pipesDoneCh: make(chan struct{}),
	}
	cleanupNeeded = false
	go proc.supervise(ctx, waitDoneCh)
	return proc, nil
}

func (p *StartedProcess) supervise(ctx context.Context, waitDoneCh <-chan rexWaitOutcome) {
	cancelDone := make(chan struct{})
	defer close(cancelDone)

	// Wire invocation context cancellation directly to the verified Tab 2
	// process group (-PGID) using no-mistakes' SIGTERM -> SIGKILL contract.
	go func() {
		select {
		case <-ctx.Done():
			_ = shellenv.CancelProcessGroup(p.pgid)
			timer := time.NewTimer(rexCancelWaitGrace)
			defer timer.Stop()
			select {
			case <-cancelDone:
			case <-timer.C:
				if p.pane != nil {
					p.pane.Close()
				}
				p.waitCancel()
			}
		case <-cancelDone:
		}
	}()

	// Close the daemon's dup of the Tab 2 PTY slave as soon as the agent exits
	// (or becomes a zombie awaiting Rex's waitpid/PTY drain) so a Rex server
	// that drains PTY output before emitting child_exited can never deadlock.
	ticker := time.NewTicker(rexExitPollInterval)
	defer ticker.Stop()

	paneClosed := false
	closePane := func() {
		if paneClosed {
			return
		}
		paneClosed = true
		if p.pane != nil {
			p.pane.Close()
		}
	}

	var outcome rexWaitOutcome
	pipesDone := p.pipesDoneCh
	for {
		select {
		case outcome = <-waitDoneCh:
			closePane()
			p.resultCh <- p.resolveWaitOutcome(outcome)
			return
		case <-pipesDone:
			pipesDone = nil
			if processExitedOrZombie(p.pid) {
				closePane()
			}
		case <-ticker.C:
			if !paneClosed && processExitedOrZombie(p.pid) {
				closePane()
			}
		}
	}
}

func (p *StartedProcess) resolveWaitOutcome(outcome rexWaitOutcome) error {
	if exit, ok := parseRexExitPayload(outcome.stdout); ok {
		return rexExitToError(exit)
	}
	// Fallback: query Rex's process method on the --keep-open block for
	// last_exit in case `rex wait` exited without writing its JSON line.
	inspectCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if info, err := callBlockProcess(inspectCtx, p.rexBin, p.sessionID, p.blockID); err == nil && info.LastExit != nil {
		return rexExitToError(*info.LastExit)
	}
	if outcome.err == nil {
		return nil
	}
	detail := strings.TrimSpace(string(outcome.stderr))
	if detail == "" {
		detail = strings.TrimSpace(string(outcome.stdout))
	}
	if detail != "" {
		return fmt.Errorf("rex wait (block %s): %w: %s", p.blockID, outcome.err, detail)
	}
	return fmt.Errorf("rex wait (block %s): %w", p.blockID, outcome.err)
}

// DefaultHelperCommand resolves the executable and argv used inside a Rex
// Tab 2 block when Config.HelperCommand is nil. Production builds leave this
// at the default (the running no-mistakes binary with HelperArg); integration
// tests may override it to point at a compiled helper binary.
var DefaultHelperCommand = defaultHelperCommand

func defaultHelperCommand(sockPath string) (string, []string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", nil, fmt.Errorf("resolve no-mistakes executable: %w", err)
	}
	return exe, []string{HelperArg, sockPath}, nil
}

func (l *Launcher) helperCommand(sockPath string) (string, []string, error) {
	if l.cfg.HelperCommand != nil {
		return l.cfg.HelperCommand(sockPath)
	}
	return DefaultHelperCommand(sockPath)
}

// --- Rex CLI JSON types and helpers ---

type rexSessionView struct {
	SessionID      string            `json:"session_id"`
	Label          string            `json:"label"`
	ActiveWindowID string            `json:"active_window_id"`
	Windows        []rexWindowRecord `json:"windows"`
}

type rexWindowRecord struct {
	WindowID       string           `json:"window_id"`
	Label          string           `json:"label"`
	FocusedBlockID string           `json:"focused_block_id"`
	Layers         []rexLayerRecord `json:"layers"`
}

type rexLayerRecord struct {
	LayerID string           `json:"layer_id"`
	Kind    string           `json:"kind"`
	Blocks  []rexBlockRecord `json:"blocks"`
}

type rexBlockRecord struct {
	BlockID string `json:"block_id"`
	Label   string `json:"label"`
}

type rexCreateResult struct {
	WindowID string   `json:"window_id"`
	BlockIDs []string `json:"block_ids"`
}

type rexBlockProcessResult struct {
	LastExit   *rexExitPayload   `json:"last_exit"`
	Child      *rexProcessDetail `json:"child"`
	Foreground *rexProcessDetail `json:"foreground"`
}

type rexProcessDetail struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
}

type rexExitPayload struct {
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
}

type rexWaitOutcome struct {
	stdout []byte
	stderr []byte
	err    error
}

func resolveRexBinary(rexPath string) (string, error) {
	rexPath = strings.TrimSpace(rexPath)
	if rexPath == "" {
		rexPath = "rex"
	}
	resolved, err := exec.LookPath(rexPath)
	if err != nil {
		return "", fmt.Errorf("rex executable %q not found: %w", rexPath, err)
	}
	return resolved, nil
}

func resolveExecutablePath(path string, env []string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("empty agent executable path")
	}
	if strings.ContainsRune(path, os.PathSeparator) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		info, err := os.Stat(abs)
		if err != nil {
			return "", err
		}
		if info.IsDir() {
			return "", fmt.Errorf("%q is a directory", abs)
		}
		return abs, nil
	}
	searchPath := os.Getenv("PATH")
	for _, entry := range env {
		if v, ok := strings.CutPrefix(entry, "PATH="); ok {
			searchPath = v
		}
	}
	for _, dir := range filepath.SplitList(searchPath) {
		if dir == "" {
			dir = "."
		}
		candidate := filepath.Join(dir, path)
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() {
			continue
		}
		if info.Mode()&0o111 != 0 {
			if abs, absErr := filepath.Abs(candidate); absErr == nil {
				return abs, nil
			}
			return candidate, nil
		}
	}
	return "", &exec.Error{Name: path, Err: exec.ErrNotFound}
}

func rexCleanEnv() []string {
	raw := os.Environ()
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		if strings.HasPrefix(entry, "REX_BLOCK=") || strings.HasPrefix(entry, "REX_SESSION=") {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func runRexOutput(ctx context.Context, rexBin string, args ...string) ([]byte, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, rexControlTimeout)
	defer cancel()
	fullArgs := append([]string{"--autostart=false"}, args...)
	cmd := exec.CommandContext(cmdCtx, rexBin, fullArgs...)
	cmd.Env = rexCleanEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	shellenv.ConfigureShellCommand(cmd)
	err := shellenv.RunShellCommand(cmd)
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return nil, fmt.Errorf("rex %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return nil, fmt.Errorf("rex %s: %w", strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

func inspectSession(ctx context.Context, rexBin, target string) (*rexSessionView, error) {
	out, err := runRexOutput(ctx, rexBin, "session", "inspect", target, "--json")
	if err != nil {
		return nil, fmt.Errorf("inspect rex session %q: %w", target, err)
	}
	var view rexSessionView
	if err := json.Unmarshal(out, &view); err != nil {
		return nil, fmt.Errorf("parse rex session inspect output for %q: %w", target, err)
	}
	if strings.TrimSpace(view.SessionID) == "" {
		return nil, fmt.Errorf("rex session %q returned no session_id", target)
	}
	return &view, nil
}

func selectTab2AnchorBlock(tab2 rexWindowRecord) string {
	// Prefer focused_block_id when it lives in Tab 2's tiled layer so we split
	// alongside tiled panes rather than a transient floating overlay.
	var tiledBlocks []string
	var anyBlocks []string
	for _, layer := range tab2.Layers {
		for _, block := range layer.Blocks {
			if strings.TrimSpace(block.BlockID) == "" {
				continue
			}
			anyBlocks = append(anyBlocks, block.BlockID)
			if layer.Kind == "tiled" || layer.Kind == "" {
				tiledBlocks = append(tiledBlocks, block.BlockID)
			}
		}
	}
	if focused := strings.TrimSpace(tab2.FocusedBlockID); focused != "" {
		for _, id := range tiledBlocks {
			if id == focused {
				return focused
			}
		}
	}
	if len(tiledBlocks) > 0 {
		return tiledBlocks[len(tiledBlocks)-1]
	}
	if len(anyBlocks) > 0 {
		return anyBlocks[len(anyBlocks)-1]
	}
	return strings.TrimSpace(tab2.FocusedBlockID)
}

func createTab2Block(ctx context.Context, rexBin string, view *rexSessionView, cfg Config, cwd, label, helperBin string, helperArgs []string) (string, error) {
	focusFlag := "--focus=false"
	if cfg.Focus {
		focusFlag = "--focus=true"
	}
	args := []string{
		"run",
		"-s", view.SessionID,
		"--keep-open",
		"--shell=none",
		focusFlag,
		"--json",
	}
	if cwd != "" {
		args = append(args, "-c", cwd)
	}
	if label != "" {
		args = append(args, "--label", label)
	}
	if len(view.Windows) >= 2 {
		// Tab 2 already exists: split an anchor pane on Tab 2 so we never
		// disturb Tab 1 or unrelated tabs and never create an extra Tab 3.
		tab2 := view.Windows[1]
		args = append(args, "--split="+cfg.SplitDirection)
		if anchor := selectTab2AnchorBlock(tab2); anchor != "" {
			args = append(args, "-b", anchor)
		} else if tab2.WindowID != "" {
			args = append(args, "-w", tab2.WindowID)
		}
	}
	args = append(args, "--", helperBin)
	args = append(args, helperArgs...)

	out, err := runRexOutput(ctx, rexBin, args...)
	if err != nil {
		return "", fmt.Errorf("create Tab 2 pane in session %q: %w", view.SessionID, err)
	}
	var created rexCreateResult
	if err := json.Unmarshal(out, &created); err != nil {
		return "", fmt.Errorf("parse rex run result: %w", err)
	}
	if len(created.BlockIDs) == 0 || strings.TrimSpace(created.BlockIDs[0]) == "" {
		return "", errors.New("rex run returned no block_id")
	}
	return strings.TrimSpace(created.BlockIDs[0]), nil
}

func callBlockProcess(ctx context.Context, rexBin, sessionID, blockID string) (*rexBlockProcessResult, error) {
	out, err := runRexOutput(ctx, rexBin, "block", "call", "-s", sessionID, "-b", blockID, "process")
	if err != nil {
		return nil, err
	}
	var res rexBlockProcessResult
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, fmt.Errorf("parse rex block process result: %w", err)
	}
	return &res, nil
}

func verifyBlockProcess(ctx context.Context, rexBin, sessionID, blockID string, wantPID int) error {
	deadline := time.Now().Add(rexVerifyProcessTimeout)
	for {
		info, err := callBlockProcess(ctx, rexBin, sessionID, blockID)
		if err != nil {
			return fmt.Errorf("verify Tab 2 block %s process: %w", blockID, err)
		}
		if info.LastExit != nil {
			return fmt.Errorf("Tab 2 block %s exited before handshake completed (exit_code=%d)", blockID, info.LastExit.ExitCode)
		}
		if info.Child != nil {
			if info.Child.PID != wantPID {
				return fmt.Errorf("Tab 2 block %s child pid=%d does not match authenticated helper pid=%d", blockID, info.Child.PID, wantPID)
			}
			return nil
		}
		if info.Foreground != nil {
			if info.Foreground.PID != wantPID {
				return fmt.Errorf("Tab 2 block %s foreground pid=%d does not match authenticated helper pid=%d", blockID, info.Foreground.PID, wantPID)
			}
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("Tab 2 block %s did not report a live child pid matching helper pid=%d", blockID, wantPID)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(rexVerifyProcessPoll):
		}
	}
}

func startRexWait(ctx context.Context, rexBin, sessionID, blockID string) (*exec.Cmd, <-chan rexWaitOutcome, error) {
	cmd := exec.CommandContext(ctx, rexBin, "--autostart=false", "wait", "-s", sessionID, blockID, "--json")
	cmd.Env = rexCleanEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	shellenv.ConfigureShellCommand(cmd)
	if err := shellenv.StartShellCommand(cmd); err != nil {
		return nil, nil, fmt.Errorf("start rex wait for block %s: %w", blockID, err)
	}
	ch := make(chan rexWaitOutcome, 1)
	go func() {
		err := cmd.Wait()
		shellenv.TerminateShellCommandGroup(cmd)
		ch <- rexWaitOutcome{
			stdout: stdout.Bytes(),
			stderr: stderr.Bytes(),
			err:    err,
		}
	}()
	return cmd, ch, nil
}

func closeRexBlock(ctx context.Context, rexBin, sessionID, blockID string) error {
	_, err := runRexOutput(ctx, rexBin, "block", "close", "-s", sessionID, blockID)
	return err
}

func parseRexExitPayload(raw []byte) (rexExitPayload, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return rexExitPayload{}, false
	}
	// If multiple lines were written, inspect the last JSON object line.
	lines := bytes.Split(trimmed, []byte{'\n'})
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(line, &rawMap); err != nil {
			continue
		}
		if _, ok := rawMap["exit_code"]; !ok {
			continue
		}
		var payload rexExitPayload
		if err := json.Unmarshal(line, &payload); err == nil {
			return payload, true
		}
	}
	return rexExitPayload{}, false
}

func rexExitToError(payload rexExitPayload) error {
	if payload.ExitCode == 0 && strings.TrimSpace(payload.Error) == "" {
		return nil
	}
	return &ExitError{Code: payload.ExitCode, Detail: payload.Error}
}

// --- Handshake socket helpers ---

func newHandshakeSocketPath() (dir, sockPath string, err error) {
	dir, err = os.MkdirTemp("", "nm-rex-*")
	if err != nil {
		return "", "", fmt.Errorf("create handshake temp dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", fmt.Errorf("chmod handshake temp dir: %w", err)
	}
	sockPath = filepath.Join(dir, "s")
	if len(sockPath) > maxUnixSocketPathBytes {
		_ = os.RemoveAll(dir)
		dir, err = os.MkdirTemp("/tmp", "nm-rex-*")
		if err != nil {
			return "", "", fmt.Errorf("create fallback handshake temp dir: %w", err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			_ = os.RemoveAll(dir)
			return "", "", fmt.Errorf("chmod fallback handshake temp dir: %w", err)
		}
		sockPath = filepath.Join(dir, "s")
		if len(sockPath) > maxUnixSocketPathBytes {
			_ = os.RemoveAll(dir)
			return "", "", fmt.Errorf("handshake socket path %q exceeds Unix socket limit", sockPath)
		}
	}
	return dir, sockPath, nil
}

func acceptHandshakeConn(ctx context.Context, listener *net.UnixListener, timeout time.Duration) (*net.UnixConn, error) {
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = listener.SetDeadline(deadline)

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.SetDeadline(time.Now())
		case <-done:
		}
	}()

	conn, err := listener.AcceptUnix()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return conn, nil
}

func recvHelloAndPaneFD(conn *net.UnixConn) (*os.File, error) {
	_ = conn.SetReadDeadline(time.Now().Add(rexHandshakeTimeout))
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4*2))
	n, oobn, flags, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, err
	}
	if flags&unix.MSG_CTRUNC != 0 {
		return nil, errors.New("hello control message truncated")
	}
	if n != 1 || buf[0] != helloByte {
		return nil, fmt.Errorf("unexpected hello token %q", string(buf[:n]))
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("parse hello control message: %w", err)
	}
	var fds []int
	for _, msg := range msgs {
		parsed, err := unix.ParseUnixRights(&msg)
		if err != nil {
			closeFDs(fds)
			return nil, fmt.Errorf("parse hello SCM_RIGHTS: %w", err)
		}
		fds = append(fds, parsed...)
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
	}
	if len(fds) == 0 {
		return nil, nil
	}
	pane := os.NewFile(uintptr(fds[0]), "rex-pane-pty")
	if len(fds) > 1 {
		closeFDs(fds[1:])
	}
	return pane, nil
}

func prepareStdinFD(r io.Reader) (file *os.File, closeAfterSend bool, err error) {
	if r == nil {
		devNull, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
		if err != nil {
			return nil, false, err
		}
		return devNull, true, nil
	}
	if f, ok := r.(*os.File); ok {
		// Mirror os/exec.Cmd.Start: when StdinPipe() supplied a pipe read end,
		// the parent closes its copy after transferring it to the child so EOF
		// propagates when the caller closes the write end.
		return f, true, nil
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, false, err
	}
	go func() {
		_, _ = io.Copy(pw, r)
		_ = pw.Close()
	}()
	return pr, true, nil
}

func sendGoAndSpec(conn *net.UnixConn, stdin, stdout, stderr *os.File, spec launchSpec) error {
	_ = conn.SetWriteDeadline(time.Now().Add(rexHandshakeTimeout))
	rights := unix.UnixRights(int(stdin.Fd()), int(stdout.Fd()), int(stderr.Fd()))
	if _, _, err := conn.WriteMsgUnix([]byte{goByte}, rights, nil); err != nil {
		return err
	}
	return writeLaunchSpec(conn, spec)
}

func awaitHelperExec(conn *net.UnixConn, timeout time.Duration) error {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	msg, err := io.ReadAll(io.LimitReader(conn, 8192))
	if err != nil {
		return fmt.Errorf("confirm Tab 2 exec: %w", err)
	}
	if text := strings.TrimSpace(string(msg)); text != "" {
		return errors.New(text)
	}
	return nil
}

func buildPaneEnv(env []string, sessionID, blockID string) []string {
	if env == nil {
		env = os.Environ()
	}
	out := make([]string, 0, len(env)+2)
	for _, entry := range env {
		if strings.HasPrefix(entry, "REX_BLOCK=") || strings.HasPrefix(entry, "REX_SESSION=") {
			continue
		}
		out = append(out, entry)
	}
	// Insert Rex pane identity ahead of trailing gate markers so
	// NO_MISTAKES_GATE=1 and COMPACT_ADVISER_DISABLE=1 remain authoritative.
	result := make([]string, 0, len(out)+2)
	result = append(result, "REX_SESSION="+sessionID, "REX_BLOCK="+blockID)
	result = append(result, out...)
	return result
}

func formatStartBanner(agentName, purpose string, pid int, dir string) string {
	label := agentName
	if label == "" {
		label = "agent"
	}
	if purpose != "" {
		label += " (" + purpose + ")"
	}
	if dir != "" {
		return fmt.Sprintf("[no-mistakes] %s pid=%d cwd=%s\n", label, pid, dir)
	}
	return fmt.Sprintf("[no-mistakes] %s pid=%d\n", label, pid)
}

// --- Non-blocking pane display writer ---

type paneWriter struct {
	file      *os.File
	ch        chan []byte
	done      chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
}

func newPaneWriter(file *os.File) *paneWriter {
	pw := &paneWriter{
		file: file,
		ch:   make(chan []byte, 256),
		done: make(chan struct{}),
	}
	go pw.loop()
	return pw
}

func (w *paneWriter) loop() {
	defer close(w.done)
	for chunk := range w.ch {
		if _, err := w.file.Write(chunk); err != nil {
			return
		}
	}
}

func (w *paneWriter) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	copied := make([]byte, len(p))
	copy(copied, p)
	select {
	case w.ch <- copied:
	default:
		// Never stall native stdout/stderr pipe consumption if the terminal
		// client is slow or scrolled back.
	}
}

func (w *paneWriter) WriteString(s string) {
	w.Write([]byte(s))
}

func (w *paneWriter) Close() {
	w.closeOnce.Do(func() {
		w.mu.Lock()
		w.closed = true
		close(w.ch)
		w.mu.Unlock()

		timer := time.NewTimer(200 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-w.done:
		case <-timer.C:
		}
		_ = w.file.Close()
	})
}

// --- Process exit / zombie detection ---

func processExitedOrZombie(pid int) bool {
	if pid <= 1 {
		return true
	}
	err := syscall.Kill(pid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return true
	}
	if err != nil {
		return false
	}
	if runtime.GOOS == "linux" {
		return linuxProcessZombie(pid)
	}
	return psProcessZombie(pid)
}

func linuxProcessZombie(pid int) bool {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	closeParen := bytes.LastIndexByte(data, ')')
	if closeParen < 0 || closeParen+2 >= len(data) {
		return false
	}
	state := data[closeParen+2]
	return state == 'Z' || state == 'X' || state == 'x'
}

func psProcessZombie(pid int) bool {
	cmd := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "stat=")
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		return errors.As(err, &ee)
	}
	state := strings.TrimSpace(string(out))
	return state == "" || strings.HasPrefix(state, "Z")
}
