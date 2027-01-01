package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/kunchenguid/no-mistakes/internal/rexlauncher"
	"github.com/kunchenguid/no-mistakes/internal/shellenv"
)

// NativeCommandLauncher overrides how native CLI adapters start and manage
// their agent subprocess (for example, launching it as a foreground process in
// a Tab 2 Rex pane with verified PID/PGID binding).
type NativeCommandLauncher interface {
	Start(ctx context.Context, req rexlauncher.LaunchRequest) (*rexlauncher.StartedProcess, error)
}

// ownedChildrenSettleWindow bounds how long the owned-children probe re-checks
// an exited agent's process group or job before refusing its result (issue
// #1614). A member that was merely finishing when the leader exited - a test
// runner's last worker, a toolchain helper mid-shutdown - leaves inside this
// window, while a genuinely surviving child is still refused and reaped by the
// deferred group terminate.
const ownedChildrenSettleWindow = 2 * time.Second

type nativeAgentCommand struct {
	cmd            *exec.Cmd
	rexProc        *rexlauncher.StartedProcess
	waitDelay      time.Duration
	stdout         *nativeAgentPipe
	stderr         *nativeAgentPipe
	waitCh         chan error
	terminateOnce  sync.Once
	closePipesOnce sync.Once
	waitOnce       sync.Once
	waitErr        error
	pipeMu         sync.Mutex
	remainingPipes int
	pipesDone      chan struct{}
}

func writeNativeAgentStdin(stdin io.WriteCloser, prompt string) <-chan error {
	errCh := make(chan error, 1)
	go func() {
		_, writeErr := io.WriteString(stdin, prompt)
		closeErr := stdin.Close()
		errCh <- errors.Join(writeErr, closeErr)
	}()
	return errCh
}

type nativeAgentPipe struct {
	file     *os.File
	done     func()
	doneOnce sync.Once
	// activity, when set, is called for every non-empty read. It is the only
	// evidence no-mistakes has that a native agent is still alive during the
	// long tool-using stretches that produce no assistant prose.
	activity func()
	// mirror, when set, forwards a non-blocking copy of each read chunk to an
	// external foreground display sink (such as the Tab 2 Rex pane PTY).
	mirror func([]byte)
}

func (p *nativeAgentPipe) Read(b []byte) (int, error) {
	n, err := p.file.Read(b)
	if n > 0 {
		if p.activity != nil {
			p.activity()
		}
		if p.mirror != nil {
			p.mirror(b[:n])
		}
	}
	if err != nil {
		p.markDone()
	}
	return n, err
}

func (p *nativeAgentPipe) Close() error {
	err := p.file.Close()
	p.markDone()
	return err
}

func (p *nativeAgentPipe) markDone() {
	p.doneOnce.Do(p.done)
}

// startNativeAgentCommand starts cmd with dedicated stdout/stderr pipes.
// activity, when non-nil, is invoked on every non-empty read from either pipe;
// see LifecyclePhaseActivity for why subprocess byte liveness - not assistant
// prose - is the signal that distinguishes a working agent from a wedged one.
func startNativeAgentCommand(cmd *exec.Cmd, activity func(), requireCompletedChildren bool) (*nativeAgentCommand, error) {
	return startNativeAgentCommandWithLauncher(context.Background(), nil, cmd, RunOpts{}, "", activity, requireCompletedChildren, nil)
}

func startNativeAgentCommandWithLauncher(
	ctx context.Context,
	launcher NativeCommandLauncher,
	cmd *exec.Cmd,
	opts RunOpts,
	agentName string,
	activity func(),
	requireCompletedChildren bool,
	onStarted func(pid int),
) (*nativeAgentCommand, error) {
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}

	oomBase, oomOK := shellenv.OOMKillBaseline()
	if launcher != nil {
		rexProc, startErr := launcher.Start(ctx, rexlauncher.LaunchRequest{
			Path:      cmd.Path,
			Args:      cmd.Args,
			Dir:       cmd.Dir,
			Env:       cmd.Env,
			Stdin:     cmd.Stdin,
			Stdout:    stdoutW,
			Stderr:    stderrW,
			AgentName: agentName,
			Purpose:   opts.Purpose,
			WaitDelay: cmd.WaitDelay,
			OnBound: func(pid, _ int) {
				if onStarted != nil {
					onStarted(pid)
				}
			},
			OnExecFailed: func(pid int, execErr error) {
				if agentName != "" {
					emitAgentExited(opts, agentName, pid, execErr)
				}
			},
		})
		_ = stdoutW.Close()
		_ = stderrW.Close()
		if startErr != nil {
			if f, ok := cmd.Stdin.(*os.File); ok && f != nil && f != os.Stdin {
				_ = f.Close()
			}
			_ = stdoutR.Close()
			_ = stderrR.Close()
			return nil, startErr
		}

		started := &nativeAgentCommand{
			cmd:            cmd,
			rexProc:        rexProc,
			waitDelay:      cmd.WaitDelay,
			waitCh:         make(chan error, 1),
			remainingPipes: 2,
			pipesDone:      make(chan struct{}),
		}
		started.stdout = &nativeAgentPipe{file: stdoutR, done: started.markPipeDone, activity: activity, mirror: rexProc.MirrorOutput}
		started.stderr = &nativeAgentPipe{file: stderrR, done: started.markPipeDone, activity: activity, mirror: rexProc.MirrorOutput}
		go func() {
			err := shellenv.AttributeOOMKill(oomBase, oomOK, rexProc.Wait())
			if err == nil && requireCompletedChildren {
				active, members, probeErr := shellenv.ProcessGroupActive(rexProc.PGID(), ownedChildrenSettleWindow)
				if probeErr != nil {
					err = fmt.Errorf("native check completion is unverified: %w", probeErr)
					if members != "" {
						err = fmt.Errorf("%w; last observed %s", err, members)
					}
				} else if active {
					msg := "native check completion is unverified: agent exited with active owned children"
					if members != "" {
						msg += ": " + members
					}
					err = errors.New(msg)
				}
			}
			started.terminate()
			rexProc.Close()
			started.waitCh <- started.waitForPipes(err)
		}()
		return started, nil
	}

	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	if err := shellenv.StartShellCommand(cmd); err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		return nil, err
	}
	_ = stdoutW.Close()
	_ = stderrW.Close()

	started := &nativeAgentCommand{
		cmd:            cmd,
		waitDelay:      cmd.WaitDelay,
		waitCh:         make(chan error, 1),
		remainingPipes: 2,
		pipesDone:      make(chan struct{}),
	}
	started.stdout = &nativeAgentPipe{file: stdoutR, done: started.markPipeDone, activity: activity}
	started.stderr = &nativeAgentPipe{file: stderrR, done: started.markPipeDone, activity: activity}
	if onStarted != nil {
		onStarted(started.pid())
	}
	go func() {
		err := shellenv.AttributeOOMKill(oomBase, oomOK, cmd.Wait())
		if err == nil && requireCompletedChildren {
			active, members, probeErr := shellenv.ShellCommandGroupActive(cmd, ownedChildrenSettleWindow)
			if probeErr != nil {
				err = fmt.Errorf("native check completion is unverified: %w", probeErr)
				if members != "" {
					err = fmt.Errorf("%w; last observed %s", err, members)
				}
			} else if active {
				msg := "native check completion is unverified: agent exited with active owned children"
				if members != "" {
					msg += ": " + members
				}
				err = errors.New(msg)
			}
		}
		started.terminate()
		started.waitCh <- started.waitForPipes(err)
	}()
	return started, nil
}

func (c *nativeAgentCommand) markPipeDone() {
	c.pipeMu.Lock()
	c.remainingPipes--
	done := c.remainingPipes == 0
	c.pipeMu.Unlock()
	if done {
		close(c.pipesDone)
		if c.rexProc != nil {
			c.rexProc.NotifyPipesDone()
		}
	}
}

func (c *nativeAgentCommand) pid() int {
	if c == nil {
		return 0
	}
	if c.rexProc != nil {
		return c.rexProc.PID()
	}
	if c.cmd == nil || c.cmd.Process == nil {
		return 0
	}
	return c.cmd.Process.Pid
}

func (c *nativeAgentCommand) waitForPipes(waitErr error) error {
	if c.waitDelay <= 0 {
		<-c.pipesDone
		return waitErr
	}
	timer := time.NewTimer(c.waitDelay)
	defer timer.Stop()
	select {
	case <-c.pipesDone:
		return waitErr
	case <-timer.C:
		c.closePipes()
		if waitErr == nil {
			return exec.ErrWaitDelay
		}
		return waitErr
	}
}

func (c *nativeAgentCommand) terminate() {
	c.terminateOnce.Do(func() {
		if c.rexProc != nil {
			c.rexProc.Terminate()
			return
		}
		shellenv.TerminateShellCommandGroup(c.cmd)
	})
}

// waitAfterParseError reaps the agent after its output failed to parse and
// returns the parse error. A WaitDelay expiry is attached to it rather than
// substituted for it, so the real cause is never hidden.
func (c *nativeAgentCommand) waitAfterParseError(parseErr error) error {
	c.terminate()
	c.closePipes()
	if waitErr := c.wait(); errors.Is(waitErr, exec.ErrWaitDelay) {
		return fmt.Errorf("%w (%v)", parseErr, waitErr)
	}
	return parseErr
}

// closedByWaitDelay reports whether parseErr is only the stdout read failing
// because WaitDelay force-closed a pipe that an escaped descendant of a cleanly
// exited agent kept open. Call it after waitAfterParseError.
func (c *nativeAgentCommand) closedByWaitDelay(parseErr error) bool {
	return errors.Is(parseErr, os.ErrClosed) && errors.Is(c.wait(), exec.ErrWaitDelay)
}

// waitKeepingResult returns the agent's wait error, except that a bare
// WaitDelay expiry is not an error once the caller holds a finished result:
// the agent exited cleanly and only a lingering descendant held a pipe open.
func (c *nativeAgentCommand) waitKeepingResult(finished bool) error {
	err := c.wait()
	if finished && errors.Is(err, exec.ErrWaitDelay) {
		return nil
	}
	return err
}

func (c *nativeAgentCommand) wait() error {
	c.waitOnce.Do(func() { c.waitErr = <-c.waitCh })
	return c.waitErr
}

func (c *nativeAgentCommand) closePipes() {
	c.closePipesOnce.Do(func() {
		_ = c.stdout.Close()
		_ = c.stderr.Close()
	})
}
