//go:build unix

package rexlauncher

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	helloByte          = 'H'
	goByte             = 'G'
	maxLaunchSpecBytes = 32 * 1024 * 1024
	helperIOTimeout    = 30 * time.Second
)

type launchSpec struct {
	Path string   `json:"path"`
	Args []string `json:"args"`
	Dir  string   `json:"dir,omitempty"`
	Env  []string `json:"env,omitempty"`
}

// RunHelper executes the internal Rex Tab 2 pane launcher when no-mistakes is
// invoked with HelperArg. It runs directly as the Rex terminal block's
// foreground child (--shell=none), completes the kernel-authenticated PID/PGID
// handshake with the no-mistakes daemon, receives the native stdin/stdout/stderr
// pipe descriptors and launch spec in memory (never via argv or saved Rex
// metadata), and replaces itself with the real pipeline agent via syscall.Exec.
//
// Once syscall.Exec succeeds, no wrapper process remains: the bound PID and
// process group belong directly to the real agent process.
func RunHelper(args []string) (handled bool, exitCode int, err error) {
	if len(args) == 0 || args[0] != HelperArg {
		return false, 0, nil
	}
	if len(args) != 2 || strings.TrimSpace(args[1]) == "" {
		return true, 2, fmt.Errorf("%s requires a handshake socket path", HelperArg)
	}
	code, runErr := runRexExecHelper(args[1])
	return true, code, runErr
}

func runRexExecHelper(sockPath string) (int, error) {
	// Ensure this process leads its own process group (PGID == PID). Real Rex
	// terminal blocks start children with setsid() so PGID == PID already holds;
	// calling setpgid(0, 0) only when needed also supports non-setsid test rigs
	// without failing on a session leader.
	pid := os.Getpid()
	if pgid, err := syscall.Getpgid(pid); err == nil && pgid != pid {
		_ = syscall.Setpgid(0, 0)
	}

	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return 1, fmt.Errorf("connect rex launch handshake socket: %w", err)
	}
	defer conn.Close()

	// Ensure the handshake socket closes atomically on a successful execve so
	// the daemon receives EOF to confirm exec succeeded.
	if raw, rawErr := conn.SyscallConn(); rawErr == nil {
		_ = raw.Control(func(fd uintptr) {
			unix.CloseOnExec(int(fd))
		})
	}

	_ = conn.SetDeadline(time.Now().Add(helperIOTimeout))

	// Send hello + dup of fd 1 (the Rex Tab 2 PTY slave) so the daemon can
	// stream readable live progress into the foreground pane while keeping
	// native stdout/stderr pipes 100% lossless and separate.
	helloRights := unix.UnixRights(int(os.Stdout.Fd()))
	if _, _, err := conn.WriteMsgUnix([]byte{helloByte}, helloRights, nil); err != nil {
		return 1, fmt.Errorf("send rex launch hello: %w", err)
	}

	// Wait for daemon's verified "go" signal carrying [stdin, stdout, stderr].
	fds, err := recvGoAndFDs(conn)
	if err != nil {
		return 1, fmt.Errorf("receive rex launch descriptors: %w", err)
	}
	defer closeFDs(fds)

	spec, err := readLaunchSpec(conn)
	if err != nil {
		return 1, fmt.Errorf("receive rex launch spec: %w", err)
	}
	if strings.TrimSpace(spec.Path) == "" {
		reportHelperExecError(conn, errors.New("empty executable path in launch spec"))
		return 127, errors.New("empty executable path in launch spec")
	}

	// Preserve the Rex PTY's TERM when the daemon environment omitted it.
	env := backfillTermEnv(spec.Env, os.Getenv("TERM"))

	if spec.Dir != "" {
		if err := syscall.Chdir(spec.Dir); err != nil {
			reportHelperExecError(conn, fmt.Errorf("chdir %q: %w", spec.Dir, err))
			return 127, err
		}
	}

	if err := installStdioFDs(fds[0], fds[1], fds[2]); err != nil {
		reportHelperExecError(conn, fmt.Errorf("bind stdio descriptors: %w", err))
		return 127, err
	}
	// installStdioFDs closed or relocated the originals; clear slice so defer
	// does not double-close reassigned descriptors.
	fds = nil

	execArgs := spec.Args
	if len(execArgs) == 0 {
		execArgs = []string{spec.Path}
	}
	execErr := syscall.Exec(spec.Path, execArgs, env)
	reportHelperExecError(conn, execErr)
	return 127, execErr
}

func recvGoAndFDs(conn *net.UnixConn) ([]int, error) {
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4*4))
	n, oobn, flags, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, err
	}
	if flags&unix.MSG_CTRUNC != 0 {
		return nil, errors.New("control message truncated")
	}
	if n != 1 || buf[0] != goByte {
		return nil, fmt.Errorf("unexpected launch handshake token %q", string(buf[:n]))
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("parse control message: %w", err)
	}
	var fds []int
	for _, msg := range msgs {
		parsed, err := unix.ParseUnixRights(&msg)
		if err != nil {
			closeFDs(fds)
			return nil, fmt.Errorf("parse SCM_RIGHTS: %w", err)
		}
		fds = append(fds, parsed...)
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
	}
	if len(fds) != 3 {
		closeFDs(fds)
		return nil, fmt.Errorf("expected 3 stdio descriptors, received %d", len(fds))
	}
	return fds, nil
}

func writeLaunchSpec(w io.Writer, spec launchSpec) error {
	payload, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	if len(payload) > maxLaunchSpecBytes {
		return fmt.Errorf("launch spec exceeds %d bytes", maxLaunchSpecBytes)
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

func readLaunchSpec(r io.Reader) (launchSpec, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return launchSpec{}, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > maxLaunchSpecBytes {
		return launchSpec{}, fmt.Errorf("invalid launch spec length %d", size)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return launchSpec{}, err
	}
	var spec launchSpec
	if err := json.Unmarshal(payload, &spec); err != nil {
		return launchSpec{}, err
	}
	return spec, nil
}

func installStdioFDs(stdinFD, stdoutFD, stderrFD int) error {
	src := [3]int{stdinFD, stdoutFD, stderrFD}
	// Move any descriptor sitting in 0..2 up to >=3 before dup2 so none of
	// the three targets can clobber another source descriptor.
	for i := range src {
		if src[i] < 3 {
			moved, err := unix.FcntlInt(uintptr(src[i]), unix.F_DUPFD_CLOEXEC, 3)
			if err != nil {
				closeFDs(src[:])
				return err
			}
			_ = unix.Close(src[i])
			src[i] = moved
		}
	}
	for target, fd := range src {
		if err := dup2ClearCloexec(fd, target); err != nil {
			closeFDs(src[:])
			return err
		}
	}
	closeFDs(src[:])
	return nil
}

func dup2ClearCloexec(oldfd, newfd int) error {
	if oldfd != newfd {
		if err := unix.Dup2(oldfd, newfd); err != nil {
			return err
		}
	}
	_, err := unix.FcntlInt(uintptr(newfd), unix.F_SETFD, 0)
	return err
}

func closeFDs(fds []int) {
	for _, fd := range fds {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
}

func reportHelperExecError(conn *net.UnixConn, err error) {
	if conn == nil || err == nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte(err.Error()))
}

func backfillTermEnv(env []string, term string) []string {
	if strings.TrimSpace(term) == "" {
		return env
	}
	for _, entry := range env {
		if strings.HasPrefix(entry, "TERM=") {
			return env
		}
	}
	out := make([]string, 0, len(env)+1)
	out = append(out, "TERM="+term)
	out = append(out, env...)
	return out
}
