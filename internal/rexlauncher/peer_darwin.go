//go:build darwin

package rexlauncher

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func peerCredentials(conn *net.UnixConn) (pid, uid int, err error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, fmt.Errorf("inspect peer credentials: %w", err)
	}
	var getErr error
	if ctrlErr := raw.Control(func(fd uintptr) {
		p, err := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if err != nil {
			getErr = fmt.Errorf("read LOCAL_PEERPID: %w", err)
			return
		}
		if p <= 0 {
			getErr = fmt.Errorf("kernel returned invalid peer pid %d", p)
			return
		}
		ucred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			getErr = fmt.Errorf("read LOCAL_PEERCRED: %w", err)
			return
		}
		if ucred == nil {
			getErr = fmt.Errorf("kernel returned empty LOCAL_PEERCRED")
			return
		}
		pid = p
		uid = int(ucred.Uid)
	}); ctrlErr != nil {
		return 0, 0, fmt.Errorf("inspect peer credentials: %w", ctrlErr)
	}
	if getErr != nil {
		return 0, 0, getErr
	}
	return pid, uid, nil
}
