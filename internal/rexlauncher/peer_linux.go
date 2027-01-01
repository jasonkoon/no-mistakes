//go:build linux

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
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			getErr = err
			return
		}
		if cred == nil || cred.Pid <= 0 {
			getErr = fmt.Errorf("kernel returned invalid peer credentials")
			return
		}
		pid = int(cred.Pid)
		uid = int(cred.Uid)
	}); ctrlErr != nil {
		return 0, 0, fmt.Errorf("inspect peer credentials: %w", ctrlErr)
	}
	if getErr != nil {
		return 0, 0, fmt.Errorf("read SO_PEERCRED: %w", getErr)
	}
	return pid, uid, nil
}
