//go:build unix && !linux && !darwin

package rexlauncher

import (
	"errors"
	"net"
)

func peerCredentials(*net.UnixConn) (int, int, error) {
	return 0, 0, errors.New("kernel peer-PID authentication for Rex launcher is not supported on this platform")
}
