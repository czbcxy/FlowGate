//go:build darwin

// Clean-room macOS Unix domain socket peer credential verification using Apple SDK:
//   - <sys/un.h> LOCAL_PEERCRED (0x001)
//   - <sys/ucred.h> struct xucred (cr_uid)
package rpc

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// PeerCred holds authenticated local peer UID/GID obtained from the kernel.
type PeerCred struct {
	UID uint32
	GID uint32
}

// verifyPeerAuth verifies that the Unix socket peer belongs to the same effective UID
// as the FlowGate daemon (or root UID 0) via macOS LOCAL_PEERCRED.
func verifyPeerAuth(conn net.Conn) (PeerCred, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return PeerCred{}, errors.New("rpc: connection is not a Unix domain socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("rpc: syscall conn: %w", err)
	}

	var cred *unix.Xucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return PeerCred{}, fmt.Errorf("rpc: raw control: %w", err)
	}
	if sockErr != nil {
		return PeerCred{}, fmt.Errorf("rpc: getsockopt LOCAL_PEERCRED: %w", sockErr)
	}

	myUID := uint32(os.Geteuid())
	if cred.Uid != myUID && cred.Uid != 0 {
		return PeerCred{}, fmt.Errorf("rpc: peer UID %d unauthorized (daemon UID %d)", cred.Uid, myUID)
	}
	var gid uint32
	if cred.Ngroups > 0 {
		gid = cred.Groups[0]
	}
	return PeerCred{UID: cred.Uid, GID: gid}, nil
}
