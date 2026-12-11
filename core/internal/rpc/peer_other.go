//go:build !darwin && !windows

package rpc

import (
	"net"
	"os"
)

// PeerCred holds authenticated local peer UID/GID.
type PeerCred struct {
	UID uint32
	GID uint32
}

func verifyPeerAuth(conn net.Conn) (PeerCred, error) {
	return PeerCred{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}, nil
}

func verifyPeerAuthAfterRead(conn net.Conn) (PeerCred, error) {
	return PeerCred{}, nil
}
