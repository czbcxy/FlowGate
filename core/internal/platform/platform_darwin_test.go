//go:build darwin

package platform

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestDarwinProcessLookupTCPAndAncestors(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err == nil {
			defer conn.Close()
			buf := make([]byte, 1)
			_, _ = conn.Read(buf)
		}
	}()

	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial tcp4: %v", err)
	}
	defer client.Close()

	localAP := netip.MustParseAddrPort(client.LocalAddr().String())
	remoteAP := netip.MustParseAddrPort(client.RemoteAddr().String())

	lookup := NewDarwinProcessLookup(64)
	info, err := lookup.LookupByEndpoint("tcp", localAP, remoteAP)
	if err != nil {
		t.Fatalf("LookupByEndpoint(tcp, %s -> %s) failed: %v", localAP, remoteAP, err)
	}

	wantPID := int32(os.Getpid())
	if info.PID != wantPID {
		t.Fatalf("expected PID %d, got %d (info=%+v)", wantPID, info.PID, info)
	}
	if info.Path == "" {
		t.Fatalf("expected non-empty executable path from proc_pidpath")
	}
	exePath, _ := os.Executable()
	if filepath.Base(info.Path) != filepath.Base(exePath) {
		t.Fatalf("expected executable base %q, got %q (full=%q)", filepath.Base(exePath), filepath.Base(info.Path), info.Path)
	}
	if info.PPID <= 0 {
		t.Fatalf("expected valid PPID > 0, got %d", info.PPID)
	}
	if len(info.Ancestors) == 0 {
		t.Fatalf("expected non-empty ancestor process chain, got empty (ppid=%d)", info.PPID)
	}
	if info.Ancestors[0].PID != info.PPID {
		t.Fatalf("expected first ancestor PID %d to equal PPID %d", info.Ancestors[0].PID, info.PPID)
	}

	// Verify concurrent singleflight + LRU cache hit safety under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := lookup.LookupByEndpoint("tcp", localAP, remoteAP)
			if err != nil {
				t.Errorf("concurrent lookup failed: %v", err)
				return
			}
			if got.PID != wantPID {
				t.Errorf("concurrent lookup PID mismatch: got %d want %d", got.PID, wantPID)
			}
		}()
	}
	wg.Wait()

	_ = client.Close()
	<-done
}

func TestDarwinProcessLookupUDP(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer srv.Close()

	conn, err := net.Dial("udp4", srv.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial udp4: %v", err)
	}
	defer conn.Close()

	localAP := netip.MustParseAddrPort(conn.LocalAddr().String())
	remoteAP := netip.MustParseAddrPort(conn.RemoteAddr().String())

	lookup := NewDarwinProcessLookup(64)
	info, err := lookup.LookupByEndpoint("udp", localAP, remoteAP)
	if err != nil {
		t.Fatalf("LookupByEndpoint(udp, %s -> %s) failed: %v", localAP, remoteAP, err)
	}
	wantPID := int32(os.Getpid())
	if info.PID != wantPID {
		t.Fatalf("expected UDP PID %d, got %d", wantPID, info.PID)
	}
}

func TestDarwinSocketBinderSelfPIDAndInterface(t *testing.T) {
	binder, err := NewSocketBinder("")
	if err != nil {
		t.Fatalf("NewSocketBinder: %v", err)
	}
	defer binder.Close()

	if !binder.IsSelfPID(int32(os.Getpid())) {
		t.Fatal("expected IsSelfPID to return true for current process PID")
	}
	if binder.IsSelfPID(1) {
		t.Fatal("expected IsSelfPID to return false for PID 1")
	}

	ifName, ifIdx := binder.PrimaryInterface()
	t.Logf("detected primary physical interface: %q (index=%d)", ifName, ifIdx)
	if ifName != "" && isVirtualInterfaceName(ifName) {
		t.Fatalf("primary interface must not be a virtual interface, got %q", ifName)
	}
}

func TestExtractAppBundleName(t *testing.T) {
	got := ExtractAppBundleName("/Applications/Cursor.app/Contents/MacOS/Cursor")
	if got != "Cursor.app" {
		t.Fatalf("expected Cursor.app, got %q", got)
	}
	if got := ExtractAppBundleName("/usr/bin/git"); got != "" {
		t.Fatalf("expected empty bundle name for /usr/bin/git, got %q", got)
	}
}
