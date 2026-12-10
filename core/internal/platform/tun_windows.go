//go:build windows

// Clean-room Windows Wintun virtual interface & split-mask routing implementation
// following the official Wintun public C API (wintun.h) and Microsoft IP Helper
// API (netioapi.h):
//   - Zero third-party Go Wintun dependencies: pure LazyDLL dynamic binding to
//     the official Microsoft-signed wintun.dll loaded preferentially from the
//     flowgated.exe executable directory.
//   - Deadlock-free interruptible packet reads via WaitForMultipleObjects on
//     (closeEvent, WintunGetReadWaitEvent), so Close() unblocks immediately.
//   - Startup stale-adapter & crash-recovery route-state cleanup matching
//     tun_darwin.go semantics.
//   - IPv4/IPv6 interface address, MTU, metric, bypass routes, and split-mask
//     (0.0.0.0/1 + 128.0.0.0/1, ::/1 + 8000::/1) routes via iphlpapi.dll.
package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	defaultWindowsTunName     = "FlowGate"
	defaultWintunTunnelType   = "FlowGate"
	defaultWintunRingCapacity = 0x400000 // 4 MiB ring buffer (power of 2 within 128 KiB..64 MiB)
	wintunMaxAdapterNameLen   = 127      // MAX_ADAPTER_NAME (128) minus NUL terminator
	wintunMaxIPPacketSize     = 0xFFFF
	wintunInterfaceMetric     = 5
	ipDadStatePreferred       = 4 // IpDadStatePreferred from nldef.h

	// envWintunDLL optionally overrides the wintun.dll search path (useful for
	// custom installations and CI verification).
	envWintunDLL = "FLOWGATE_WINTUN_DLL"
)

// ErrTunClosed indicates the TUN device has already been closed.
var ErrTunClosed = errors.New("platform: wintun device closed")

// flowgateWintunGUID is the deterministic RequestedGUID used for the default
// "FlowGate" adapter so Windows NLA reuses the same network profile across
// restarts instead of accumulating "FlowGate 2", "FlowGate 3", etc.
var flowgateWintunGUID = windows.GUID{
	Data1: 0x5f6c7747,
	Data2: 0x6174,
	Data3: 0x4554,
	Data4: [8]byte{0x55, 0x4e, 0x46, 0x6c, 0x6f, 0x77, 0x47, 0x31},
}

// iphlpapi.dll procedures for interface addressing, MTU/metric, and routing.
var (
	modIphlpapi                         = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitializeUnicastIpAddressEntry = modIphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddressEntry     = modIphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procInitializeIpInterfaceEntry      = modIphlpapi.NewProc("InitializeIpInterfaceEntry")
	procSetIpInterfaceEntry             = modIphlpapi.NewProc("SetIpInterfaceEntry")
	procInitializeIpForwardEntry        = modIphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2           = modIphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2           = modIphlpapi.NewProc("DeleteIpForwardEntry2")
	procConvertInterfaceLuidToIndex     = modIphlpapi.NewProc("ConvertInterfaceLuidToIndex")
)

type waitOutcome int

const (
	waitOutcomeClose waitOutcome = iota
	waitOutcomeRead
)

// wintunBackend abstracts the dynamic wintun.dll C API for unit testability.
type wintunBackend interface {
	OpenAdapter(name string) (uintptr, error)
	CreateAdapter(name, tunnelType string, requestedGUID *windows.GUID) (uintptr, error)
	CloseAdapter(adapter uintptr)
	DeleteDriver() error
	GetAdapterLUID(adapter uintptr) (uint64, error)
	StartSession(adapter uintptr, capacity uint32) (uintptr, error)
	EndSession(session uintptr)
	GetReadWaitEvent(session uintptr) windows.Handle
	ReceivePacket(session uintptr) ([]byte, uintptr, error)
	ReleaseReceivePacket(session uintptr, packet uintptr)
	AllocateSendPacket(session uintptr, packetSize uint32) ([]byte, uintptr, error)
	SendPacket(session uintptr, packet uintptr)
}

// wintunDLL implements wintunBackend via pure LazyDLL dynamic binding against
// the official wintun.h Permitted API.
type wintunDLL struct {
	dllPath              string
	dll                  *windows.LazyDLL
	createAdapter        *windows.LazyProc
	openAdapter          *windows.LazyProc
	closeAdapter         *windows.LazyProc
	deleteDriver         *windows.LazyProc
	getAdapterLUID       *windows.LazyProc
	startSession         *windows.LazyProc
	endSession           *windows.LazyProc
	getReadWaitEvent     *windows.LazyProc
	receivePacket        *windows.LazyProc
	releaseReceivePacket *windows.LazyProc
	allocateSendPacket   *windows.LazyProc
	sendPacket           *windows.LazyProc
}

// resolveWintunDLLPath determines the preferred path for wintun.dll:
//  1. Explicit FLOWGATE_WINTUN_DLL environment variable (when non-empty).
//  2. Sibling wintun.dll next to the running executable (e.g. flowgated.exe).
//  3. Bare "wintun.dll" fallback via standard Windows DLL search.
func resolveWintunDLLPath(exePath, envPath string, exists func(string) bool) (string, []string) {
	if exists == nil {
		exists = func(p string) bool {
			info, err := os.Stat(p)
			return err == nil && !info.IsDir()
		}
	}
	var searched []string
	if env := strings.TrimSpace(envPath); env != "" {
		searched = append(searched, env)
		return env, searched
	}
	if exe := strings.TrimSpace(exePath); exe != "" {
		sibling := filepath.Join(filepath.Dir(exe), "wintun.dll")
		searched = append(searched, sibling)
		if exists(sibling) {
			return sibling, searched
		}
	}
	searched = append(searched, "wintun.dll")
	return "wintun.dll", searched
}

func loadWintunDLL(explicitPath string) (*wintunDLL, error) {
	exePath, _ := os.Executable()
	envPath := os.Getenv(envWintunDLL)
	if strings.TrimSpace(explicitPath) != "" {
		envPath = explicitPath
	}
	dllPath, searched := resolveWintunDLLPath(exePath, envPath, nil)

	dll := windows.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("platform: unable to load wintun.dll (searched: %s): %w; place the official signed wintun.dll alongside flowgated.exe",
			strings.Join(searched, ", "), err)
	}

	w := &wintunDLL{
		dllPath:              dllPath,
		dll:                  dll,
		createAdapter:        dll.NewProc("WintunCreateAdapter"),
		openAdapter:          dll.NewProc("WintunOpenAdapter"),
		closeAdapter:         dll.NewProc("WintunCloseAdapter"),
		deleteDriver:         dll.NewProc("WintunDeleteDriver"),
		getAdapterLUID:       dll.NewProc("WintunGetAdapterLUID"),
		startSession:         dll.NewProc("WintunStartSession"),
		endSession:           dll.NewProc("WintunEndSession"),
		getReadWaitEvent:     dll.NewProc("WintunGetReadWaitEvent"),
		receivePacket:        dll.NewProc("WintunReceivePacket"),
		releaseReceivePacket: dll.NewProc("WintunReleaseReceivePacket"),
		allocateSendPacket:   dll.NewProc("WintunAllocateSendPacket"),
		sendPacket:           dll.NewProc("WintunSendPacket"),
	}

	required := []struct {
		name string
		proc *windows.LazyProc
	}{
		{"WintunCreateAdapter", w.createAdapter},
		{"WintunOpenAdapter", w.openAdapter},
		{"WintunCloseAdapter", w.closeAdapter},
		{"WintunDeleteDriver", w.deleteDriver},
		{"WintunGetAdapterLUID", w.getAdapterLUID},
		{"WintunStartSession", w.startSession},
		{"WintunEndSession", w.endSession},
		{"WintunGetReadWaitEvent", w.getReadWaitEvent},
		{"WintunReceivePacket", w.receivePacket},
		{"WintunReleaseReceivePacket", w.releaseReceivePacket},
		{"WintunAllocateSendPacket", w.allocateSendPacket},
		{"WintunSendPacket", w.sendPacket},
	}
	for _, item := range required {
		if err := item.proc.Find(); err != nil {
			return nil, fmt.Errorf("platform: wintun.dll (%s) missing required export %s: %w", dllPath, item.name, err)
		}
	}
	return w, nil
}

// verifyWintunDLLExports loads dllPath and verifies all 12 required Wintun C
// API symbols exist (used by CI smoke tests with the real signed wintun.dll).
func verifyWintunDLLExports(dllPath string) error {
	_, err := loadWintunDLL(dllPath)
	return err
}

func (w *wintunDLL) OpenAdapter(name string) (uintptr, error) {
	nameUTF16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	r1, _, callErr := w.openAdapter.Call(uintptr(unsafe.Pointer(nameUTF16)))
	if r1 == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return 0, callErr
		}
		return 0, windows.ERROR_FILE_NOT_FOUND
	}
	return r1, nil
}

func (w *wintunDLL) CreateAdapter(name, tunnelType string, requestedGUID *windows.GUID) (uintptr, error) {
	nameUTF16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	typeUTF16, err := windows.UTF16PtrFromString(tunnelType)
	if err != nil {
		return 0, err
	}
	var guidPtr uintptr
	if requestedGUID != nil {
		guidPtr = uintptr(unsafe.Pointer(requestedGUID))
	}
	r1, _, callErr := w.createAdapter.Call(
		uintptr(unsafe.Pointer(nameUTF16)),
		uintptr(unsafe.Pointer(typeUTF16)),
		guidPtr,
	)
	if r1 == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return 0, callErr
		}
		return 0, errors.New("WintunCreateAdapter returned NULL")
	}
	return r1, nil
}

func (w *wintunDLL) CloseAdapter(adapter uintptr) {
	if adapter != 0 {
		_, _, _ = w.closeAdapter.Call(adapter)
	}
}

func (w *wintunDLL) DeleteDriver() error {
	r1, _, callErr := w.deleteDriver.Call()
	if r1 == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return callErr
		}
		return errors.New("WintunDeleteDriver failed")
	}
	return nil
}

func (w *wintunDLL) GetAdapterLUID(adapter uintptr) (uint64, error) {
	var luid uint64
	_, _, _ = w.getAdapterLUID.Call(adapter, uintptr(unsafe.Pointer(&luid)))
	if luid == 0 {
		return 0, errors.New("WintunGetAdapterLUID returned zero LUID")
	}
	return luid, nil
}

func (w *wintunDLL) StartSession(adapter uintptr, capacity uint32) (uintptr, error) {
	r1, _, callErr := w.startSession.Call(adapter, uintptr(capacity))
	if r1 == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return 0, callErr
		}
		return 0, errors.New("WintunStartSession returned NULL")
	}
	return r1, nil
}

func (w *wintunDLL) EndSession(session uintptr) {
	if session != 0 {
		_, _, _ = w.endSession.Call(session)
	}
}

func (w *wintunDLL) GetReadWaitEvent(session uintptr) windows.Handle {
	r1, _, _ := w.getReadWaitEvent.Call(session)
	return windows.Handle(r1)
}

func (w *wintunDLL) ReceivePacket(session uintptr) ([]byte, uintptr, error) {
	var packetSize uint32
	r1, _, callErr := w.receivePacket.Call(session, uintptr(unsafe.Pointer(&packetSize)))
	if r1 == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return nil, 0, callErr
		}
		return nil, 0, windows.ERROR_NO_MORE_ITEMS
	}
	return uintptrToByteSlice(r1, int(packetSize)), r1, nil
}

func (w *wintunDLL) ReleaseReceivePacket(session uintptr, packet uintptr) {
	if session != 0 && packet != 0 {
		_, _, _ = w.releaseReceivePacket.Call(session, packet)
	}
}

func (w *wintunDLL) AllocateSendPacket(session uintptr, packetSize uint32) ([]byte, uintptr, error) {
	r1, _, callErr := w.allocateSendPacket.Call(session, uintptr(packetSize))
	if r1 == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return nil, 0, callErr
		}
		return nil, 0, windows.ERROR_BUFFER_OVERFLOW
	}
	return uintptrToByteSlice(r1, int(packetSize)), r1, nil
}

func (w *wintunDLL) SendPacket(session uintptr, packet uintptr) {
	if session != 0 && packet != 0 {
		_, _, _ = w.sendPacket.Call(session, packet)
	}
}

// uintptrToByteSlice maps a non-Go C/kernel ring-buffer pointer returned from
// wintun.dll into a temporary Go byte slice without retaining it across frees.
func uintptrToByteSlice(ptr uintptr, n int) []byte {
	if ptr == 0 || n <= 0 {
		return nil
	}
	p := *(*unsafe.Pointer)(unsafe.Pointer(&ptr))
	return unsafe.Slice((*byte)(p), n)
}

// --- Windows adapter naming, route planning & crash-recovery state -----------

type physicalGateway struct {
	nextHop netip.Addr
	luid    uint64
	ifIndex uint32
}

type windowsInstalledRoute struct {
	Family         string `json:"family"` // "ipv4" or "ipv6"
	CIDR           string `json:"cidr"`
	NextHop        string `json:"next_hop"`
	InterfaceLUID  uint64 `json:"interface_luid"`
	InterfaceIndex uint32 `json:"interface_index,omitempty"`
	Metric         uint32 `json:"metric"`
}

type windowsRouteStateFile struct {
	Interface         string                  `json:"interface"`
	AdapterLUID       uint64                  `json:"adapter_luid,omitempty"`
	PrevIPv4Gateway   string                  `json:"prev_ipv4_gateway,omitempty"`
	PrevIPv4LUID      uint64                  `json:"prev_ipv4_luid,omitempty"`
	PrevIPv6Gateway   string                  `json:"prev_ipv6_gateway,omitempty"`
	PrevIPv6LUID      uint64                  `json:"prev_ipv6_luid,omitempty"`
	Routes            []windowsInstalledRoute `json:"routes"`
}

// normalizeWindowsAdapterName validates and normalizes a Windows Wintun adapter
// name. Empty defaults to "FlowGate"; names exceeding Wintun's MAX_ADAPTER_NAME-1
// (127 UTF-16 code units) or containing control/path characters are rejected.
func normalizeWindowsAdapterName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return defaultWindowsTunName, nil
	}
	if len(utf16.Encode([]rune(name))) > wintunMaxAdapterNameLen {
		return "", fmt.Errorf("platform: Windows adapter name %q exceeds %d UTF-16 characters", name, wintunMaxAdapterNameLen)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '\\' || r == '/' {
			return "", fmt.Errorf("platform: invalid character %q in Windows adapter name %q", r, name)
		}
	}
	return name, nil
}

// DefaultRouteStatePath returns the crash-recovery route persistence path on
// Windows: %ProgramData%\FlowGate\flowgate-routes.json when writable (standard
// for LocalSystem services), falling back to %TEMP%\flowgate-routes.json.
func DefaultRouteStatePath() string {
	return defaultWindowsRouteStatePath(os.Getenv("ProgramData"), os.TempDir(), isDirWritable)
}

func defaultWindowsRouteStatePath(programData, tempDir string, canWrite func(dir string) bool) string {
	if pd := strings.TrimSpace(programData); pd != "" {
		dir := filepath.Join(pd, "FlowGate")
		if canWrite == nil || canWrite(dir) {
			return filepath.Join(dir, "flowgate-routes.json")
		}
	}
	if td := strings.TrimSpace(tempDir); td != "" {
		return filepath.Join(td, "flowgate-routes.json")
	}
	return "flowgate-routes.json"
}

func isDirWritable(dir string) bool {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return false
	}
	tmp, err := os.CreateTemp(dir, ".flowgate-probe-*.tmp")
	if err != nil {
		return false
	}
	name := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(name)
	return true
}

// computeWindowsSplitRoutes validates the configured interface CIDRs and returns
// the split-mask hijack prefixes (0.0.0.0/1 + 128.0.0.0/1, plus ::/1 + 8000::/1
// when IPv6CIDR is configured).
func computeWindowsSplitRoutes(ipv4CIDR, ipv6CIDR string) ([]netip.Prefix, error) {
	var splits []netip.Prefix
	if strings.TrimSpace(ipv4CIDR) != "" {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(ipv4CIDR))
		if err != nil || !pfx.Addr().Is4() {
			return nil, fmt.Errorf("platform: invalid wintun IPv4 CIDR %q", ipv4CIDR)
		}
		splits = append(splits,
			netip.MustParsePrefix("0.0.0.0/1"),
			netip.MustParsePrefix("128.0.0.0/1"),
		)
	}
	if strings.TrimSpace(ipv6CIDR) != "" {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(ipv6CIDR))
		if err != nil || !pfx.Addr().Is6() {
			return nil, fmt.Errorf("platform: invalid wintun IPv6 CIDR %q", ipv6CIDR)
		}
		splits = append(splits,
			netip.MustParsePrefix("::/1"),
			netip.MustParsePrefix("8000::/1"),
		)
	}
	return splits, nil
}

// criticalTunnelBypassSet returns the normalized set of non-loopback host
// bypass CIDRs (/32 for IPv4, /128 for IPv6) explicitly requested via
// cfg.BypassCIDRs (typically upstream tunnel server IPs). Failing to install
// one of these before activating split-mask hijack routes would self-loop
// tunnel control/data packets back into Wintun.
func criticalTunnelBypassSet(cfg TunConfig) map[string]bool {
	out := make(map[string]bool)
	for _, raw := range cfg.BypassCIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		addr := pfx.Addr().Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() {
			continue
		}
		if pfx.IsSingleIP() {
			out[pfx.Masked().String()] = true
		}
	}
	return out
}

// buildWindowsBypassRoutes computes normalized bypass routes (RFC1918, CGNAT,
// link-local, multicast, tunnel server IPs) pointed at the physical uplink
// gateway so they never loop into Wintun.
func buildWindowsBypassRoutes(cfg TunConfig, phys4, phys6 physicalGateway) []windowsInstalledRoute {
	prefixes := BuildBypassPrefixes(cfg)
	out := make([]windowsInstalledRoute, 0, len(prefixes))
	for _, pfx := range prefixes {
		addr := pfx.Addr().Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() {
			continue
		}
		if addr.Is4() && phys4.nextHop.IsValid() && phys4.nextHop.Is4() && phys4.luid != 0 {
			out = append(out, windowsInstalledRoute{
				Family:         "ipv4",
				CIDR:           pfx.Masked().String(),
				NextHop:        phys4.nextHop.String(),
				InterfaceLUID:  phys4.luid,
				InterfaceIndex: phys4.ifIndex,
				Metric:         wintunInterfaceMetric,
			})
		} else if addr.Is6() && phys6.nextHop.IsValid() && phys6.nextHop.Is6() && phys6.luid != 0 {
			out = append(out, windowsInstalledRoute{
				Family:         "ipv6",
				CIDR:           pfx.Masked().String(),
				NextHop:        phys6.nextHop.String(),
				InterfaceLUID:  phys6.luid,
				InterfaceIndex: phys6.ifIndex,
				Metric:         wintunInterfaceMetric,
			})
		}
	}
	return out
}

// buildWindowsSplitInstallRoutes converts split-mask prefixes into on-link
// routes targeting the Wintun adapter LUID with metric 0.
func buildWindowsSplitInstallRoutes(splits []netip.Prefix, tunLUID uint64, tunIfIndex uint32) []windowsInstalledRoute {
	out := make([]windowsInstalledRoute, 0, len(splits))
	for _, pfx := range splits {
		if pfx.Addr().Is4() {
			out = append(out, windowsInstalledRoute{
				Family:         "ipv4",
				CIDR:           pfx.Masked().String(),
				NextHop:        "0.0.0.0",
				InterfaceLUID:  tunLUID,
				InterfaceIndex: tunIfIndex,
				Metric:         0,
			})
		} else {
			out = append(out, windowsInstalledRoute{
				Family:         "ipv6",
				CIDR:           pfx.Masked().String(),
				NextHop:        "::",
				InterfaceLUID:  tunLUID,
				InterfaceIndex: tunIfIndex,
				Metric:         0,
			})
		}
	}
	return out
}

func saveWindowsRouteState(path string, st windowsRouteStateFile) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".flowgate-routes-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func loadWindowsRouteState(path string) (*windowsRouteStateFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st windowsRouteStateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// --- iphlpapi.dll route & interface operations -------------------------------

type windowsRouteOps interface {
	AddUnicastAddress(luid uint64, pfx netip.Prefix) error
	ConfigureInterfaceMTUAndMetric(luid uint64, family uint16, mtu uint32, metric uint32) error
	CreateRoute(r windowsInstalledRoute) error
	DeleteRoute(r windowsInstalledRoute) error
	DetectPhysicalGateways(overrideIf string) (physicalGateway, physicalGateway)
	LuidToIfIndex(luid uint64) (uint32, error)
}

type iphlpapiRouteOps struct{}

func (iphlpapiRouteOps) AddUnicastAddress(luid uint64, pfx netip.Prefix) error {
	row, err := buildMibUnicastRow(luid, pfx)
	if err != nil {
		return err
	}
	r1, _, _ := procCreateUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 && windows.Errno(r1) != windows.ERROR_OBJECT_ALREADY_EXISTS {
		return fmt.Errorf("CreateUnicastIpAddressEntry(%s): %w", pfx, windows.Errno(r1))
	}
	return nil
}

func (iphlpapiRouteOps) ConfigureInterfaceMTUAndMetric(luid uint64, family uint16, mtu uint32, metric uint32) error {
	var row windows.MibIpInterfaceRow
	_, _, _ = procInitializeIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.Family = family
	row.InterfaceLuid = luid
	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		return fmt.Errorf("GetIpInterfaceEntry(family=%d): %w", family, err)
	}
	if family == windows.AF_INET {
		// Required by Microsoft docs: SitePrefixLength must be 0 for IPv4 on
		// SetIpInterfaceEntry, otherwise Windows returns ERROR_INVALID_PARAMETER.
		row.SitePrefixLength = 0
	}
	row.NlMtu = mtu
	row.UseAutomaticMetric = 0
	row.Metric = metric
	r1, _, _ := procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return fmt.Errorf("SetIpInterfaceEntry(family=%d, mtu=%d): %w", family, mtu, windows.Errno(r1))
	}
	return nil
}

func (iphlpapiRouteOps) CreateRoute(r windowsInstalledRoute) error {
	row, err := buildMibForwardRow2(r)
	if err != nil {
		return err
	}
	r1, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 && windows.Errno(r1) != windows.ERROR_OBJECT_ALREADY_EXISTS {
		return fmt.Errorf("CreateIpForwardEntry2(%s -> %s): %w", r.CIDR, r.NextHop, windows.Errno(r1))
	}
	return nil
}

func (iphlpapiRouteOps) DeleteRoute(r windowsInstalledRoute) error {
	row, err := buildMibForwardRow2(r)
	if err != nil {
		return err
	}
	r1, _, _ := procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		errno := windows.Errno(r1)
		if errno == windows.ERROR_NOT_FOUND || errno == windows.ERROR_FILE_NOT_FOUND {
			return nil // idempotent cleanup
		}
		return fmt.Errorf("DeleteIpForwardEntry2(%s): %w", r.CIDR, errno)
	}
	return nil
}

func (iphlpapiRouteOps) DetectPhysicalGateways(overrideIf string) (physicalGateway, physicalGateway) {
	adapters, err := listWindowsAdapters()
	if err != nil {
		return physicalGateway{}, physicalGateway{}
	}
	routes, err := listWindowsDefaultRoutes()
	if err != nil {
		return physicalGateway{}, physicalGateway{}
	}
	return selectPhysicalGateways(routes, adapters, overrideIf)
}

func (iphlpapiRouteOps) LuidToIfIndex(luid uint64) (uint32, error) {
	if luid == 0 {
		return 0, errors.New("platform: zero interface LUID")
	}
	var idx uint32
	r1, _, _ := procConvertInterfaceLuidToIndex.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&idx)))
	if r1 != 0 {
		return 0, fmt.Errorf("ConvertInterfaceLuidToIndex: %w", windows.Errno(r1))
	}
	return idx, nil
}

// selectPhysicalGateways picks the active IPv4 and IPv6 physical gateways from
// default routes and adapters, excluding Wintun/FlowGate/loopback/tunnel NICs.
func selectPhysicalGateways(routes []windowsRoute, adapters []windowsAdapter, overrideIf string) (physicalGateway, physicalGateway) {
	var targetAdapter *windowsAdapter
	overrideIf = strings.TrimSpace(overrideIf)
	if overrideIf != "" {
		for i := range adapters {
			if strings.EqualFold(adapters[i].friendlyName, overrideIf) {
				targetAdapter = &adapters[i]
				break
			}
		}
	}

	pickForFamily := func(family uint16) physicalGateway {
		pick := func(allowVirtualSwitch bool) (physicalGateway, bool) {
			var (
				best       physicalGateway
				bestMetric uint64
				found      bool
			)
			for _, r := range routes {
				if r.family != family || r.prefixLength != 0 || r.loopback {
					continue
				}
				if !r.nextHop.IsValid() {
					continue
				}
				for _, a := range adapters {
					if targetAdapter != nil && a.luid != targetAdapter.luid {
						continue
					}
					if targetAdapter == nil {
						if isHardExcludedAdapter(a) {
							continue
						}
						if !allowVirtualSwitch && isVirtualSwitchAdapter(a) {
							continue
						}
					}
					ifMetric, matched := routeMatchesAdapter(r, a)
					if !matched {
						continue
					}
					eff := uint64(r.metric) + uint64(ifMetric)
					if !found || eff < bestMetric {
						bestMetric = eff
						best = physicalGateway{
							nextHop: r.nextHop,
							luid:    a.luid,
							ifIndex: r.ifIndex,
						}
						if best.luid == 0 {
							best.luid = r.luid
						}
						found = true
					}
				}
			}
			return best, found
		}
		if gw, ok := pick(false); ok {
			return gw
		}
		if gw, ok := pick(true); ok {
			return gw
		}
		return physicalGateway{}
	}

	return pickForFamily(uint16(windows.AF_INET)), pickForFamily(uint16(windows.AF_INET6))
}

func buildMibUnicastRow(luid uint64, pfx netip.Prefix) (windows.MibUnicastIpAddressRow, error) {
	var row windows.MibUnicastIpAddressRow
	if luid == 0 {
		return row, errors.New("platform: zero interface LUID for unicast address")
	}
	if !pfx.IsValid() {
		return row, errors.New("platform: invalid unicast prefix")
	}
	_, _, _ = procInitializeUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	row.OnLinkPrefixLength = uint8(pfx.Bits())
	row.DadState = ipDadStatePreferred

	addr := pfx.Addr().Unmap()
	if addr.Is4() {
		v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address))
		v4.Family = windows.AF_INET
		v4.Addr = addr.As4()
	} else {
		row.Address.Family = windows.AF_INET6
		row.Address.Addr = addr.As16()
	}
	return row, nil
}

func buildMibForwardRow2(r windowsInstalledRoute) (windows.MibIpForwardRow2, error) {
	var row windows.MibIpForwardRow2
	if r.InterfaceLUID == 0 && r.InterfaceIndex == 0 {
		return row, errors.New("platform: route requires InterfaceLUID or InterfaceIndex")
	}
	pfx, err := netip.ParsePrefix(strings.TrimSpace(r.CIDR))
	if err != nil {
		return row, fmt.Errorf("platform: invalid route CIDR %q: %w", r.CIDR, err)
	}
	pfx = pfx.Masked()
	nh, err := netip.ParseAddr(strings.TrimSpace(r.NextHop))
	if err != nil {
		return row, fmt.Errorf("platform: invalid route next-hop %q: %w", r.NextHop, err)
	}
	nh = nh.Unmap()

	_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = r.InterfaceLUID
	row.InterfaceIndex = r.InterfaceIndex
	row.DestinationPrefix.PrefixLength = uint8(pfx.Bits())
	setRawSockaddrInet(&row.DestinationPrefix.Prefix, pfx.Addr())
	setRawSockaddrInet(&row.NextHop, nh)
	row.Metric = r.Metric
	return row, nil
}

func setRawSockaddrInet(dst *windows.RawSockaddrInet, addr netip.Addr) {
	addr = addr.Unmap()
	if addr.Is4() {
		v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(dst))
		v4.Family = windows.AF_INET
		v4.Addr = addr.As4()
	} else {
		v6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(dst))
		v6.Family = windows.AF_INET6
		v6.Addr = addr.As16()
	}
}

func rawSockaddrInetToAddr(raw *windows.RawSockaddrInet) (netip.Addr, bool) {
	if raw == nil {
		return netip.Addr{}, false
	}
	switch raw.Family {
	case windows.AF_INET:
		v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(raw))
		return netip.AddrFrom4(v4.Addr), true
	case windows.AF_INET6:
		v6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(raw))
		return netip.AddrFrom16(v6.Addr), true
	default:
		return netip.Addr{}, false
	}
}

// --- WindowsTunDevice --------------------------------------------------------

// WindowsTunDevice wraps a Wintun adapter, its ring session, interruptible
// read-wait event, and managed split-mask/bypass routes.
type WindowsTunDevice struct {
	backend       wintunBackend
	routeOps      windowsRouteOps
	waitEvents    func(closeEv, readEv windows.Handle) (waitOutcome, error)
	name          string
	mtu           int
	luid          uint64
	ifIndex       uint32
	adapter       uintptr
	session       uintptr
	readWaitEvent windows.Handle
	closeEvent    windows.Handle

	closed atomic.Bool
	waitMu sync.RWMutex // guards closeEvent & readWG registration against Close()
	readWG sync.WaitGroup
	ioMu   sync.RWMutex // guards non-blocking session calls against EndSession

	routeMu   sync.Mutex
	routes    []windowsInstalledRoute
	statePath string
	prevGW4   physicalGateway
	prevGW6   physicalGateway
}

// OpenTun opens a Windows Wintun virtual interface via dynamic wintun.dll
// binding, cleans up any leaked adapter or stale routes left by a prior crash,
// and starts a 4 MiB ring buffer session.
func OpenTun(cfg TunConfig) (TunDevice, error) {
	backend, err := loadWintunDLL("")
	if err != nil {
		return nil, err
	}
	return openWindowsTunWithDeps(cfg, backend, iphlpapiRouteOps{}, waitForWindowsEvents)
}

func openWindowsTunWithDeps(
	cfg TunConfig,
	backend wintunBackend,
	routeOps windowsRouteOps,
	waitFn func(closeEv, readEv windows.Handle) (waitOutcome, error),
) (*WindowsTunDevice, error) {
	if cfg.MTU <= 0 {
		cfg.MTU = 1500
	}
	name, err := normalizeWindowsAdapterName(cfg.InterfaceName)
	if err != nil {
		return nil, err
	}
	statePath := cfg.StatePath
	if statePath == "" {
		statePath = DefaultRouteStatePath()
	}

	// Clean up stale routes left behind by an abnormal termination first.
	cleanupStaleWindowsRouteState(statePath, routeOps)

	// Probe for and release any leaked Wintun adapter with the same name left
	// behind by a previous crash or Task Manager termination.
	if staleAdapter, openErr := backend.OpenAdapter(name); openErr == nil && staleAdapter != 0 {
		backend.CloseAdapter(staleAdapter)
	}

	var requestedGUID *windows.GUID
	if strings.EqualFold(name, defaultWindowsTunName) {
		g := flowgateWintunGUID
		requestedGUID = &g
	}

	adapter, err := backend.CreateAdapter(name, defaultWintunTunnelType, requestedGUID)
	if err != nil {
		return nil, fmt.Errorf("platform: WintunCreateAdapter(%q): %w", name, err)
	}

	luid, err := backend.GetAdapterLUID(adapter)
	if err != nil {
		backend.CloseAdapter(adapter)
		return nil, fmt.Errorf("platform: WintunGetAdapterLUID(%q): %w", name, err)
	}

	session, err := backend.StartSession(adapter, defaultWintunRingCapacity)
	if err != nil {
		backend.CloseAdapter(adapter)
		return nil, fmt.Errorf("platform: WintunStartSession(%q): %w", name, err)
	}

	readWaitEvent := backend.GetReadWaitEvent(session)
	if readWaitEvent == 0 {
		backend.EndSession(session)
		backend.CloseAdapter(adapter)
		return nil, errors.New("platform: WintunGetReadWaitEvent returned zero handle")
	}

	closeEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		backend.EndSession(session)
		backend.CloseAdapter(adapter)
		return nil, fmt.Errorf("platform: CreateEvent(closeEvent): %w", err)
	}

	var ifIndex uint32
	if routeOps != nil {
		if idx, ierr := routeOps.LuidToIfIndex(luid); ierr == nil {
			ifIndex = idx
		}
	}

	if waitFn == nil {
		waitFn = waitForWindowsEvents
	}

	return &WindowsTunDevice{
		backend:       backend,
		routeOps:      routeOps,
		waitEvents:    waitFn,
		name:          name,
		mtu:           cfg.MTU,
		luid:          luid,
		ifIndex:       ifIndex,
		adapter:       adapter,
		session:       session,
		readWaitEvent: readWaitEvent,
		closeEvent:    closeEvent,
		statePath:     statePath,
	}, nil
}

func waitForWindowsEvents(closeEv, readEv windows.Handle) (waitOutcome, error) {
	// Put closeEv at index 0 so Close() always takes priority when both handles
	// are signaled simultaneously.
	handles := []windows.Handle{closeEv, readEv}
	res, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
	if err != nil {
		return waitOutcomeClose, fmt.Errorf("platform: WaitForMultipleObjects: %w", err)
	}
	switch res {
	case windows.WAIT_OBJECT_0:
		return waitOutcomeClose, nil
	case windows.WAIT_OBJECT_0 + 1:
		return waitOutcomeRead, nil
	default:
		return waitOutcomeClose, fmt.Errorf("platform: unexpected WaitForMultipleObjects status 0x%x", res)
	}
}

func (t *WindowsTunDevice) Name() string { return t.name }
func (t *WindowsTunDevice) MTU() int     { return t.mtu }
func (t *WindowsTunDevice) LUID() uint64 { return t.luid }

// ReadPacket reads one raw L3 IPv4/IPv6 packet from the Wintun ring buffer.
// When the ring is empty (ERROR_NO_MORE_ITEMS), it waits on both closeEvent
// and WintunGetReadWaitEvent so Close() immediately unblocks with ErrTunClosed.
func (t *WindowsTunDevice) ReadPacket(buf []byte) (int, error) {
	t.waitMu.RLock()
	if t.closed.Load() {
		t.waitMu.RUnlock()
		return 0, ErrTunClosed
	}
	t.readWG.Add(1)
	closeEv := t.closeEvent
	readEv := t.readWaitEvent
	t.waitMu.RUnlock()
	defer t.readWG.Done()

	for {
		if t.closed.Load() {
			return 0, ErrTunClosed
		}

		t.ioMu.RLock()
		if t.closed.Load() || t.session == 0 {
			t.ioMu.RUnlock()
			return 0, ErrTunClosed
		}
		pkt, pktPtr, err := t.backend.ReceivePacket(t.session)
		if err == nil {
			n := copy(buf, pkt)
			t.backend.ReleaseReceivePacket(t.session, pktPtr)
			t.ioMu.RUnlock()
			return n, nil
		}
		t.ioMu.RUnlock()

		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			outcome, werr := t.waitEvents(closeEv, readEv)
			if werr != nil {
				return 0, werr
			}
			if outcome == waitOutcomeClose {
				return 0, ErrTunClosed
			}
			continue
		}
		if errors.Is(err, windows.ERROR_HANDLE_EOF) {
			return 0, ErrTunClosed
		}
		return 0, fmt.Errorf("platform: WintunReceivePacket: %w", err)
	}
}

// WritePacket writes one raw L3 IPv4/IPv6 packet into the Wintun ring buffer.
func (t *WindowsTunDevice) WritePacket(pkt []byte) (int, error) {
	if len(pkt) == 0 {
		return 0, nil
	}
	if len(pkt) > wintunMaxIPPacketSize {
		return 0, fmt.Errorf("platform: packet size %d exceeds Wintun max %d", len(pkt), wintunMaxIPPacketSize)
	}
	ipVer := pkt[0] >> 4
	if ipVer != 4 && ipVer != 6 {
		return 0, fmt.Errorf("platform: unsupported IP version %d", ipVer)
	}

	t.ioMu.RLock()
	defer t.ioMu.RUnlock()
	if t.closed.Load() || t.session == 0 {
		return 0, ErrTunClosed
	}

	dst, pktPtr, err := t.backend.AllocateSendPacket(t.session, uint32(len(pkt)))
	if err != nil {
		if errors.Is(err, windows.ERROR_HANDLE_EOF) {
			return 0, ErrTunClosed
		}
		return 0, fmt.Errorf("platform: WintunAllocateSendPacket: %w", err)
	}
	copy(dst, pkt)
	t.backend.SendPacket(t.session, pktPtr)
	return len(pkt), nil
}

// ConfigureRoutes configures the Wintun adapter's IPv4/IPv6 addresses, MTU,
// low metric, bypass routes over the physical gateway, and split-mask
// (0.0.0.0/1 + 128.0.0.0/1, plus ::/1 + 8000::/1 when IPv6 is enabled) routes,
// with atomic rollback on split-route failure and crash-recovery state persistence.
func (t *WindowsTunDevice) ConfigureRoutes(cfg TunConfig) error {
	t.routeMu.Lock()
	defer t.routeMu.Unlock()

	if cfg.StatePath != "" {
		t.statePath = cfg.StatePath
	} else if t.statePath == "" {
		t.statePath = DefaultRouteStatePath()
	}

	cleanupStaleWindowsRouteState(t.statePath, t.routeOps)

	splits, err := computeWindowsSplitRoutes(cfg.IPv4CIDR, cfg.IPv6CIDR)
	if err != nil {
		return err
	}

	phys4, phys6 := t.routeOps.DetectPhysicalGateways(cfg.PhysicalIf)
	if strings.TrimSpace(cfg.PhysicalGW4) != "" {
		if gw, err := netip.ParseAddr(strings.TrimSpace(cfg.PhysicalGW4)); err == nil && gw.Is4() {
			phys4.nextHop = gw
		}
	}
	if strings.TrimSpace(cfg.PhysicalGW6) != "" {
		if gw, err := netip.ParseAddr(strings.TrimSpace(cfg.PhysicalGW6)); err == nil && gw.Is6() {
			phys6.nextHop = gw
		}
	}
	t.prevGW4 = phys4
	t.prevGW6 = phys6

	mtu := uint32(t.mtu)
	if cfg.MTU > 0 {
		mtu = uint32(cfg.MTU)
	}

	if strings.TrimSpace(cfg.IPv4CIDR) != "" {
		pfx := netip.MustParsePrefix(strings.TrimSpace(cfg.IPv4CIDR))
		if err := t.routeOps.AddUnicastAddress(t.luid, pfx); err != nil {
			return fmt.Errorf("platform: configure wintun IPv4 address: %w", err)
		}
		if err := t.routeOps.ConfigureInterfaceMTUAndMetric(t.luid, windows.AF_INET, mtu, wintunInterfaceMetric); err != nil {
			return fmt.Errorf("platform: configure wintun IPv4 MTU/metric: %w", err)
		}
	}

	if strings.TrimSpace(cfg.IPv6CIDR) != "" {
		pfx := netip.MustParsePrefix(strings.TrimSpace(cfg.IPv6CIDR))
		if err := t.routeOps.AddUnicastAddress(t.luid, pfx); err != nil {
			return fmt.Errorf("platform: configure wintun IPv6 address: %w", err)
		}
		if err := t.routeOps.ConfigureInterfaceMTUAndMetric(t.luid, windows.AF_INET6, mtu, wintunInterfaceMetric); err != nil {
			return fmt.Errorf("platform: configure wintun IPv6 MTU/metric: %w", err)
		}
	}

	if !cfg.AutoRoute {
		t.persistStateLocked()
		return nil
	}

	// Install bypass routes (RFC1918 + CGNAT + link-local + multicast + tunnel
	// server IPs) BEFORE installing split-mask hijack routes.
	criticalBypass := criticalTunnelBypassSet(cfg)
	for cidr := range criticalBypass {
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		if pfx.Addr().Is4() && (!phys4.nextHop.IsValid() || phys4.luid == 0) {
			log.Printf("platform: WARNING cannot install critical IPv4 tunnel bypass route %s: physical IPv4 gateway unavailable", cidr)
		} else if pfx.Addr().Is6() && (!phys6.nextHop.IsValid() || phys6.luid == 0) {
			log.Printf("platform: WARNING cannot install critical IPv6 tunnel bypass route %s: physical IPv6 gateway unavailable", cidr)
		}
	}

	for _, r := range buildWindowsBypassRoutes(cfg, phys4, phys6) {
		if err := t.routeOps.CreateRoute(r); err != nil {
			if criticalBypass[r.CIDR] {
				log.Printf("platform: ERROR failed to install critical tunnel bypass route %s via %s (luid=%d): %v; rolling back to prevent TUN self-loop",
					r.CIDR, r.NextHop, r.InterfaceLUID, err)
				_ = t.cleanupRoutesLocked()
				return fmt.Errorf("platform: install critical tunnel bypass route %s: %w", r.CIDR, err)
			}
			log.Printf("platform: WARNING failed to install bypass route %s via %s (luid=%d): %v",
				r.CIDR, r.NextHop, r.InterfaceLUID, err)
			continue
		}
		t.routes = append(t.routes, r)
	}

	// Install split-mask default hijack routes atomically (rollback all on error).
	for _, r := range buildWindowsSplitInstallRoutes(splits, t.luid, t.ifIndex) {
		if err := t.routeOps.CreateRoute(r); err != nil {
			_ = t.cleanupRoutesLocked()
			return fmt.Errorf("platform: install split route %s: %w", r.CIDR, err)
		}
		t.routes = append(t.routes, r)
	}

	t.persistStateLocked()
	return nil
}

// CleanupRoutes idempotently deletes all routes installed by ConfigureRoutes in
// reverse order and removes the crash-recovery state file.
func (t *WindowsTunDevice) CleanupRoutes() error {
	t.routeMu.Lock()
	defer t.routeMu.Unlock()
	return t.cleanupRoutesLocked()
}

func (t *WindowsTunDevice) cleanupRoutesLocked() error {
	var firstErr error
	for i := len(t.routes) - 1; i >= 0; i-- {
		if err := t.routeOps.DeleteRoute(t.routes[i]); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	t.routes = nil
	if t.statePath != "" {
		_ = os.Remove(t.statePath)
	}
	return firstErr
}

func (t *WindowsTunDevice) persistStateLocked() {
	if t.statePath == "" || len(t.routes) == 0 {
		return
	}
	st := windowsRouteStateFile{
		Interface:   t.name,
		AdapterLUID: t.luid,
		Routes:      t.routes,
	}
	if t.prevGW4.nextHop.IsValid() {
		st.PrevIPv4Gateway = t.prevGW4.nextHop.String()
		st.PrevIPv4LUID = t.prevGW4.luid
	}
	if t.prevGW6.nextHop.IsValid() {
		st.PrevIPv6Gateway = t.prevGW6.nextHop.String()
		st.PrevIPv6LUID = t.prevGW6.luid
	}
	if err := saveWindowsRouteState(t.statePath, st); err != nil {
		log.Printf("platform: WARNING failed to persist route state to %s: %v", t.statePath, err)
	}
}

func cleanupStaleWindowsRouteState(statePath string, ops windowsRouteOps) {
	if strings.TrimSpace(statePath) == "" || ops == nil {
		return
	}
	st, err := loadWindowsRouteState(statePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(statePath)
		}
		return
	}
	for i := len(st.Routes) - 1; i >= 0; i-- {
		if err := ops.DeleteRoute(st.Routes[i]); err != nil {
			log.Printf("platform: WARNING failed to delete stale route %s: %v", st.Routes[i].CIDR, err)
		}
	}
	_ = os.Remove(statePath)
}

// Close immediately wakes any blocked ReadPacket via closeEvent, cleans up
// managed routes, ends the Wintun session, closes the Wintun adapter, and
// releases the closeEvent handle without deadlocking.
func (t *WindowsTunDevice) Close() error {
	if !t.closed.CompareAndSwap(false, true) {
		return nil
	}

	// Signal closeEvent first so any goroutine blocked in WaitForMultipleObjects
	// exits immediately.
	if t.closeEvent != 0 {
		_ = windows.SetEvent(t.closeEvent)
	}

	// Wait for all in-flight ReadPacket calls to exit WaitForMultipleObjects
	// before closing closeEvent. Acquiring waitMu.Lock ensures no new ReadPacket
	// can increment readWG after closed == true.
	t.waitMu.Lock()
	t.waitMu.Unlock()
	t.readWG.Wait()

	// Clean up split-mask and bypass routes while the adapter LUID is still live.
	routeErr := t.CleanupRoutes()

	// Tear down the Wintun ring session and adapter under ioMu.
	t.ioMu.Lock()
	session := t.session
	adapter := t.adapter
	t.session = 0
	t.adapter = 0
	if session != 0 {
		t.backend.EndSession(session)
	}
	if adapter != 0 {
		t.backend.CloseAdapter(adapter)
	}
	t.ioMu.Unlock()

	if t.closeEvent != 0 {
		_ = windows.CloseHandle(t.closeEvent)
		t.closeEvent = 0
	}
	return routeErr
}
