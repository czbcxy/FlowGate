# Third-Party Notices

FlowGate is a clean-room original project with zero GPL/AGPL dependencies. The Go routing core (`core/`) uses only OSI-approved permissive open-source packages (Apache-2.0, MIT, BSD-2-Clause, and BSD-3-Clause), listed below together with their copyright and license notices.

---

## Direct Dependencies

### 1. gVisor (`gvisor.dev/gvisor`)
- **License**: Apache License 2.0
- **Copyright**: Copyright 2018 The gVisor Authors
- **Usage**: Userspace TCP/IP network stack (`pkg/tcpip`) for macOS `utun` global traffic handling.
- **Notice**: Licensed under the Apache License, Version 2.0. You may obtain a copy of the License at <https://www.apache.org/licenses/LICENSE-2.0>.

### 2. miekg/dns (`github.com/miekg/dns`)
- **License**: BSD 3-Clause License
- **Copyright**: Copyright (c) 2009 The Go Authors; Copyright (c) 2011 Miek Gieben
- **Usage**: RFC 1035 DNS wire message encoding/decoding and RFC 8484 DNS-over-HTTPS query handling.

### 3. Go Extended Networking (`golang.org/x/net`)
- **License**: BSD 3-Clause License
- **Copyright**: Copyright (c) 2009 The Go Authors
- **Usage**: Public Suffix List (`publicsuffix`) for eTLD+1 consistent-hash tunnel group scheduling and network helpers.

### 4. Go Extended Synchronization (`golang.org/x/sync`)
- **License**: BSD 3-Clause License
- **Copyright**: Copyright (c) 2009 The Go Authors
- **Usage**: `singleflight` request deduplication for macOS `pcblist_n` snapshot refreshes.

### 5. Go Extended System Calls (`golang.org/x/sys`)
- **License**: BSD 3-Clause License
- **Copyright**: Copyright (c) 2009 The Go Authors
- **Usage**: macOS BSD `sysctl`, `AF_SYSTEM` `utun` control sockets, `IP_BOUND_IF`, `AF_ROUTE`, and `LOCAL_PEERCRED` syscalls; Windows Service Control Manager (`windows/svc`), IP Helper API (`iphlpapi.dll`), Named Pipe peer SID inspection, and dynamic `LazyDLL` loading of `wintun.dll`.

### 6. Go Extended Cryptography (`golang.org/x/crypto`)
- **License**: BSD 3-Clause License
- **Copyright**: Copyright (c) 2009 The Go Authors
- **Usage**: AEAD ChaCha20-Poly1305 (`chacha20poly1305`), HKDF (`hkdf`), and SHAKE128 (`sha3`) primitives for clean-room Shadowsocks and VMess AEAD transports.

### 7. Gorilla WebSocket (`github.com/gorilla/websocket`)
- **License**: BSD 2-Clause License
- **Copyright**: Copyright (c) 2013 The Gorilla WebSocket Authors
- **Usage**: RFC 6455 WebSocket framing over TLS/TCP connections for Trojan, VLESS, and VMess WebSocket transports.

### 8. Go YAML v3 (`gopkg.in/yaml.v3`)
- **License**: MIT License and Apache License 2.0
- **Copyright**: Copyright (c) 2006-2011 Kirill Simonov; Copyright (c) 2011-2019 Canonical Ltd.
- **Usage**: YAML subscription profile (`proxies:`) parsing.

### 9. go-winio (`github.com/Microsoft/go-winio`)
- **License**: MIT License
- **Copyright**: Copyright (c) 2015 Microsoft
- **Usage**: Windows Named Pipe server (`winio.ListenPipe` with restricted SDDL DACL and `FILE_CREATE` first-instance exclusivity) and client (`winio.DialPipe`) transport for the FlowGate NDJSON RPC control plane, replacing the macOS Unix Domain Socket endpoint.

---

## Indirect Dependencies

### 10. Google B-Tree (`github.com/google/btree`)
- **License**: Apache License 2.0
- **Copyright**: Copyright 2014 Google Inc.
- **Usage**: Transitive dependency of `gvisor.dev/gvisor`.

### 11. Go Experimental Packages (`golang.org/x/exp`)
- **License**: BSD 3-Clause License
- **Copyright**: Copyright (c) 2009 The Go Authors
- **Usage**: Transitive dependency of `gvisor.dev/gvisor`.

### 12. Go Extended Time (`golang.org/x/time`)
- **License**: BSD 3-Clause License
- **Copyright**: Copyright (c) 2009 The Go Authors
- **Usage**: Transitive dependency of `gvisor.dev/gvisor`.

---

## macOS Desktop Client (`macos/`)

The macOS SwiftUI desktop client (`FlowGateCore` and `FlowGateApp`) has **zero third-party package dependencies** and relies exclusively on Apple system frameworks (`SwiftUI`, `AppKit`, `Foundation`, `CoreGraphics`, `CryptoKit`, `UniformTypeIdentifiers`, and POSIX `Darwin`).

---

## Windows Desktop Client (`windows/`)

- **`FlowGate.Core`**: **Zero third-party NuGet dependencies** — relies exclusively on the .NET 8 BCL (`System.IO.Pipes`, `System.Text.Json`, `Microsoft.Win32.Registry`, `System.Security.Principal`) and Windows OS system DLLs (`kernel32.dll`, `advapi32.dll`, `wininet.dll`) for Named Pipe server PID/SID verification (`GetNamedPipeServerProcessId`, `OpenProcess`, `OpenProcessToken`, `GetTokenInformation`, `ConvertSidToStringSidW`), Windows SCM control, and WinINet proxy management.
- **`FlowGate.App`**: Relies exclusively on Microsoft's official OS vendor SDK packages (`Microsoft.WindowsAppSDK` and `Microsoft.Windows.SDK.BuildTools`) for WinUI 3 / Single-Project Packaged MSIX and unpackaged portable desktop rendering.
- **`FlowGate.Tests`** (test-only, not shipped in production): Uses `xunit` (Apache-2.0), `xunit.runner.visualstudio` (Apache-2.0), and `Microsoft.NET.Test.Sdk` (MIT).

---

## Bundled Signed Driver Binaries (Windows)

### Wintun (`wintun.dll`) — Prebuilt Signed Binary Only

FlowGate separates the Go userspace binding from the official signed driver binary to preserve a strict zero-GPL Go source tree:

- **Go Binding Layer (`core/internal/platform/tun_windows.go`)**: Clean-room dynamic syscall loader built exclusively on the Go standard library and `golang.org/x/sys/windows` (`LazyDLL`). It invokes only the public C API declared in `wintun.h` (the "Permitted API") and introduces **zero third-party Go Wintun binding libraries** and **zero GPL code**.
- **Prebuilt Signed Binary Component**: Official Microsoft-signed `wintun.dll` distributed by WireGuard LLC. **`wintun.dll` and `wintun-*.zip` are never committed to this git repository**; CI and release pipelines fetch the official archive directly from `wintun.net`, strictly verify the SHA-256 checksums below, and verify the Authenticode digital signature before placing `wintun.dll` alongside `flowgated.exe`.
- **Version**: `0.14.1`
- **Official Source URL**: <https://www.wintun.net/builds/wintun-0.14.1.zip>
- **Verified SHA-256 Checksums**:
  - `wintun-0.14.1.zip`: `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`
  - `wintun/bin/amd64/wintun.dll`: `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`
  - `wintun/bin/arm64/wintun.dll`: `f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80`
  - `wintun/bin/x86/wintun.dll`: `d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931`
  - `wintun/bin/arm/wintun.dll`: `daad267411ecdc70a0535e274d2c3e9da3d0084bdac7662cb8424dd4a031b4d9`
- **License**: WireGuard LLC **Prebuilt Binaries License** (`wintun/LICENSE.txt` from `wintun-0.14.1.zip`):

```text
Prebuilt Binaries License
-------------------------

1. DEFINITIONS. "Software" means the precise contents of the "wintun.dll"
   files that are included in the .zip file that contains this document as
   downloaded from wintun.net/builds.

2. LICENSE GRANT. WireGuard LLC grants to you a non-exclusive and
   non-transferable right to use Software for lawful purposes under certain
   obligations and limited rights as set forth in this agreement.

3. RESTRICTIONS. Software is owned and copyrighted by WireGuard LLC. It is
   licensed, not sold. Title to Software and all associated intellectual
   property rights are retained by WireGuard. You must not:
   a. reverse engineer, decompile, disassemble, extract from, or otherwise
      modify the Software;
   b. modify or create derivative work based upon Software in whole or in
      parts, except insofar as only the API interfaces of the "wintun.h" file
      distributed alongside the Software (the "Permitted API") are used;
   c. remove any proprietary notices, labels, or copyrights from the Software;
   d. resell, redistribute, lease, rent, transfer, sublicense, or otherwise
      transfer rights of the Software without the prior written consent of
      WireGuard LLC, except insofar as the Software is distributed alongside
      other software that uses the Software only via the Permitted API;
   e. use the name of WireGuard LLC, the WireGuard project, the Wintun
      project, or the names of its contributors to endorse or promote products
      derived from the Software without specific prior written consent.

4. LIMITED WARRANTY. THE SOFTWARE IS PROVIDED "AS IS" AND WITHOUT WARRANTY OF
   ANY KIND. WIREGUARD LLC HEREBY EXCLUDES AND DISCLAIMS ALL IMPLIED OR
   STATUTORY WARRANTIES, INCLUDING ANY WARRANTIES OF MERCHANTABILITY, FITNESS
   FOR A PARTICULAR PURPOSE, QUALITY, NON-INFRINGEMENT, TITLE, RESULTS,
   EFFORTS, OR QUIET ENJOYMENT. THERE IS NO WARRANTY THAT THE PRODUCT WILL BE
   ERROR-FREE OR WILL FUNCTION WITHOUT INTERRUPTION. YOU ASSUME THE ENTIRE
   RISK FOR THE RESULTS OBTAINED USING THE PRODUCT. TO THE EXTENT THAT
   WIREGUARD LLC MAY NOT DISCLAIM ANY WARRANTY AS A MATTER OF APPLICABLE LAW,
   THE SCOPE AND DURATION OF SUCH WARRANTY WILL BE THE MINIMUM PERMITTED UNDER
   SUCH LAW. ALL EXPRESS OR IMPLIED CONDITIONS, REPRESENTATIONS AND
   WARRANTIES, INCLUDING ANY IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR
   A PARTICULAR PURPOSE OR NON-INFRINGEMENT ARE DISCLAIMED, EXCEPT TO THE
   EXTENT THAT THESE DISCLAIMERS ARE HELD TO BE LEGALLY INVALID.

5. LIMITATION OF LIABILITY. To the extent not prohibited by law, in no event
   WireGuard LLC or any third-party-developer will be liable for any lost
   revenue, profit or data or for special, indirect, consequential, incidental
   or punitive damages, however caused regardless of the theory of liability,
   arising out of or related to the use of or inability to use Software, even
   if WireGuard LLC has been advised of the possibility of such damages.
   Solely you are responsible for determining the appropriateness of using
   Software and accept full responsibility for all risks associated with its
   exercise of rights under this agreement, including but not limited to the
   risks and costs of program errors, compliance with applicable laws, damage
   to or loss of data, programs or equipment, and unavailability or
   interruption of operations. The foregoing limitations will apply even if
   the above stated warranty fails of its essential purpose. You acknowledge,
   that it is in the nature of software that software is complex and not
   completely free of errors. In no event shall WireGuard LLC or any
   third-party-developer be liable to you under any theory for any damages
   suffered by you or any user of Software or for any special, incidental,
   indirect, consequential or similar damages (including without limitation
   damages for loss of business profits, business interruption, loss of
   business information or any other pecuniary loss) arising out of the use or
   inability to use Software, even if WireGuard LLC has been advised of the
   possibility of such damages and regardless of the legal or quitable theory
   (contract, tort, or otherwise) upon which the claim is based.

6. TERMINATION. This agreement is affected until terminated. You may
   terminate this agreement at any time. This agreement will terminate
   immediately without notice from WireGuard LLC if you fail to comply with
   the terms and conditions of this agreement. Upon termination, you must
   delete Software and all copies of Software and cease all forms of
   distribution of Software.

7. SEVERABILITY. If any provision of this agreement is held to be
   unenforceable, this agreement will remain in effect with the provision
   omitted, unless omission would frustrate the intent of the parties, in
   which case this agreement will immediately terminate.

8. RESERVATION OF RIGHTS. All rights not expressly granted in this agreement
   are reserved by WireGuard LLC. For example, WireGuard LLC reserves the
   right at any time to cease development of Software, to alter distribution
   details, features, specifications, capabilities, functions, licensing
   terms, release dates, APIs, ABIs, general availability, or other
   characteristics of the Software.
```
