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
- **Usage**: macOS BSD `sysctl`, `AF_SYSTEM` `utun` control sockets, `IP_BOUND_IF`, `AF_ROUTE`, and `LOCAL_PEERCRED` syscalls.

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
- **Usage**: Windows Named Pipe server (`winio.ListenPipe` with restricted SDDL DACL) and client (`winio.DialPipe`) transport for the FlowGate NDJSON RPC control plane, replacing the macOS Unix Domain Socket endpoint.

---

## Indirect Dependencies

### 6. Google B-Tree (`github.com/google/btree`)
- **License**: Apache License 2.0
- **Copyright**: Copyright 2014 Google Inc.
- **Usage**: Transitive dependency of `gvisor.dev/gvisor`.

### 7. Go Experimental Packages (`golang.org/x/exp`)
- **License**: BSD 3-Clause License
- **Copyright**: Copyright (c) 2009 The Go Authors
- **Usage**: Transitive dependency of `gvisor.dev/gvisor`.

### 8. Go Extended Time (`golang.org/x/time`)
- **License**: BSD 3-Clause License
- **Copyright**: Copyright (c) 2009 The Go Authors
- **Usage**: Transitive dependency of `gvisor.dev/gvisor`.

---

## macOS Desktop Client (`macos/`)

The macOS SwiftUI desktop client (`FlowGateCore` and `FlowGateApp`) has **zero third-party package dependencies** and relies exclusively on Apple system frameworks (`SwiftUI`, `AppKit`, `Foundation`, `CoreGraphics`, `CryptoKit`, `UniformTypeIdentifiers`, and POSIX `Darwin`).

---

## Windows Desktop Client (`windows/`)

- **`FlowGate.Core`**: **Zero third-party NuGet dependencies** — relies exclusively on the .NET 8 BCL (`System.IO.Pipes`, `System.Text.Json`, `Microsoft.Win32.Registry`, `System.Security.Principal`) and Windows OS DLLs (`advapi32.dll`, `wininet.dll`).
- **`FlowGate.App`**: Relies exclusively on Microsoft's official OS vendor SDK packages (`Microsoft.WindowsAppSDK` and `Microsoft.Windows.SDK.BuildTools`) for WinUI 3 / Single-Project Packaged MSIX desktop rendering.
- **`FlowGate.Tests`** (test-only, not shipped in production): Uses `xUnit` (Apache-2.0) and `Microsoft.NET.Test.Sdk` (MIT).
