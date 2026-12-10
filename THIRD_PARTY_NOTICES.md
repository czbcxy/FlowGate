# Third-Party Notices

FlowGate is a clean-room original project with zero GPL/AGPL dependencies. The Go routing core (`core/`) uses only OSI-approved permissive open-source packages (Apache-2.0 and BSD-3-Clause), listed below together with their copyright and license notices.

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
