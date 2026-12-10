import Darwin
import FlowGateCore
import Foundation
import XCTest

final class CrossLanguageRPCIntegrationTests: XCTestCase {
    private var tempDir: URL!
    private var daemonManager: FlowGateDaemonManager!
    private var socketPath: String!
    private var holdServer: LocalTCPHoldServer!

    override func setUp() {
        super.setUp()
        // Keep socket directory short under /tmp so AF_UNIX sun_path stays well under 104 bytes.
        let shortID = String(UUID().uuidString.prefix(8)).lowercased()
        tempDir = URL(fileURLWithPath: "/tmp/fg-it-\(shortID)", isDirectory: true)
        try? FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        socketPath = tempDir.appendingPathComponent("fg.sock").path
        daemonManager = FlowGateDaemonManager()
    }

    override func tearDown() {
        holdServer?.stop()
        holdServer = nil
        daemonManager?.terminateImmediately()
        daemonManager = nil
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
        super.tearDown()
    }

    /// Locates repo root from #filePath and builds the Go `flowgated` binary into tempDir.
    private func buildFlowgatedBinary() throws -> URL {
        let thisFile = URL(fileURLWithPath: #filePath)
        // macos/FlowGateTests/CrossLanguageRPCIntegrationTests.swift -> repo root
        let repoRoot = thisFile
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let coreDir = repoRoot.appendingPathComponent("core", isDirectory: true)
        XCTAssertTrue(
            FileManager.default.fileExists(atPath: coreDir.appendingPathComponent("go.mod").path),
            "Expected Go core directory at \(coreDir.path)"
        )

        let outBinary = tempDir.appendingPathComponent("flowgated")
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        proc.arguments = ["go", "build", "-o", outBinary.path, "./cmd/flowgated"]
        proc.currentDirectoryURL = coreDir
        let errPipe = Pipe()
        proc.standardError = errPipe
        proc.standardOutput = Pipe()
        try proc.run()
        proc.waitUntilExit()

        let stderr = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        XCTAssertEqual(proc.terminationStatus, 0, "Failed to build flowgated: \(stderr)")
        return outBinary
    }

    func testFullCrossLanguageRPCWorkflowWithLiveProxyFlow() async throws {
        // 1. Build and start real Go `flowgated` in user-space local_gateway mode on ephemeral port.
        let binaryURL = try buildFlowgatedBinary()
        let client = try await daemonManager.startLocalDaemon(
            binaryURL: binaryURL,
            configPath: nil,
            socketPath: socketPath,
            listenAddr: "127.0.0.1:0",
            startupTimeout: 10.0
        )

        // Verify socket file exists with 0660 permissions.
        let attrs = try FileManager.default.attributesOfItem(atPath: socketPath)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        XCTAssertEqual(perms & 0o777, 0o660, "Unix socket must have strict 0660 permissions")

        // 2. Query initial status.
        let initialStatus = try await client.status()
        XCTAssertTrue(initialStatus.running)
        XCTAssertEqual(initialStatus.mode, .localGateway)
        XCTAssertNotNil(initialStatus.gatewayAddr)
        XCTAssertFalse(initialStatus.gatewayAddr?.isEmpty ?? true)

        // 3. List and apply all 6 built-in scenario templates via RPC.
        let templates = try await client.listTemplates()
        XCTAssertEqual(templates.count, 6, "Expected all 6 built-in scenario templates")
        for tpl in templates {
            let applied = try await client.applyTemplate(
                id: tpl.id,
                options: TemplateOptions(proxyAddress: "127.0.0.1:1080", corpAddress: "127.0.0.1:8080")
            )
            XCTAssertEqual(applied.schemaVersion, "1.0")
            XCTAssertEqual(applied.profileName, tpl.name)
        }

        // 4. Start a local TCP hold/echo backend and find a closed port for negative tunnel diagnosis.
        let server = try LocalTCPHoldServer()
        self.holdServer = server
        let backendAddr = "127.0.0.1:\(server.port)"
        let closedPort = try Self.allocateUnusedLocalPort()

        // 5. Hot-reload a rich config with ancestor-tree policy + unreachable tunnel.
        var customCfg = try await client.getConfig()
        customCfg.profileName = "Swift Integration Profile"
        customCfg.tunnels = [
            TunnelConfig(
                id: "broken-proxy",
                name: "不可达测试通道",
                type: .socks5,
                address: "127.0.0.1:\(closedPort)",
                udpEnabled: false,
                quicFastReject: true,
                dialTimeoutMS: 1200
            ),
        ]
        customCfg.policies = [
            PolicyConfig(
                id: "p-disabled",
                name: "禁用跳过策略",
                enabled: false,
                match: PolicyMatchConfig(domainSuffixes: ["openai.com"]),
                target: "REJECT"
            ),
            PolicyConfig(
                id: "p-dev-ancestor",
                name: "终端祖先树走代理",
                enabled: true,
                match: PolicyMatchConfig(
                    processes: ["iTerm.app"],
                    includeDescendants: true,
                    domainSuffixes: ["github.com"]
                ),
                target: "broken-proxy"
            ),
            PolicyConfig(
                id: "p-local-direct",
                name: "本地回环直连",
                enabled: true,
                match: PolicyMatchConfig(cidrs: ["127.0.0.0/8"]),
                target: "DIRECT"
            ),
        ]
        customCfg.defaultTarget = "DIRECT"

        let reloadedStatus = try await client.reloadConfig(customCfg)
        XCTAssertEqual(reloadedStatus.profileName, "Swift Integration Profile")
        XCTAssertEqual(reloadedStatus.policyCount, 3)
        XCTAssertEqual(reloadedStatus.tunnelCount, 1)

        // 6. Verify Explain trace with ancestor process tree (`iTerm.app` -> `git-remote-https`).
        let explainFlow = FlowMetadata(
            protocolName: "tcp",
            domain: "api.github.com",
            domainSource: "sni_tls",
            destPort: 443,
            process: ProcessInfoSnapshot(
                pid: 9902,
                ppid: 9901,
                name: "git-remote-https",
                path: "/usr/libexec/git-core/git-remote-https",
                ancestors: [
                    AncestorInfo(
                        pid: 9901,
                        name: "iTerm2",
                        path: "/Applications/iTerm.app/Contents/MacOS/iTerm2",
                        bundleName: "iTerm.app"
                    ),
                ]
            )
        )
        let exp = try await client.explain(explainFlow)
        XCTAssertEqual(exp.finalTarget, "broken-proxy")
        XCTAssertEqual(exp.matchedPolicyID, "p-dev-ancestor")
        XCTAssertFalse(exp.usedDefault)
        XCTAssertEqual(exp.steps.count, 2)
        XCTAssertFalse(exp.steps[0].matched)
        XCTAssertTrue(exp.steps[1].matched)
        XCTAssertTrue(exp.steps[1].reason.contains("祖先进程"), "Explain reason should cite ancestor match: \(exp.steps[1].reason)")

        // 7. Diagnose both a healthy target (DIRECT -> local TCP listener) and a failing tunnel.
        let healthyReport = try await client.diagnoseTunnel(tunnelID: "DIRECT", probeTarget: backendAddr, timeoutMS: 3000)
        XCTAssertTrue(healthyReport.healthy, "Expected DIRECT diagnosis against local server to pass: \(healthyReport.summary)")
        XCTAssertEqual(healthyReport.stages.count, 4)
        XCTAssertTrue(healthyReport.stages.allSatisfy { $0.status == "ok" })

        let failedReport = try await client.diagnoseTunnel(tunnelID: "broken-proxy", probeTarget: backendAddr, timeoutMS: 3000)
        XCTAssertFalse(failedReport.healthy)
        XCTAssertEqual(failedReport.stages.count, 4)
        XCTAssertEqual(failedReport.stages[0].status, "ok")     // DNS (127.0.0.1 IP)
        XCTAssertEqual(failedReport.stages[1].status, "failed") // TCP refused
        XCTAssertEqual(failedReport.stages[2].status, "skipped")
        XCTAssertEqual(failedReport.stages[3].status, "skipped")

        // 8. Trigger a real HTTP CONNECT proxy flow through `local_gateway`, observe it in RPC, then disconnect it!
        guard let gwAddr = reloadedStatus.gatewayAddr,
              let (gwHost, gwPort) = SystemProxyManager.parseHostPort(gwAddr) else {
            XCTFail("Missing valid gateway address")
            return
        }

        let proxySocket = try Self.openHTTPConnectTunnel(
            gatewayHost: gwHost,
            gatewayPort: gwPort,
            targetAddr: backendAddr
        )
        defer { Darwin.close(proxySocket) }

        // Send a payload so tx_bytes > 0 on the live connection.
        let ping = Data("flowgate-live-ping\n".utf8)
        _ = ping.withUnsafeBytes { ptr in
            Darwin.send(proxySocket, ptr.baseAddress, ptr.count, 0)
        }

        // Wait briefly for flowgated to register and relay bytes.
        var activeConns: [ConnectionSnapshot] = []
        for _ in 0..<20 {
            activeConns = try await client.listConnections(includeClosed: false)
            if activeConns.contains(where: { $0.destPort == server.port }) {
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        guard let liveConn = activeConns.first(where: { $0.destPort == server.port }) else {
            XCTFail("Expected active connection to port \(server.port), got \(activeConns)")
            return
        }
        XCTAssertEqual(liveConn.target, "DIRECT")
        XCTAssertEqual(liveConn.matchedPolicyID, "p-local-direct")
        XCTAssertTrue(liveConn.isActive)

        // Verify stream_traffic yields at least one live frame containing our connection.
        var receivedStreamFrame = false
        for try await frame in client.streamTraffic(intervalMS: 250, includeClosed: false) {
            if frame.connections.contains(where: { $0.id == liveConn.id }) {
                receivedStreamFrame = true
                break
            }
        }
        XCTAssertTrue(receivedStreamFrame, "Expected stream_traffic to emit active connection frame")

        // Disconnect the active flow via RPC and verify the client socket observes EOF/close promptly.
        let disconnected = try await client.disconnectConnection(id: liveConn.id)
        XCTAssertTrue(disconnected)

        var readBuf = [UInt8](repeating: 0, count: 64)
        var tv = timeval(tv_sec: 2, tv_usec: 0)
        _ = Darwin.setsockopt(proxySocket, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        let n = Darwin.recv(proxySocket, &readBuf, readBuf.count, 0)
        XCTAssertLessThanOrEqual(n, 0, "Expected proxied socket to close after disconnect_connection RPC")

        // 9. Clean RPC shutdown and socket cleanup verification.
        try await client.shutdown()
        for _ in 0..<30 {
            if !FileManager.default.fileExists(atPath: socketPath) {
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: socketPath), "Socket file should be removed after shutdown")
    }

    // P0-1 Swift + Go end-to-end regression test: stopping flowgated while an active
    // proxied TCP flow is open must finish promptly (<2.5s) with zero deadlock.
    func testDaemonRapidStartStopWithActiveProxyFlowDoesNotDeadlock() async throws {
        let binaryURL = try buildFlowgatedBinary()
        let client = try await daemonManager.startLocalDaemon(
            binaryURL: binaryURL,
            configPath: nil,
            socketPath: socketPath,
            listenAddr: "127.0.0.1:0",
            startupTimeout: 10.0
        )

        let st = try await client.status()
        XCTAssertEqual(st.processLookupHealthy, true, "Expected macOS pcblist_n ABI self-check healthy")
        guard let gwAddr = st.gatewayAddr,
              let (gwHost, gwPort) = SystemProxyManager.parseHostPort(gwAddr) else {
            XCTFail("Missing valid gateway address")
            return
        }

        let server = try LocalTCPHoldServer()
        self.holdServer = server

        let activeSock = try Self.openHTTPConnectTunnel(
            gatewayHost: gwHost,
            gatewayPort: gwPort,
            targetAddr: "127.0.0.1:\(server.port)"
        )
        defer { Darwin.close(activeSock) }

        let payload = Data("keep-relay-active\n".utf8)
        _ = payload.withUnsafeBytes { ptr in
            Darwin.send(activeSock, ptr.baseAddress, ptr.count, 0)
        }
        try await Task.sleep(nanoseconds: 100_000_000)

        let stopStart = Date()
        await daemonManager.stopLocalDaemon(socketPath: socketPath, gracefulTimeout: 1.5)
        let elapsed = Date().timeIntervalSince(stopStart)

        XCTAssertFalse(daemonManager.isManagedProcessRunning, "Managed flowgated should have exited cleanly")
        XCTAssertLessThan(elapsed, 2.5, "stopLocalDaemon took too long (\(elapsed)s) with active relay connection")
    }

    // MARK: - POSIX Local Test Helpers

    private static func allocateUnusedLocalPort() throws -> UInt16 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        defer { Darwin.close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }
        return UInt16(bigEndian: addr.sin_port)
    }

    private static func openHTTPConnectTunnel(
        gatewayHost: String,
        gatewayPort: Int,
        targetAddr: String
    ) throws -> Int32 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }

        var tv = timeval(tv_sec: 3, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr(gatewayHost)
        addr.sin_port = UInt16(gatewayPort).bigEndian

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        let req = "CONNECT \(targetAddr) HTTP/1.1\r\nHost: \(targetAddr)\r\n\r\n"
        let reqData = Data(req.utf8)
        _ = reqData.withUnsafeBytes { ptr in
            Darwin.send(fd, ptr.baseAddress, ptr.count, 0)
        }

        var respBuf = [UInt8](repeating: 0, count: 1024)
        let n = Darwin.recv(fd, &respBuf, respBuf.count, 0)
        guard n > 0 else {
            Darwin.close(fd)
            throw NSError(domain: "FlowGateTest", code: 1, userInfo: [NSLocalizedDescriptionKey: "Empty HTTP CONNECT response"])
        }
        let respStr = String(bytes: respBuf[0..<n], encoding: .utf8) ?? ""
        guard respStr.contains("200") else {
            Darwin.close(fd)
            throw NSError(domain: "FlowGateTest", code: 2, userInfo: [NSLocalizedDescriptionKey: "Unexpected CONNECT response: \(respStr)"])
        }
        return fd
    }
}

/// Minimal POSIX IPv4 TCP server that accepts connections and holds them open until stopped.
private final class LocalTCPHoldServer: @unchecked Sendable {
    private let listenFD: Int32
    let port: UInt16
    private let lock = NSLock()
    private var stopped = false
    private var acceptedFDs: [Int32] = []

    init() throws {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }

        var reuse: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRC == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }

        self.listenFD = fd
        self.port = UInt16(bigEndian: addr.sin_port)

        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.acceptLoop()
        }
    }

    private func acceptLoop() {
        while true {
            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                break
            }
            lock.lock()
            if stopped {
                lock.unlock()
                Darwin.close(clientFD)
                break
            }
            acceptedFDs.append(clientFD)
            lock.unlock()

            DispatchQueue.global(qos: .utility).async {
                var buf = [UInt8](repeating: 0, count: 1024)
                while Darwin.recv(clientFD, &buf, buf.count, 0) > 0 {}
                Darwin.close(clientFD)
            }
        }
    }

    func stop() {
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        let fds = acceptedFDs
        acceptedFDs.removeAll()
        lock.unlock()

        Darwin.shutdown(listenFD, SHUT_RDWR)
        Darwin.close(listenFD)
        for fd in fds {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }
}
