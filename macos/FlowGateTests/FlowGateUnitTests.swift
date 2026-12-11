import AppKit
import FlowGateCore
import Foundation
import XCTest

final class FlowGateUnitTests: XCTestCase {
    // MARK: - Config Serialization & Schema Boundaries

    func testConfigJSONRoundTripAndStrictSchemaFields() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("fg-unit-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = FlowGateConfigStore(configURL: tempDir.appendingPathComponent("config.json"))
        var cfg = FlowGateConfig.defaultConfig(socketPath: "/tmp/fg-unit.sock")
        cfg.profileName = "Clean Room Unit Profile"
        cfg.tunnels = [
            TunnelConfig(
                id: "hop-1",
                name: "Entry SOCKS5",
                type: .socks5,
                address: "127.0.0.1:1080",
                udpEnabled: true,
                quicFastReject: false
            ),
            TunnelConfig(
                id: "hop-2",
                name: "Exit HTTPS",
                type: .https,
                address: "proxy.example.com:8443",
                tls: TLSConfig(enabled: true, serverName: "proxy.example.com", insecureSkipVerify: false),
                udpEnabled: false,
                quicFastReject: true
            ),
            TunnelConfig(
                id: "chain-1",
                name: "Two Hop Chain",
                type: .chain,
                chain: ["hop-1", "hop-2"]
            ),
        ]
        cfg.tunnelGroups = [
            TunnelGroupConfig(
                id: "grp-1",
                name: "Auto Group",
                strategy: .consistentHash,
                members: ["hop-1", "hop-2"]
            ),
        ]
        cfg.policies = [
            PolicyConfig(
                id: "p1",
                name: "Dev Terminal",
                enabled: true,
                match: PolicyMatchConfig(
                    processes: ["iTerm.app", "Terminal.app"],
                    includeDescendants: true,
                    domainSuffixes: ["github.com"],
                    ports: ["443", "8000-8999"],
                    protocols: ["tcp"]
                ),
                target: "grp-1"
            ),
        ]
        cfg.defaultTarget = "DIRECT"

        try store.save(cfg)
        let loaded = store.loadOrDefault()
        XCTAssertEqual(loaded, cfg)

        // Ensure unsupported schema versions are rejected cleanly.
        var bad = cfg
        bad.schemaVersion = "2.0"
        XCTAssertThrowsError(try store.validate(bad))

        // Ensure empty default_target is rejected.
        var emptyTarget = cfg
        emptyTarget.defaultTarget = "   "
        XCTAssertThrowsError(try store.validate(emptyTarget))
    }

    // P1 regression test: config.json carries node credentials and must be
    // written with owner-only 0600 permissions (atomic write defaults to 0644).
    func testConfigStoreSaveWritesOwnerOnlyPermissions() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("fg-perm-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let configURL = tempDir.appendingPathComponent("config.json")
        let store = FlowGateConfigStore(configURL: configURL)
        try store.save(FlowGateConfig.defaultConfig(socketPath: "/tmp/fg-perm.sock"))

        let attrs = try FileManager.default.attributesOfItem(atPath: configURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        XCTAssertEqual(perms & 0o777, 0o600, "config.json must be owner-only 0600")
    }

    func testRFC3339NanoDateParsing() {
        XCTAssertNotNil(FlowGateJSON.parseRFC3339Date("2026-12-10T14:11:26Z"))
        XCTAssertNotNil(FlowGateJSON.parseRFC3339Date("2026-12-10T14:11:26.123456+08:00"))
        XCTAssertNotNil(FlowGateJSON.parseRFC3339Date("2026-12-10T14:11:26.123456789+08:00"))
        XCTAssertNotNil(FlowGateJSON.parseRFC3339Date("0001-01-01T00:00:00Z"))
    }

    func testSubscriptionAndModernProtocolConfigRoundTrip() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("fg-sub-unit-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = FlowGateConfigStore(configURL: tempDir.appendingPathComponent("config.json"))
        var cfg = FlowGateConfig.defaultConfig(socketPath: "/tmp/fg-sub.sock")
        cfg.subscriptions = [
            SubscriptionConfig(
                id: "sub-01",
                name: "CloudRoute",
                url: "https://sub.example.com/profile.yaml",
                nodePrefix: "sub-01",
                groupID: "group-sub-01",
                uploadBytes: 6_549_825_126,
                downloadBytes: 42_949_672_960,
                usedBytes: 49_499_498_086,
                totalBytes: 322_122_547_200,
                expireUnix: 1_798_761_600,
                updateIntervalHrs: 12,
                updatedAt: "2026-12-10T08:00:00Z",
                nodeCount: 5,
                supportedCount: 4,
                unsupportedCount: 1,
                unsupportedNodes: [
                    UnsupportedNode(name: "HY2 Node", protocolName: "hysteria2", unsupportedReason: "暂未内置直连支持"),
                ]
            ),
        ]
        cfg.tunnels = [
            TunnelConfig(
                id: "sub-01-01",
                name: "HK SS",
                type: .shadowsocks,
                address: "hk.example.com:8388",
                password: "ss-password",
                cipher: "aes-256-gcm",
                udpEnabled: true,
                quicFastReject: false,
                subscriptionID: "sub-01"
            ),
            TunnelConfig(
                id: "sub-01-02",
                name: "SG Trojan WS",
                type: .trojan,
                address: "sg.example.com:443",
                password: "tr-password",
                tls: TLSConfig(enabled: true, serverName: "sg.example.com", insecureSkipVerify: false, alpn: ["h2", "http/1.1"]),
                transport: TransportConfig(type: "ws", path: "/trojan", host: "sg.example.com"),
                udpEnabled: true,
                quicFastReject: false,
                subscriptionID: "sub-01"
            ),
            TunnelConfig(
                id: "sub-01-03",
                name: "JP VLESS",
                type: .vless,
                address: "jp.example.com:443",
                uuid: "12345678-9abc-def0-1234-56789abcdef0",
                tls: TLSConfig(enabled: true, serverName: "jp.example.com"),
                udpEnabled: true,
                quicFastReject: false,
                subscriptionID: "sub-01"
            ),
            TunnelConfig(
                id: "sub-01-04",
                name: "US VMess",
                type: .vmess,
                address: "us.example.com:443",
                cipher: "chacha20-poly1305",
                uuid: "a1b2c3d4-e5f6-4789-abcd-ef0123456789",
                alterID: 0,
                tls: TLSConfig(enabled: true, serverName: "us.example.com"),
                transport: TransportConfig(type: "ws", path: "/vmess", host: "cdn.example.com"),
                udpEnabled: false,
                quicFastReject: true,
                subscriptionID: "sub-01"
            ),
        ]
        cfg.tunnelGroups = [
            TunnelGroupConfig(
                id: "group-sub-01",
                name: "订阅优选 (CloudRoute)",
                strategy: .lowestRTT,
                members: ["sub-01-01", "sub-01-02", "sub-01-03", "sub-01-04"]
            ),
        ]
        cfg.defaultTarget = "group-sub-01"

        try store.save(cfg)
        let loaded = store.loadOrDefault()
        XCTAssertEqual(loaded, cfg)
        XCTAssertEqual(loaded.subscriptions?.first?.hostDisplay, "sub.example.com")
        XCTAssertGreaterThan(loaded.subscriptions?.first?.usageFraction ?? 0, 0.15)
        XCTAssertLessThan(loaded.subscriptions?.first?.usageFraction ?? 1, 0.16)
        XCTAssertEqual(FlowGateFormat.expireDate(0), "长期有效")
        XCTAssertTrue(FlowGateFormat.expireDate(1_798_761_600).contains("2027-01-01") || FlowGateFormat.expireDate(1_798_761_600).contains("2026-12-31"))
    }

    // MARK: - App Icon Renderer Verification

    func testAppIconRendererProducesValidNonBlankMultiResolutionImages() throws {
        for px in [32, 128, 512, 1024] {
            let cg = AppIconRenderer.renderCGImage(pixelSize: px)
            XCTAssertNotNil(cg, "Failed to render CGImage at \(px)px")
            XCTAssertEqual(cg?.width, px)
            XCTAssertEqual(cg?.height, px)
        }

        let png = try XCTUnwrap(AppIconRenderer.pngData(pixelSize: 256))
        XCTAssertGreaterThan(png.count, 2000, "Rendered PNG should contain rich visual detail")
        // Verify PNG magic signature
        XCTAssertEqual(Array(png.prefix(8)), [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])

        let nsImg = AppIconRenderer.makeNSImage(size: 128)
        XCTAssertEqual(nsImg.size.width, 128)
        XCTAssertEqual(nsImg.size.height, 128)
    }

    // MARK: - SystemProxyManager Enable & Atomic Rollback

    func testSystemProxyManagerCapturesEnablesAndRestoresAtomically() throws {
        let mock = MockShellRunner()
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("fg-proxy-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let backupURL = tempDir.appendingPathComponent("backup.json")
        let mgr = SystemProxyManager(runner: mock, backupURL: backupURL)

        XCTAssertFalse(mgr.isSystemProxyManaged)
        try mgr.enableLocalGatewayProxy(host: "127.0.0.1", port: 7890)
        XCTAssertTrue(mgr.isSystemProxyManaged)
        XCTAssertTrue(FileManager.default.fileExists(atPath: backupURL.path))

        // Verify Wi-Fi received HTTP, HTTPS, and SOCKS set + on commands, while disabled service was skipped.
        let calls = mock.recordedCalls
        XCTAssertTrue(calls.contains(["-setwebproxy", "Wi-Fi", "127.0.0.1", "7890"]))
        XCTAssertTrue(calls.contains(["-setsecurewebproxy", "Wi-Fi", "127.0.0.1", "7890"]))
        XCTAssertTrue(calls.contains(["-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "7890"]))
        XCTAssertFalse(calls.contains(where: { $0.contains("Thunderbolt Bridge") }))

        // Restore original proxies: HTTP had pre-existing corp proxy 10.0.0.2:8080 (on), HTTPS & SOCKS were off.
        mock.clearRecordedCalls()
        try mgr.restoreOriginalProxies()
        XCTAssertFalse(mgr.isSystemProxyManaged)
        XCTAssertFalse(FileManager.default.fileExists(atPath: backupURL.path))

        let restoreCalls = mock.recordedCalls
        XCTAssertTrue(restoreCalls.contains(["-setwebproxy", "Wi-Fi", "10.0.0.2", "8080"]))
        XCTAssertTrue(restoreCalls.contains(["-setwebproxystate", "Wi-Fi", "on"]))
        // P2-8: previously disabled proxies must clear host/port before turning off.
        XCTAssertTrue(restoreCalls.contains(["-setsecurewebproxy", "Wi-Fi", "", "0"]))
        XCTAssertTrue(restoreCalls.contains(["-setsecurewebproxystate", "Wi-Fi", "off"]))
        XCTAssertTrue(restoreCalls.contains(["-setsocksfirewallproxy", "Wi-Fi", "", "0"]))
        XCTAssertTrue(restoreCalls.contains(["-setsocksfirewallproxystate", "Wi-Fi", "off"]))
    }

    func testParseHostPortBoundaries() {
        XCTAssertEqual(SystemProxyManager.parseHostPort("127.0.0.1:7890")?.host, "127.0.0.1")
        XCTAssertEqual(SystemProxyManager.parseHostPort("127.0.0.1:7890")?.port, 7890)
        XCTAssertEqual(SystemProxyManager.parseHostPort("0.0.0.0:7890")?.host, "127.0.0.1")
        XCTAssertNil(SystemProxyManager.parseHostPort("127.0.0.1:99999"))
        XCTAssertNil(SystemProxyManager.parseHostPort("invalid"))
    }

    // MARK: - PrivilegedHelperManager Plist & Script Generation

    func testPrivilegedHelperPlistValidAndCommandsSafe() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("fg-helper-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let helperMgr = PrivilegedHelperManager(
            helperBinaryPath: tempDir.appendingPathComponent("local.flowgate.daemon").path,
            launchDaemonPlistPath: tempDir.appendingPathComponent("local.flowgate.daemon.plist").path,
            helperSocketPath: tempDir.appendingPathComponent("flowgate.sock").path,
            helperConfigPath: tempDir.appendingPathComponent("config.json").path
        )

        let plistXML = helperMgr.generateLaunchDaemonPlist(allowedUID: 501)
        XCTAssertTrue(plistXML.contains("local.flowgate.daemon"))
        XCTAssertTrue(plistXML.contains("FLOWGATE_RPC_ALLOWED_UID"))
        XCTAssertTrue(plistXML.contains("<string>501</string>"))
        XCTAssertTrue(plistXML.contains("utun_tun"))

        // Validate generated plist XML with macOS `plutil -lint`.
        let plistFile = tempDir.appendingPathComponent("test.plist")
        try plistXML.write(to: plistFile, atomically: true, encoding: .utf8)
        let lint = try ProcessShellRunner().run(executable: "/usr/bin/plutil", arguments: ["-lint", plistFile.path])
        XCTAssertEqual(lint.exitCode, 0, "Generated LaunchDaemon plist failed plutil -lint: \(lint.stdout) \(lint.stderr)")

        let fakeBin = tempDir.appendingPathComponent("flowgated")
        let installCmd = helperMgr.buildInstallShellCommand(sourceDaemonBinary: fakeBin, allowedUID: 501)
        XCTAssertTrue(installCmd.contains("launchctl bootstrap system"))
        XCTAssertTrue(installCmd.contains("chmod 755"))

        let uninstallCmd = helperMgr.buildUninstallShellCommand()
        XCTAssertTrue(uninstallCmd.contains("launchctl bootout system/local.flowgate.daemon"))
        XCTAssertTrue(uninstallCmd.contains("rm -f"))
    }

    // P1 regression test: the installed helper config carries every node's
    // password/UUID, so it must not be world-readable (was chmod 644).
    func testPrivilegedHelperInstallCommandRestrictsConfigPermissions() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("fg-helper-cfg-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let helperMgr = PrivilegedHelperManager(
            helperBinaryPath: tempDir.appendingPathComponent("local.flowgate.daemon").path,
            launchDaemonPlistPath: tempDir.appendingPathComponent("local.flowgate.daemon.plist").path,
            helperSocketPath: tempDir.appendingPathComponent("flowgate.sock").path,
            helperConfigPath: tempDir.appendingPathComponent("config.json").path
        )
        let srcCfg = tempDir.appendingPathComponent("src-config.json")
        try Data("{}".utf8).write(to: srcCfg)

        let installCmd = helperMgr.buildInstallShellCommand(
            sourceDaemonBinary: tempDir.appendingPathComponent("flowgated"),
            sourceConfigFile: srcCfg,
            allowedUID: 501
        )
        let quotedCfg = "'\(helperMgr.helperConfigPath)'"
        XCTAssertTrue(installCmd.contains("chmod 640 \(quotedCfg)"))
        XCTAssertFalse(installCmd.contains("chmod 644 \(quotedCfg)"))
    }

    func testPrivilegedHelperStatusNotInstalled() async {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("fg-hstat-\(UUID().uuidString)")
        let mgr = PrivilegedHelperManager(
            helperBinaryPath: tempDir.appendingPathComponent("missing-bin").path,
            launchDaemonPlistPath: tempDir.appendingPathComponent("missing.plist").path,
            helperSocketPath: tempDir.appendingPathComponent("missing.sock").path
        )
        let status = await mgr.checkStatus()
        XCTAssertEqual(status, .notInstalled)
    }

    // P1-2 regression test: PrivilegedHelperManager must reject tampered hashes,
    // unsigned binaries, out-of-bundle binaries, and symlink escapes.
    func testPrivilegedHelperIntegrityRejectsTamperedAndOutOfBundleBinaries() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("fg-integrity-\(UUID().uuidString)")
        let bundleRoot = root.appendingPathComponent("FlowGate.app", isDirectory: true)
        let macOSDir = bundleRoot.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try fm.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        // Copy /usr/bin/true as a small real Mach-O binary so codesign can operate cleanly.
        let inBundleBin = macOSDir.appendingPathComponent("flowgated")
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: inBundleBin)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: inBundleBin.path)

        let signRes = try ProcessShellRunner().run(
            executable: "/usr/bin/codesign",
            arguments: ["--force", "--sign", "-", inBundleBin.path]
        )
        XCTAssertEqual(signRes.exitCode, 0, "ad-hoc codesign failed: \(signRes.stderr)")

        let validHash = try PrivilegedHelperManager.sha256Hex(of: inBundleBin)
        let mgr = PrivilegedHelperManager()

        // 1. Valid signed in-bundle binary with matching SHA-256 passes.
        XCTAssertNoThrow(
            try mgr.verifyDaemonBinaryIntegrity(
                at: inBundleBin,
                expectedSHA256: validHash,
                requireValidCodeSignature: true,
                allowedBundleRoot: bundleRoot
            )
        )

        // 2. Tampered SHA-256 must fail with integrityCheckFailed.
        let wrongHash = String(repeating: "0", count: 64)
        XCTAssertThrowsError(
            try mgr.verifyDaemonBinaryIntegrity(
                at: inBundleBin,
                expectedSHA256: wrongHash,
                requireValidCodeSignature: true,
                allowedBundleRoot: bundleRoot
            )
        ) { err in
            guard case PrivilegedHelperError.integrityCheckFailed = err else {
                XCTFail("Expected integrityCheckFailed, got \(err)")
                return
            }
        }

        // 3. Binary outside allowedBundleRoot must be rejected.
        let outsideBin = root.appendingPathComponent("evil-flowgated")
        try fm.copyItem(at: inBundleBin, to: outsideBin)
        XCTAssertThrowsError(
            try mgr.verifyDaemonBinaryIntegrity(
                at: outsideBin,
                expectedSHA256: validHash,
                requireValidCodeSignature: false,
                allowedBundleRoot: bundleRoot
            )
        )

        // 4. Symlink inside bundle pointing outside bundle must be rejected.
        let symlinkEscape = macOSDir.appendingPathComponent("symlink-flowgated")
        try fm.createSymbolicLink(at: symlinkEscape, withDestinationURL: outsideBin)
        XCTAssertThrowsError(
            try mgr.verifyDaemonBinaryIntegrity(
                at: symlinkEscape,
                expectedSHA256: validHash,
                requireValidCodeSignature: false,
                allowedBundleRoot: bundleRoot
            )
        )

        // 5. Unsigned script file must fail when requireValidCodeSignature is true.
        let unsignedBin = macOSDir.appendingPathComponent("unsigned-bin")
        try Data("#!/bin/sh\necho hi\n".utf8).write(to: unsignedBin)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: unsignedBin.path)
        let unsignedHash = try PrivilegedHelperManager.sha256Hex(of: unsignedBin)
        XCTAssertThrowsError(
            try mgr.verifyDaemonBinaryIntegrity(
                at: unsignedBin,
                expectedSHA256: unsignedHash,
                requireValidCodeSignature: true,
                allowedBundleRoot: bundleRoot
            )
        )
    }

    // MARK: - InstalledAppScanner & RPC Security Boundaries

    func testInstalledAppScannerMultiProcessHeuristicsAndBundleInspection() throws {
        XCTAssertTrue(InstalledAppScanner.isMultiProcessContainer(name: "Cursor", bundleIdentifier: "com.todesktop.cursor", bundleURL: nil))
        XCTAssertTrue(InstalledAppScanner.isMultiProcessContainer(name: "Google Chrome", bundleIdentifier: "com.google.Chrome", bundleURL: nil))
        XCTAssertTrue(InstalledAppScanner.isMultiProcessContainer(name: "iTerm2", bundleIdentifier: "com.googlecode.iterm2", bundleURL: nil))
        XCTAssertFalse(InstalledAppScanner.isMultiProcessContainer(name: "Calculator", bundleIdentifier: "com.apple.calculator", bundleURL: nil))

        // Inspect a real macOS system app bundle if present.
        let safariURL = URL(fileURLWithPath: "/System/Applications/Safari.app")
        if FileManager.default.fileExists(atPath: safariURL.path) {
            let info = InstalledAppScanner.inspectAppBundle(at: safariURL)
            XCTAssertNotNil(info)
            XCTAssertEqual(info?.bundleName, "Safari.app")
            XCTAssertEqual(info?.isMultiProcessContainer, true)
        }
    }

    func testRPCClientRejectsOverlongUnixSocketPathAndMissingSocket() async {
        let tooLong = "/tmp/" + String(repeating: "a", count: 120) + ".sock"
        let client = FlowGateRPCClient(socketPath: tooLong)
        do {
            _ = try await client.status()
            XCTFail("Expected socketPathTooLong error")
        } catch let err as FlowGateRPCError {
            if case .socketPathTooLong = err {
                // Expected
            } else {
                XCTFail("Expected socketPathTooLong, got \(err)")
            }
        } catch {
            XCTFail("Unexpected error type: \(error)")
        }

        let missing = FlowGateRPCClient(socketPath: "/tmp/fg-definitely-nonexistent-\(UUID().uuidString.prefix(8)).sock")
        let reachable = await missing.isReachable()
        XCTAssertFalse(reachable)
    }

    // MARK: - Network Baseline Snapshot (Emergency Restore)

    func testNetworkSnapshotManagerCapturesBaselineAtomically() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("fg-snap-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let snapshotURL = tempDir.appendingPathComponent("network-snapshot.json")
        let mgr = NetworkSnapshotManager(runner: BaselineMockRunner(), snapshotURL: snapshotURL)

        try mgr.refreshBaselineIfUnmanaged(isSystemProxyManaged: false, isTunActive: false)
        let snap = try FlowGateJSON.makeDecoder().decode(
            NetworkBaselineSnapshot.self,
            from: Data(contentsOf: snapshotURL)
        )
        XCTAssertEqual(snap.version, 1)
        XCTAssertEqual(snap.services.map(\.name), ["Wi-Fi", "Ethernet"])
        XCTAssertEqual(snap.services[0].http.server, "10.0.0.2")
        XCTAssertEqual(snap.services[0].dnsServers, ["223.5.5.5", "8.8.8.8"])
        XCTAssertEqual(snap.services[1].dnsServers, [])
        XCTAssertEqual(snap.ipv4DefaultGateway, "192.168.1.1")
        XCTAssertEqual(snap.ipv4DefaultInterface, "en0")

        // File must be complete JSON with snake_case keys consumable by the restore script.
        let raw = try String(contentsOf: snapshotURL, encoding: .utf8)
        XCTAssertTrue(raw.contains("\"dns_servers\""))
        XCTAssertTrue(raw.contains("\"ipv4_default_gateway\""))
        let decoded = try FlowGateJSON.makeDecoder().decode(NetworkBaselineSnapshot.self, from: Data(raw.utf8))
        XCTAssertEqual(decoded.services, snap.services)
        XCTAssertEqual(decoded.ipv4DefaultGateway, snap.ipv4DefaultGateway)
        XCTAssertEqual(decoded.createdAt.timeIntervalSince1970, snap.createdAt.timeIntervalSince1970, accuracy: 0.001)

        // Owner-only permissions: the baseline may carry proxy/DNS topology details.
        let attrs = try FileManager.default.attributesOfItem(atPath: snapshotURL.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0 & 0o777, 0o600)
    }

    func testNetworkSnapshotManagerSkipsRefreshWhileManaged() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("fg-snap2-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let snapshotURL = tempDir.appendingPathComponent("network-snapshot.json")
        let mock = BaselineMockRunner()
        let mgr = NetworkSnapshotManager(runner: mock, snapshotURL: snapshotURL)

        // Managed proxy or live utun must NOT overwrite the preserved baseline.
        try mgr.refreshBaselineIfUnmanaged(isSystemProxyManaged: true, isTunActive: false)
        XCTAssertFalse(FileManager.default.fileExists(atPath: snapshotURL.path))
        try mgr.refreshBaselineIfUnmanaged(isSystemProxyManaged: false, isTunActive: true)
        XCTAssertFalse(FileManager.default.fileExists(atPath: snapshotURL.path))

        try mgr.refreshBaselineIfUnmanaged(isSystemProxyManaged: false, isTunActive: false)
        XCTAssertTrue(FileManager.default.fileExists(atPath: snapshotURL.path))
    }

    func testNetworkSnapshotParsingHelpers() {
        XCTAssertEqual(
            NetworkSnapshotManager.parseDNSServers("223.5.5.5\n8.8.8.8\n"),
            ["223.5.5.5", "8.8.8.8"]
        )
        XCTAssertEqual(
            NetworkSnapshotManager.parseDNSServers("There aren't any DNS Servers set on Wi-Fi.\n"),
            []
        )
        let (gw, iface) = NetworkSnapshotManager.parseRouteGet("   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n")
        XCTAssertEqual(gw, "192.168.1.1")
        XCTAssertEqual(iface, "en0")
        let (gw6, if6) = NetworkSnapshotManager.parseRouteGet("route: bad address\n")
        XCTAssertNil(gw6)
        XCTAssertNil(if6)
    }

    // MARK: - Emergency Restore Script Packaging

    func testEmergencyRestoreManagerInstallsUserFacingCopy() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("fg-restore-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: root) }

        // Fake .app bundle with the script inside Contents/Resources.
        let resDir = root.appendingPathComponent("Fake.app/Contents/Resources", isDirectory: true)
        try fm.createDirectory(at: resDir, withIntermediateDirectories: true)
        let scriptURL = resDir.appendingPathComponent("network-emergency-restore.command")
        try Data("#!/bin/bash\necho restore\n".utf8).write(to: scriptURL)
        let fakeBundle = try XCTUnwrap(Bundle(url: root.appendingPathComponent("Fake.app")))

        let mgr = EmergencyRestoreManager()
        let home = root.appendingPathComponent("home", isDirectory: true)
        let dst = try mgr.installUserFacingCopy(from: fakeBundle, homeDirectory: home)

        XCTAssertEqual(dst.lastPathComponent, EmergencyRestoreManager.userFacingScriptName)
        XCTAssertEqual(dst.deletingLastPathComponent().path, home.appendingPathComponent("Applications").path)
        XCTAssertEqual(try String(contentsOf: dst, encoding: .utf8), "#!/bin/bash\necho restore\n")
        let attrs = try fm.attributesOfItem(atPath: dst.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0 & 0o777, 0o755)

        // Re-install refreshes the copy idempotently.
        XCTAssertNoThrow(try mgr.installUserFacingCopy(from: fakeBundle, homeDirectory: home))
    }

    func testEmergencyRestoreManagerRunsScriptWithAdminPrivileges() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("fg-restore-run-\(UUID().uuidString)")
        let resDir = root.appendingPathComponent("Fake.app/Contents/Resources", isDirectory: true)
        try fm.createDirectory(at: resDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }
        let scriptURL = resDir.appendingPathComponent("network-emergency-restore.command")
        try Data("#!/bin/bash\nexit 0\n".utf8).write(to: scriptURL)
        let fakeBundle = try XCTUnwrap(Bundle(url: root.appendingPathComponent("Fake.app")))

        let mock = RecordingShellRunner()
        let mgr = EmergencyRestoreManager(runner: mock)
        let res = try mgr.runEmergencyRestore(scriptURL: mgr.bundledScriptURL(in: fakeBundle))

        XCTAssertEqual(res.exitCode, 0)
        XCTAssertEqual(mock.recordedExecutable, "/usr/bin/osascript")
        let osa = mock.recordedArguments.joined(separator: " ")
        XCTAssertTrue(osa.contains("do shell script"))
        XCTAssertTrue(osa.contains("administrator privileges"))
        XCTAssertTrue(osa.contains("network-emergency-restore.command"))
    }

    // MARK: - Simplified Subscription Page Helpers

    func testSubscriptionLinkDetectorAcceptsPastedLinksAndConfigs() {
        // Node share links (single and multi-line).
        XCTAssertTrue(SubscriptionLinkDetector.isLikelyImportable(
            "ss://YWVzLTI1Ni1nY206cGFzc0AxLjIuMy40OjgzODg=#hk-01"
        ))
        XCTAssertTrue(SubscriptionLinkDetector.isLikelyImportable(
            "trojan://pwd@hk.example.com:443?sni=a.com#hk-03"
        ))
        XCTAssertTrue(SubscriptionLinkDetector.isLikelyImportable(
            """
            ss://YWVzLTI1Ni1nY206cGFzc0AxLjIuMy40OjgzODg=#a
            vless://9e7f3b2c-1111-2222-3333-444455556666@h.example.com:443#b
            """
        ))
        // Fetchable subscription URL.
        XCTAssertTrue(SubscriptionLinkDetector.isLikelyImportable(
            "https://provider.example.com/api/v1/sub?token=abc123"
        ))
        // HTTP proxy node link with credentials.
        XCTAssertTrue(SubscriptionLinkDetector.isLikelyImportable(
            "http://user:pass@10.0.0.8:7890"
        ))
        // YAML config body pasted wholesale.
        XCTAssertTrue(SubscriptionLinkDetector.isLikelyImportable(
            """
            proxies:
              - name: hk-01
                type: ss
                server: 1.2.3.4
            """
        ))
    }

    func testSubscriptionLinkDetectorRejectsPartialTypingAndGarbage() {
        XCTAssertFalse(SubscriptionLinkDetector.isLikelyImportable(""))
        XCTAssertFalse(SubscriptionLinkDetector.isLikelyImportable("   "))
        XCTAssertFalse(SubscriptionLinkDetector.isLikelyImportable("ss://"))
        XCTAssertFalse(SubscriptionLinkDetector.isLikelyImportable("ss:/"))
        XCTAssertFalse(SubscriptionLinkDetector.isLikelyImportable("hello world this is not a link"))
        XCTAssertFalse(SubscriptionLinkDetector.isLikelyImportable("https://"))
        XCTAssertFalse(SubscriptionLinkDetector.isLikelyImportable("http://   "))
        // Multi-line text without any complete node link.
        XCTAssertFalse(SubscriptionLinkDetector.isLikelyImportable("note to self\nbuy milk\n"))
    }

    func testSubscriptionRefreshDueHonoursProviderAndFallbackIntervals() {
        let now = Date()
        let iso = { (d: Date) -> String in
            let f = ISO8601DateFormatter()
            f.formatOptions = [.withInternetDateTime]
            return f.string(from: d)
        }

        // Never refreshed -> always due.
        var sub = SubscriptionConfig(id: "s1", name: "A", url: "https://x")
        XCTAssertTrue(sub.isRefreshDue(now: now, fallbackIntervalHours: 6))

        // Fresh update within fallback interval -> not due.
        sub.updatedAt = iso(now.addingTimeInterval(-3600))
        XCTAssertFalse(sub.isRefreshDue(now: now, fallbackIntervalHours: 6))

        // Stale update past fallback interval -> due.
        sub.updatedAt = iso(now.addingTimeInterval(-7 * 3600))
        XCTAssertTrue(sub.isRefreshDue(now: now, fallbackIntervalHours: 6))

        // Provider Profile-Update-Interval overrides the fallback.
        sub.updateIntervalHrs = 24
        XCTAssertFalse(sub.isRefreshDue(now: now, fallbackIntervalHours: 6))
        sub.updatedAt = iso(now.addingTimeInterval(-25 * 3600))
        XCTAssertTrue(sub.isRefreshDue(now: now, fallbackIntervalHours: 6))
    }

    func testSubscriptionRemainingTrafficAndExpiryHelpers() {
        var sub = SubscriptionConfig(id: "s1", name: "A")
        XCTAssertNil(sub.remainingTrafficPercent)
        XCTAssertNil(sub.daysUntilExpiry())

        sub.totalBytes = 100
        sub.usedBytes = 22
        XCTAssertEqual(sub.remainingTrafficPercent, 78)
        sub.usedBytes = 95
        XCTAssertEqual(sub.remainingTrafficPercent, 5)

        let soon = Date().addingTimeInterval(3 * 86400).timeIntervalSince1970
        sub.expireUnix = Int64(soon)
        XCTAssertEqual(sub.daysUntilExpiry(), 3)
        sub.expireUnix = Int64(Date().addingTimeInterval(-86400).timeIntervalSince1970)
        XCTAssertEqual(sub.daysUntilExpiry(), -1)
    }

    // MARK: - Simple Mode Friendly Copy & Routing Helpers

    func testSimpleCopyLatencyWordBuckets() {
        XCTAssertEqual(SimpleCopy.latencyWord(0), "很快")
        XCTAssertEqual(SimpleCopy.latencyWord(68), "很快")
        XCTAssertEqual(SimpleCopy.latencyWord(149), "很快")
        XCTAssertEqual(SimpleCopy.latencyWord(150), "一般")
        XCTAssertEqual(SimpleCopy.latencyWord(349), "一般")
        XCTAssertEqual(SimpleCopy.latencyWord(350), "很慢")
        XCTAssertEqual(SimpleCopy.latencyText(nil), nil)
        XCTAssertEqual(SimpleCopy.latencyText(68), "很快 · 68ms")
    }

    func testSimpleCopyTargetLabelHidesDirectAndReject() {
        var cfg = FlowGateConfig.defaultConfig()
        cfg.tunnels = [
            TunnelConfig(id: "t1", name: "香港-03", type: .trojan, address: "hk.example.com:443")
        ]
        XCTAssertEqual(SimpleCopy.targetLabel("DIRECT", config: cfg), "不走代理")
        XCTAssertEqual(SimpleCopy.targetLabel("REJECT", config: cfg), "拦截")
        XCTAssertEqual(SimpleCopy.targetLabel("t1", config: cfg), "香港-03")
    }

    func testSimpleCopyConclusionTranslatesFailedStages() {
        let healthy = DiagnosticReport(tunnelID: "t1", healthy: true, stages: [
            DiagnosticStage(key: "dns", status: "ok"),
            DiagnosticStage(key: "tcp", status: "ok"),
        ])
        XCTAssertNil(SimpleCopy.failedStageKey(of: healthy))
        XCTAssertEqual(SimpleCopy.conclusion(for: healthy), "这条线路是通的。")

        for (key, needle) in [
            ("dns", "地址找不到"),
            ("tcp", "握手超时"),
            ("auth", "卡在认证"),
            ("egress", "出不了网"),
        ] {
            let report = DiagnosticReport(tunnelID: "t1", stages: [
                DiagnosticStage(key: key, status: "failed", detail: "x"),
            ])
            XCTAssertEqual(SimpleCopy.failedStageKey(of: report), key)
            XCTAssertTrue(SimpleCopy.conclusion(for: report).contains(needle), "stage \(key)")
        }

        let noStages = DiagnosticReport(tunnelID: "t1")
        XCTAssertEqual(SimpleCopy.conclusion(for: noStages), "这条线路暂时不通。")
    }

    func testSimpleRoutingPolicyRoundTripAndLookup() {
        XCTAssertEqual(SimpleRouting.policyID(forAppToken: "WeChat.app"), "simple-wechat.app")

        let proxyPolicy = SimpleRouting.makePolicy(
            appToken: "WeChat.app", appName: "微信",
            choice: .proxy, proxyTarget: "group-sub-1"
        )
        XCTAssertEqual(proxyPolicy.target, "group-sub-1")
        XCTAssertEqual(proxyPolicy.match.processes, ["WeChat.app"])
        XCTAssertEqual(proxyPolicy.match.includeDescendants, true)
        XCTAssertEqual(SimpleRouting.routeChoice(of: proxyPolicy), .proxy)

        let directPolicy = SimpleRouting.makePolicy(
            appToken: "Safari.app", appName: "Safari",
            choice: .direct, proxyTarget: "group-sub-1"
        )
        XCTAssertEqual(directPolicy.target, "DIRECT")
        XCTAssertEqual(SimpleRouting.routeChoice(of: directPolicy), .direct)

        var cfg = FlowGateConfig.defaultConfig()
        cfg.policies = [proxyPolicy, directPolicy]
        XCTAssertEqual(
            SimpleRouting.policy(forAppToken: "WeChat.app", in: cfg)?.id,
            "simple-wechat.app"
        )
        // Fallback lookup by process token keeps policies found even if the ID drifted.
        var drifted = directPolicy
        drifted.id = "simple-legacy-1"
        cfg.policies = [drifted]
        XCTAssertEqual(SimpleRouting.policy(forAppToken: "Safari.app", in: cfg)?.id, "simple-legacy-1")
        XCTAssertNil(SimpleRouting.policy(forAppToken: "Telegram.app", in: cfg))
    }

    // MARK: - Engine Connection Gate (paste-to-import while engine offline)

    @MainActor
    func testEngineConnectionGateFastPathWhenAlreadyConnected() async {
        var connectCalls = 0
        let ok = await EngineConnectionGate.ensureConnected(
            isConnecting: { false },
            isConnected: { true },
            connect: { connectCalls += 1 },
            pollIntervalNanos: 1_000_000,
            maxWaitNanos: 10_000_000
        )
        XCTAssertTrue(ok)
        XCTAssertEqual(connectCalls, 0)
    }

    @MainActor
    func testEngineConnectionGateConnectsWhenOffline() async {
        var connected = false
        var connectCalls = 0
        let ok = await EngineConnectionGate.ensureConnected(
            isConnecting: { false },
            isConnected: { connected },
            connect: {
                connectCalls += 1
                connected = true
            },
            pollIntervalNanos: 1_000_000,
            maxWaitNanos: 10_000_000
        )
        XCTAssertTrue(ok)
        XCTAssertEqual(connectCalls, 1)
    }

    @MainActor
    func testEngineConnectionGateWaitsOutInFlightConnect() async {
        var connecting = true
        var connected = false
        var connectCalls = 0
        // Simulate the other connect finishing mid-wait.
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 5_000_000)
            connecting = false
            connected = true
        }
        let ok = await EngineConnectionGate.ensureConnected(
            isConnecting: { connecting },
            isConnected: { connected },
            connect: { connectCalls += 1 },
            pollIntervalNanos: 1_000_000,
            maxWaitNanos: 5_000_000_000
        )
        XCTAssertTrue(ok)
        XCTAssertEqual(connectCalls, 0, "an in-flight connect must not be duplicated")
    }

    @MainActor
    func testEngineConnectionGateTimesOutWhenConnectStuck() async {
        var connectCalls = 0
        let ok = await EngineConnectionGate.ensureConnected(
            isConnecting: { true },
            isConnected: { false },
            connect: { connectCalls += 1 },
            pollIntervalNanos: 1_000_000,
            maxWaitNanos: 5_000_000
        )
        XCTAssertFalse(ok)
        XCTAssertEqual(connectCalls, 0, "timeout must report offline, not fire a second connect")
    }
}

// Baseline-mock: answers networksetup service/proxy/DNS reads and `route -n get`.
private final class BaselineMockRunner: ShellCommandRunning, @unchecked Sendable {
    func run(executable: String, arguments: [String]) throws -> ShellCommandResult {
        guard let cmd = arguments.first else {
            return ShellCommandResult(exitCode: 0, stdout: "")
        }
        switch cmd {
        case "-listallnetworkservices":
            return ShellCommandResult(exitCode: 0, stdout: "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nEthernet\n*Disabled Net\n")
        case "-getwebproxy":
            return ShellCommandResult(exitCode: 0, stdout: "Enabled: Yes\nServer: 10.0.0.2\nPort: 8080\n")
        case "-getsecurewebproxy", "-getsocksfirewallproxy":
            return ShellCommandResult(exitCode: 0, stdout: "Enabled: No\nServer: \nPort: 0\n")
        case "-getdnsservers":
            if arguments.dropFirst().first == "Wi-Fi" {
                return ShellCommandResult(exitCode: 0, stdout: "223.5.5.5\n8.8.8.8\n")
            }
            return ShellCommandResult(exitCode: 0, stdout: "There aren't any DNS Servers set on Ethernet.\n")
        case "-n":
            // `route -n get default` / `route -n get -inet6 default`
            if arguments.contains("-inet6") {
                return ShellCommandResult(exitCode: 1, stdout: "", stderr: "no default")
            }
            return ShellCommandResult(exitCode: 0, stdout: "   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n")
        default:
            return ShellCommandResult(exitCode: 0, stdout: "")
        }
    }
}

// Records the last invocation for asserting osascript construction.
private final class RecordingShellRunner: ShellCommandRunning, @unchecked Sendable {
    private let lock = NSLock()
    private var _executable: String = ""
    private var _arguments: [String] = []

    var recordedExecutable: String {
        lock.lock(); defer { lock.unlock() }; return _executable
    }
    var recordedArguments: [String] {
        lock.lock(); defer { lock.unlock() }; return _arguments
    }

    func run(executable: String, arguments: [String]) throws -> ShellCommandResult {
        lock.lock()
        _executable = executable
        _arguments = arguments
        lock.unlock()
        return ShellCommandResult(exitCode: 0, stdout: "")
    }
}

// MARK: - Mock Shell Runner for SystemProxyManager

private final class MockShellRunner: ShellCommandRunning, @unchecked Sendable {
    private let lock = NSLock()
    private var _calls: [[String]] = []

    var recordedCalls: [[String]] {
        lock.lock()
        defer { lock.unlock() }
        return _calls
    }

    func clearRecordedCalls() {
        lock.lock()
        _calls.removeAll()
        lock.unlock()
    }

    func run(executable: String, arguments: [String]) throws -> ShellCommandResult {
        lock.lock()
        _calls.append(arguments)
        lock.unlock()

        guard let cmd = arguments.first else {
            return ShellCommandResult(exitCode: 0, stdout: "")
        }
        switch cmd {
        case "-listallnetworkservices":
            return ShellCommandResult(
                exitCode: 0,
                stdout: """
                An asterisk (*) denotes that a network service is disabled.
                Wi-Fi
                *Thunderbolt Bridge
                """
            )
        case "-getwebproxy":
            return ShellCommandResult(
                exitCode: 0,
                stdout: """
                Enabled: Yes
                Server: 10.0.0.2
                Port: 8080
                Authenticated Proxy Enabled: 0
                """
            )
        case "-getsecurewebproxy", "-getsocksfirewallproxy":
            return ShellCommandResult(
                exitCode: 0,
                stdout: """
                Enabled: No
                Server:
                Port: 0
                Authenticated Proxy Enabled: 0
                """
            )
        default:
            return ShellCommandResult(exitCode: 0, stdout: "")
        }
    }
}
