import Darwin
import Foundation

// MARK: - RPC Errors

public enum FlowGateRPCError: Error, LocalizedError, Sendable {
    case socketPathTooLong(String)
    case connectionFailed(socketPath: String, errnoValue: Int32, message: String)
    case ioFailed(operation: String, errnoValue: Int32, message: String)
    case unexpectedEOF
    case invalidResponse(String)
    case daemonError(String)
    case daemonBinaryNotFound
    case daemonStartupTimeout(String)

    public var errorDescription: String? {
        switch self {
        case .socketPathTooLong(let p):
            return "Unix Socket 路径过长（超过 103 字节）：\(p)"
        case .connectionFailed(let path, _, let msg):
            return "无法连接到 flowgated 控制通道 \(path)：\(msg)"
        case .ioFailed(let op, _, let msg):
            return "Unix Socket \(op) 失败：\(msg)"
        case .unexpectedEOF:
            return "与 flowgated 的 RPC 连接意外断开"
        case .invalidResponse(let detail):
            return "无法解析 flowgated RPC 响应：\(detail)"
        case .daemonError(let msg):
            return "引擎返回错误：\(msg)"
        case .daemonBinaryNotFound:
            return "未找到内置 flowgated 核心引擎二进制文件"
        case .daemonStartupTimeout(let detail):
            return "等待 flowgated 启动超时：\(detail)"
        }
    }
}

// MARK: - POSIX AF_UNIX Socket Connection

final class UnixDomainSocketConnection: @unchecked Sendable {
    private let fd: Int32
    private var readBuffer = Data()
    private var closed = false
    private let lock = NSLock()

    init(socketPath: String, timeoutSeconds: TimeInterval = 5.0) throws {
        let sock = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard sock >= 0 else {
            let err = errno
            throw FlowGateRPCError.connectionFailed(
                socketPath: socketPath,
                errnoValue: err,
                message: String(cString: strerror(err))
            )
        }

        // Prevent SIGPIPE crashes if daemon closes connection abruptly.
        var nosig: Int32 = 1
        _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout<Int32>.size))

        Self.applyTimeout(fd: sock, seconds: timeoutSeconds)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxPathLen = MemoryLayout.size(ofValue: addr.sun_path)
        let pathBytes = Array(socketPath.utf8)
        guard pathBytes.count < maxPathLen else {
            Darwin.close(sock)
            throw FlowGateRPCError.socketPathTooLong(socketPath)
        }

        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: UInt8.self, capacity: maxPathLen) { buf in
                for i in 0..<pathBytes.count {
                    buf[i] = pathBytes[i]
                }
                buf[pathBytes.count] = 0
            }
        }

        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(sock, sockPtr, addrLen)
            }
        }
        if rc != 0 {
            let err = errno
            Darwin.close(sock)
            throw FlowGateRPCError.connectionFailed(
                socketPath: socketPath,
                errnoValue: err,
                message: String(cString: strerror(err))
            )
        }
        self.fd = sock
    }

    deinit {
        close()
    }

    static func applyTimeout(fd: Int32, seconds: TimeInterval) {
        let clamped = max(0.2, seconds)
        let sec = Int(clamped)
        let usec = Int32((clamped - Double(sec)) * 1_000_000)
        var tv = timeval(tv_sec: sec, tv_usec: usec)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    func setReadTimeout(_ seconds: TimeInterval) {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        Self.applyTimeout(fd: fd, seconds: seconds)
    }

    func writeAll(_ data: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else {
            throw FlowGateRPCError.unexpectedEOF
        }
        try data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var written = 0
            while written < data.count {
                let n = Darwin.write(fd, base.advanced(by: written), data.count - written)
                if n > 0 {
                    written += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    let err = errno
                    throw FlowGateRPCError.ioFailed(
                        operation: "write",
                        errnoValue: err,
                        message: String(cString: strerror(err))
                    )
                }
            }
        }
    }

    func readLine(maxBytes: Int = 4 * 1024 * 1024) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else {
            throw FlowGateRPCError.unexpectedEOF
        }

        let newline: UInt8 = 0x0A
        var chunk = [UInt8](repeating: 0, count: 8192)

        while true {
            if let nlIdx = readBuffer.firstIndex(of: newline) {
                let line = Data(readBuffer[readBuffer.startIndex..<nlIdx])
                let nextStart = readBuffer.index(after: nlIdx)
                readBuffer = Data(readBuffer[nextStart...])
                return line
            }
            if readBuffer.count > maxBytes {
                throw FlowGateRPCError.invalidResponse("NDJSON 行长度超过上限 \(maxBytes) 字节")
            }

            let n = chunk.withUnsafeMutableBytes { buf in
                Darwin.read(fd, buf.baseAddress, buf.count)
            }
            if n > 0 {
                readBuffer.append(chunk, count: n)
            } else if n == 0 {
                if !readBuffer.isEmpty {
                    let tail = readBuffer
                    readBuffer.removeAll(keepingCapacity: false)
                    return tail
                }
                throw FlowGateRPCError.unexpectedEOF
            } else if errno == EINTR {
                continue
            } else {
                let err = errno
                throw FlowGateRPCError.ioFailed(
                    operation: "read",
                    errnoValue: err,
                    message: String(cString: strerror(err))
                )
            }
        }
    }

    func close() {
        lock.lock()
        defer { lock.unlock() }
        if !closed {
            closed = true
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }
}

// MARK: - NDJSON Wire Envelopes

private struct RPCRequestEnvelope<P: Encodable>: Encodable {
    let id: String
    let method: String
    let params: P?
}

private struct EmptyParams: Encodable {}

private struct RPCResponseEnvelope<R: Decodable>: Decodable {
    let id: String?
    let ok: Bool
    let result: R?
    let error: String?
}

private struct AnyDecodablePlaceholder: Decodable {}

// MARK: - FlowGateRPCClient

/// Pure Swift POSIX AF_UNIX NDJSON RPC client communicating with `flowgated`.
public final class FlowGateRPCClient: @unchecked Sendable {
    private let lock = NSLock()
    private var _socketPath: String
    private var sequence: Int = 0

    public var socketPath: String {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _socketPath
        }
        set {
            lock.lock()
            _socketPath = newValue
            lock.unlock()
        }
    }

    public init(socketPath: String = FlowGateConfigStore.defaultUserSocketPath) {
        self._socketPath = socketPath
    }

    private func nextRequestID() -> String {
        lock.lock()
        defer { lock.unlock() }
        sequence += 1
        return "swift-\(sequence)"
    }

    // MARK: - Core Unary RPC Call

    private func call<P: Encodable, R: Decodable & Sendable>(
        method: String,
        params: P?,
        timeoutSeconds: TimeInterval = 8.0,
        responseType: R.Type
    ) async throws -> R {
        let path = socketPath
        let reqID = nextRequestID()

        let encoder = FlowGateJSON.makeEncoder(prettyPrinted: false)
        var rawPayload = try encoder.encode(RPCRequestEnvelope(id: reqID, method: method, params: params))
        rawPayload.append(0x0A)
        let payload = rawPayload

        let line: Data = try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let conn = try UnixDomainSocketConnection(socketPath: path, timeoutSeconds: timeoutSeconds)
                    defer { conn.close() }
                    try conn.writeAll(payload)
                    let responseLine = try conn.readLine()
                    continuation.resume(returning: responseLine)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }

        let decoder = FlowGateJSON.makeDecoder()
        let env = try decoder.decode(RPCResponseEnvelope<R>.self, from: line)
        if !env.ok {
            throw FlowGateRPCError.daemonError(env.error ?? "unknown daemon error")
        }
        guard let res = env.result else {
            throw FlowGateRPCError.invalidResponse("method \(method) returned empty result")
        }
        return res
    }

    private func callNoParams<R: Decodable & Sendable>(
        method: String,
        timeoutSeconds: TimeInterval = 8.0,
        responseType: R.Type
    ) async throws -> R {
        let nilParams: EmptyParams? = nil
        return try await call(method: method, params: nilParams, timeoutSeconds: timeoutSeconds, responseType: responseType)
    }

    // MARK: - Typed RPC API (1:1 with core/internal/rpc/server.go)

    public func status() async throws -> StatusSnapshot {
        try await callNoParams(method: "status", responseType: StatusSnapshot.self)
    }

    public func isReachable() async -> Bool {
        do {
            _ = try await status()
            return true
        } catch {
            return false
        }
    }

    public func getConfig() async throws -> FlowGateConfig {
        try await callNoParams(method: "get_config", responseType: FlowGateConfig.self)
    }

    @discardableResult
    public func reloadConfig(_ config: FlowGateConfig) async throws -> StatusSnapshot {
        try await call(method: "reload_config", params: config, responseType: StatusSnapshot.self)
    }

    @discardableResult
    public func switchMode(_ mode: EngineMode) async throws -> StatusSnapshot {
        struct Params: Encodable { let mode: String }
        return try await call(method: "switch_mode", params: Params(mode: mode.rawValue), responseType: StatusSnapshot.self)
    }

    public func listConnections(includeClosed: Bool = true) async throws -> [ConnectionSnapshot] {
        struct Params: Encodable {
            let includeClosed: Bool
            enum CodingKeys: String, CodingKey { case includeClosed = "include_closed" }
        }
        return try await call(
            method: "list_connections",
            params: Params(includeClosed: includeClosed),
            responseType: [ConnectionSnapshot].self
        )
    }

    public func disconnectConnection(id: String) async throws -> Bool {
        struct Params: Encodable { let id: String }
        struct Res: Decodable, Sendable { let disconnected: Bool }
        let res = try await call(method: "disconnect_connection", params: Params(id: id), responseType: Res.self)
        return res.disconnected
    }

    @discardableResult
    public func disconnectAll() async throws -> Int {
        struct Res: Decodable, Sendable {
            let disconnectedCount: Int
            enum CodingKeys: String, CodingKey { case disconnectedCount = "disconnected_count" }
        }
        let res = try await callNoParams(method: "disconnect_all", responseType: Res.self)
        return res.disconnectedCount
    }

    public func explain(_ flow: FlowMetadata) async throws -> ExplainResult {
        try await call(method: "explain", params: flow, responseType: ExplainResult.self)
    }

    public func diagnoseTunnel(
        tunnelID: String,
        probeTarget: String = "1.1.1.1:443",
        timeoutMS: Int = 8000
    ) async throws -> DiagnosticReport {
        struct Params: Encodable {
            let tunnelID: String
            let probeTarget: String
            let timeoutMS: Int
            enum CodingKeys: String, CodingKey {
                case tunnelID = "tunnel_id"
                case probeTarget = "probe_target"
                case timeoutMS = "timeout_ms"
            }
        }
        let timeoutSec = max(5.0, Double(timeoutMS) / 1000.0 + 3.0)
        return try await call(
            method: "diagnose_tunnel",
            params: Params(tunnelID: tunnelID, probeTarget: probeTarget, timeoutMS: timeoutMS),
            timeoutSeconds: timeoutSec,
            responseType: DiagnosticReport.self
        )
    }

    public func listTemplates() async throws -> [TemplateInfo] {
        try await callNoParams(method: "list_templates", responseType: [TemplateInfo].self)
    }

    public func applyTemplate(id: String, options: TemplateOptions = TemplateOptions()) async throws -> FlowGateConfig {
        struct Params: Encodable {
            let templateID: String
            let options: TemplateOptions
            enum CodingKeys: String, CodingKey {
                case templateID = "template_id"
                case options
            }
        }
        return try await call(
            method: "apply_template",
            params: Params(templateID: id, options: options),
            responseType: FlowGateConfig.self
        )
    }

    public func importSubscription(
        url: String? = nil,
        rawText: String? = nil,
        name: String? = nil,
        strategy: GroupStrategy = .lowestRTT,
        setAsDefault: Bool = false
    ) async throws -> SubscriptionImportResult {
        struct Params: Encodable {
            let url: String?
            let rawText: String?
            let name: String?
            let strategy: String
            let setAsDefault: Bool
            enum CodingKeys: String, CodingKey {
                case url
                case rawText = "raw_text"
                case name
                case strategy
                case setAsDefault = "set_as_default"
            }
        }
        return try await call(
            method: "import_subscription",
            params: Params(
                url: url,
                rawText: rawText,
                name: name,
                strategy: strategy.rawValue,
                setAsDefault: setAsDefault
            ),
            timeoutSeconds: 32.0,
            responseType: SubscriptionImportResult.self
        )
    }

    public func refreshSubscription(id: String) async throws -> SubscriptionImportResult {
        struct Params: Encodable { let id: String }
        return try await call(
            method: "refresh_subscription",
            params: Params(id: id),
            timeoutSeconds: 32.0,
            responseType: SubscriptionImportResult.self
        )
    }

    public func deleteSubscription(id: String) async throws -> FlowGateConfig {
        struct Params: Encodable { let id: String }
        return try await call(
            method: "delete_subscription",
            params: Params(id: id),
            timeoutSeconds: 10.0,
            responseType: FlowGateConfig.self
        )
    }

    public func probeLocalProxies(ports: [Int]? = nil) async throws -> [LocalProxyCandidate] {
        struct Params: Encodable { let ports: [Int]? }
        return try await call(
            method: "probe_local_proxies",
            params: Params(ports: ports),
            timeoutSeconds: 8.0,
            responseType: [LocalProxyCandidate].self
        )
    }

    public func diagnoseAll(
        tunnelIDs: [String]? = nil,
        probeTarget: String = "1.1.1.1:443",
        timeoutMS: Int = 6000
    ) async throws -> [DiagnosticReport] {
        struct Params: Encodable {
            let tunnelIDs: [String]?
            let probeTarget: String
            let timeoutMS: Int
            enum CodingKeys: String, CodingKey {
                case tunnelIDs = "tunnel_ids"
                case probeTarget = "probe_target"
                case timeoutMS = "timeout_ms"
            }
        }
        return try await call(
            method: "diagnose_all",
            params: Params(tunnelIDs: tunnelIDs, probeTarget: probeTarget, timeoutMS: timeoutMS),
            timeoutSeconds: 35.0,
            responseType: [DiagnosticReport].self
        )
    }

    public func shutdown() async throws {
        struct Res: Decodable, Sendable { let status: String }
        _ = try await callNoParams(method: "shutdown", timeoutSeconds: 3.0, responseType: Res.self)
    }

    /// Streams 1Hz (or custom interval) status + live connections frames over a dedicated Unix socket.
    public func streamTraffic(
        intervalMS: Int = 1000,
        includeClosed: Bool = true
    ) -> AsyncThrowingStream<TrafficStreamFrame, Error> {
        let path = socketPath
        let reqID = nextRequestID()

        return AsyncThrowingStream { continuation in
            let connBox = StreamConnBox()

            continuation.onTermination = { @Sendable _ in
                connBox.close()
            }

            DispatchQueue.global(qos: .utility).async {
                do {
                    let conn = try UnixDomainSocketConnection(
                        socketPath: path,
                        timeoutSeconds: max(5.0, Double(intervalMS) / 1000.0 + 4.0)
                    )
                    connBox.set(conn)
                    defer { connBox.close() }

                    struct Params: Encodable {
                        let intervalMS: Int
                        let includeClosed: Bool
                        enum CodingKeys: String, CodingKey {
                            case intervalMS = "interval_ms"
                            case includeClosed = "include_closed"
                        }
                    }

                    var payload = try FlowGateJSON.makeEncoder().encode(
                        RPCRequestEnvelope(
                            id: reqID,
                            method: "stream_traffic",
                            params: Params(intervalMS: intervalMS, includeClosed: includeClosed)
                        )
                    )
                    payload.append(0x0A)
                    try conn.writeAll(payload)

                    let decoder = FlowGateJSON.makeDecoder()
                    while !connBox.isClosed {
                        let line = try conn.readLine()
                        if line.isEmpty { continue }
                        let env = try decoder.decode(RPCResponseEnvelope<TrafficStreamFrame>.self, from: line)
                        if !env.ok {
                            throw FlowGateRPCError.daemonError(env.error ?? "stream_traffic error")
                        }
                        if let frame = env.result {
                            continuation.yield(frame)
                        }
                    }
                    continuation.finish()
                } catch {
                    if connBox.isClosed {
                        continuation.finish()
                    } else {
                        continuation.finish(throwing: error)
                    }
                }
            }
        }
    }
}

private final class StreamConnBox: @unchecked Sendable {
    private let lock = NSLock()
    private var conn: UnixDomainSocketConnection?
    private var closed = false

    var isClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return closed
    }

    func set(_ c: UnixDomainSocketConnection) {
        lock.lock()
        if closed {
            lock.unlock()
            c.close()
            return
        }
        conn = c
        lock.unlock()
    }

    func close() {
        lock.lock()
        closed = true
        let c = conn
        conn = nil
        lock.unlock()
        c?.close()
    }
}

// MARK: - Managed flowgated Process Launcher

/// Manages spawning and cleanly shutting down a local unprivileged `flowgated` daemon process,
/// and locating bundled `flowgated` executables inside `FlowGate.app/Contents/MacOS/`.
public final class FlowGateDaemonManager: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?
    private var stderrPipe: Pipe?
    private var recentStderr: String = ""

    public init() {}

    deinit {
        terminateImmediately()
    }

    public var isManagedProcessRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return process?.isRunning ?? false
    }

    /// Returns the strictly bundled `Contents/MacOS/flowgated` binary inside `bundle.bundleURL`,
    /// verifying that symlink resolution stays within the app bundle (P1-2).
    public static func locateBundledDaemonBinary(in bundle: Bundle = .main) -> URL? {
        let fm = FileManager.default
        let bundleRoot = bundle.bundleURL.resolvingSymlinksInPath().standardizedFileURL
        let candidate = bundleRoot
            .appendingPathComponent("Contents/MacOS/flowgated")
            .resolvingSymlinksInPath()
            .standardizedFileURL

        let rootPrefix = bundleRoot.path.hasSuffix("/") ? bundleRoot.path : bundleRoot.path + "/"
        guard candidate.path.hasPrefix(rootPrefix),
              fm.isExecutableFile(atPath: candidate.path) else {
            return nil
        }
        return candidate
    }

    /// Searches for the `flowgated` binary.
    /// In production (non-DEBUG) builds, ONLY the app-bundled binary inside `Bundle.main.bundleURL/Contents/MacOS/`
    /// is permitted (never environment variables or CWD relative paths).
    public static func locateDaemonBinary(explicitPath: String? = nil) -> URL? {
        if let bundled = locateBundledDaemonBinary() {
            return bundled
        }

        #if DEBUG
        let fm = FileManager.default
        var candidates: [URL] = []

        if let explicitPath, !explicitPath.isEmpty {
            candidates.append(URL(fileURLWithPath: explicitPath))
        }
        if let envPath = ProcessInfo.processInfo.environment["FLOWGATED_PATH"], !envPath.isEmpty {
            candidates.append(URL(fileURLWithPath: envPath))
        }
        if let bundleExec = Bundle.main.executableURL {
            candidates.append(bundleExec.deletingLastPathComponent().appendingPathComponent("flowgated"))
        }

        let cwd = URL(fileURLWithPath: fm.currentDirectoryPath)
        candidates.append(cwd.appendingPathComponent("dist/flowgated"))
        candidates.append(cwd.appendingPathComponent("../dist/flowgated"))

        for url in candidates {
            let std = url.standardizedFileURL
            if fm.isExecutableFile(atPath: std.path) {
                return std
            }
        }
        #else
        _ = explicitPath
        #endif
        return nil
    }

    /// Starts `flowgated` in Gear 1 (`local_gateway`) unprivileged mode and waits for Unix socket readiness.
    /// `extraEnvironment` is merged over the inherited process environment for
    /// this spawn only — tests use it for explicit daemon opt-ins such as
    /// `FLOWGATE_SUBSCRIPTION_ALLOW_PRIVATE=1`; production callers pass nothing.
    public func startLocalDaemon(
        binaryURL: URL? = nil,
        configPath: URL? = nil,
        socketPath: String = FlowGateConfigStore.defaultUserSocketPath,
        listenAddr: String? = nil,
        startupTimeout: TimeInterval = 6.0,
        extraEnvironment: [String: String] = [:]
    ) async throws -> FlowGateRPCClient {
        let client = FlowGateRPCClient(socketPath: socketPath)

        // Reuse an already-running daemon if responsive on this socket.
        if await client.isReachable() {
            return client
        }

        guard let execURL = binaryURL ?? Self.locateDaemonBinary() else {
            throw FlowGateRPCError.daemonBinaryNotFound
        }

        let proc = Process()
        proc.executableURL = execURL
        var args: [String] = [
            "-mode", EngineMode.localGateway.rawValue,
            "-socket", socketPath,
        ]
        if let configPath, FileManager.default.fileExists(atPath: configPath.path) {
            args.append(contentsOf: ["-config", configPath.path])
        }
        if let listenAddr, !listenAddr.isEmpty {
            args.append(contentsOf: ["-listen", listenAddr])
        }
        proc.arguments = args
        if !extraEnvironment.isEmpty {
            proc.environment = ProcessInfo.processInfo.environment
                .merging(extraEnvironment) { _, new in new }
        }

        let errPipe = Pipe()
        proc.standardError = errPipe
        proc.standardOutput = Pipe()

        errPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty, let text = String(data: data, encoding: .utf8) else { return }
            self?.appendStderr(text)
        }

        clearStderr()

        try proc.run()

        setManagedProcess(proc, pipe: errPipe)

        let deadline = Date().addingTimeInterval(startupTimeout)
        while Date() < deadline {
            if await client.isReachable() {
                return client
            }
            if !proc.isRunning {
                let logText = readRecentStderr()
                throw FlowGateRPCError.daemonStartupTimeout("进程已退出 (code \(proc.terminationStatus)): \(logText)")
            }
            try await Task.sleep(nanoseconds: 80_000_000)
        }

        terminateImmediately()
        throw FlowGateRPCError.daemonStartupTimeout(readRecentStderr())
    }

    /// Gracefully stops the managed `flowgated` process via RPC shutdown, falling back to
    /// bounded SIGTERM -> SIGKILL escalation so app exit never hangs (P0-1).
    public func stopLocalDaemon(socketPath: String, gracefulTimeout: TimeInterval = 1.5) async {
        let client = FlowGateRPCClient(socketPath: socketPath)
        _ = try? await client.shutdown()

        let deadline = Date().addingTimeInterval(max(0.2, gracefulTimeout))
        while Date() < deadline && isManagedProcessRunning {
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        terminateImmediately(timeout: gracefulTimeout)
    }

    /// Terminates the managed daemon with a bounded wait timeout (default 1.5s),
    /// escalating to `SIGKILL` if it does not exit promptly so UI teardown never blocks.
    public func terminateImmediately(timeout: TimeInterval = 1.5) {
        lock.lock()
        let proc = process
        let pipe = stderrPipe
        process = nil
        stderrPipe = nil
        lock.unlock()

        pipe?.fileHandleForReading.readabilityHandler = nil
        guard let proc else { return }

        if proc.isRunning {
            proc.terminate()
            let deadline = Date().addingTimeInterval(max(0.2, timeout))
            while proc.isRunning && Date() < deadline {
                usleep(25_000)
            }
            if proc.isRunning {
                let pid = proc.processIdentifier
                if pid > 0 {
                    _ = Darwin.kill(pid, SIGKILL)
                }
                let killDeadline = Date().addingTimeInterval(0.5)
                while proc.isRunning && Date() < killDeadline {
                    usleep(20_000)
                }
            }
        }
    }

    private func clearStderr() {
        lock.withLock {
            recentStderr = ""
        }
    }

    private func setManagedProcess(_ proc: Process, pipe: Pipe) {
        lock.withLock {
            process = proc
            stderrPipe = pipe
        }
    }

    private func appendStderr(_ text: String) {
        lock.lock()
        recentStderr.append(text)
        if recentStderr.count > 4096 {
            recentStderr = String(recentStderr.suffix(4096))
        }
        lock.unlock()
    }

    private func readRecentStderr() -> String {
        lock.lock()
        defer { lock.unlock() }
        return recentStderr.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
