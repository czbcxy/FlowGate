import Foundation

/// Shared "make sure the engine is connected before acting" helper.
///
/// Paste-to-import used to silently do nothing when the engine was offline:
/// the auto-import guard just returned and the manual button was disabled with
/// no explanation. The views now delegate to this gate, which waits out an
/// in-flight connect, triggers `connect()` when still offline, and reports
/// the final connectivity state so the caller can proceed or stop.
public enum EngineConnectionGate {
    /// Waits out any in-flight connect attempt, then runs `connect()` when the
    /// engine is still offline. Returns `isConnected()` afterwards.
    ///
    /// - Parameters:
    ///   - isConnecting: reads the current "connect in progress" flag.
    ///   - isConnected: reads the current connectivity state.
    ///   - connect: starts the engine connection (may surface its own errors).
    ///   - pollIntervalNanos: delay between `isConnecting` polls.
    ///   - maxWaitNanos: cap on the in-flight wait so a stuck connect can't
    ///     block the caller forever.
    @MainActor
    public static func ensureConnected(
        isConnecting: @MainActor () -> Bool,
        isConnected: @MainActor () -> Bool,
        connect: @MainActor () async -> Void,
        pollIntervalNanos: UInt64 = 150_000_000,
        maxWaitNanos: UInt64 = 60_000_000_000
    ) async -> Bool {
        var waited: UInt64 = 0
        while isConnecting() && waited < maxWaitNanos {
            try? await Task.sleep(nanoseconds: pollIntervalNanos)
            waited += pollIntervalNanos
        }
        if isConnected() {
            return true
        }
        // Timed out while another connect is still in flight — report offline
        // rather than stacking a duplicate start attempt on a wedged engine.
        if isConnecting() {
            return false
        }
        await connect()
        return isConnected()
    }
}
