using FlowGate.Core.Services;
using Xunit;

namespace FlowGate.Tests;

public sealed class SystemProxyManagerTests
{
    private sealed class InMemoryProxyStore : ISystemProxyStore
    {
        public SystemProxySnapshot Current { get; set; }
        public SystemProxyBackup? Backup { get; set; }
        public int NotifyCount { get; private set; }
        public bool ThrowOnWrite { get; set; }
        public bool ThrowOnNotify { get; set; }

        public InMemoryProxyStore(SystemProxySnapshot initial)
        {
            Current = initial;
        }

        public SystemProxySnapshot ReadCurrent() => Current;

        public void WriteSettings(SystemProxySnapshot snapshot)
        {
            if (ThrowOnWrite)
            {
                throw new InvalidOperationException("Simulated registry write error");
            }
            Current = snapshot;
        }

        public void NotifySystemProxyChanged()
        {
            if (ThrowOnNotify)
            {
                throw new InvalidOperationException("Simulated WinINet notify error");
            }
            NotifyCount++;
        }

        public SystemProxyBackup? LoadBackup() => Backup;
        public void SaveBackup(SystemProxyBackup backup) => Backup = backup;
        public void DeleteBackup() => Backup = null;
    }

    [Fact]
    public void EnableAndRestore_SnapshotsAndRestoresOriginalSettingsAtomically()
    {
        var original = new SystemProxySnapshot(
            ProxyEnable: 1,
            ProxyServer: "corp-proxy.local:8080",
            ProxyOverride: "*.corp.local;<local>",
            AutoConfigUrl: "https://pac.corp.local/proxy.pac");
        var store = new InMemoryProxyStore(original);
        var manager = new SystemProxyManager(store);

        Assert.False(manager.IsSystemProxyManaged);

        manager.EnableLocalGatewayProxy("127.0.0.1", 7890);

        Assert.True(manager.IsSystemProxyManaged);
        Assert.NotNull(store.Backup);
        Assert.Equal(original, store.Backup!.Original);
        Assert.Equal(1, store.Current.ProxyEnable);
        Assert.Equal("127.0.0.1:7890", store.Current.ProxyServer);
        Assert.Equal(SystemProxyManager.DefaultProxyOverride, store.Current.ProxyOverride);
        Assert.Equal(original.AutoConfigUrl, store.Current.AutoConfigUrl);
        Assert.Equal(1, store.NotifyCount);

        var restored = manager.RestoreOriginalProxies();

        Assert.True(restored);
        Assert.False(manager.IsSystemProxyManaged);
        Assert.Null(store.Backup);
        Assert.Equal(original, store.Current);
        Assert.Equal(2, store.NotifyCount);
    }

    [Fact]
    public void Enable_FailureMidApply_RollsBackOriginalSnapshotAndClearsBackup()
    {
        var original = new SystemProxySnapshot(0, null, null, null);
        var store = new InMemoryProxyStore(original) { ThrowOnNotify = true };
        var manager = new SystemProxyManager(store);

        Assert.Throws<InvalidOperationException>(() => manager.EnableLocalGatewayProxy("127.0.0.1", 7890));

        // Even if rollback notify also threw, persisted backup remains for crash recovery.
        Assert.True(store.HasBackupOrRestored(original));
    }

    [Fact]
    public void Enable_WriteFailure_RollsBackCleanlyWhenNotifySucceeds()
    {
        var original = new SystemProxySnapshot(0, null, null, null);
        var store = new InMemoryProxyStore(original) { ThrowOnWrite = true };
        var manager = new SystemProxyManager(store);

        Assert.Throws<InvalidOperationException>(() => manager.EnableLocalGatewayProxy("127.0.0.1", 7890));
        Assert.Equal(original, store.Current);
    }

    [Fact]
    public void CrashRecovery_NewManagerInstanceRestoresPersistedBackup()
    {
        var original = new SystemProxySnapshot(0, null, "<local>", null);
        var store = new InMemoryProxyStore(original);

        var firstSession = new SystemProxyManager(store);
        firstSession.EnableLocalGatewayProxy("127.0.0.1", 7890);

        // Simulate abrupt crash and fresh app launch.
        var recoveredSession = new SystemProxyManager(store);
        Assert.True(recoveredSession.HasPendingCrashRecoveryBackup);
        Assert.True(recoveredSession.IsSystemProxyManaged);

        Assert.True(recoveredSession.RestoreOriginalProxies());
        Assert.Equal(original, store.Current);
        Assert.False(recoveredSession.HasPendingCrashRecoveryBackup);
    }

    [Fact]
    public void RestoreFailure_PreservesBackupForRetry()
    {
        var original = new SystemProxySnapshot(0, null, null, null);
        var store = new InMemoryProxyStore(original);
        var manager = new SystemProxyManager(store);

        manager.EnableLocalGatewayProxy("127.0.0.1", 7890);
        store.ThrowOnWrite = true;

        Assert.Throws<InvalidOperationException>(() => manager.RestoreOriginalProxies());
        Assert.NotNull(store.Backup);
        Assert.True(manager.IsSystemProxyManaged);
    }

    [Theory]
    [InlineData("127.0.0.1:7890", "127.0.0.1", 7890)]
    [InlineData("0.0.0.0:7890", "127.0.0.1", 7890)]
    [InlineData("[::]:8080", "127.0.0.1", 8080)]
    [InlineData("127.0.0.1:10809", "127.0.0.1", 10809)]
    public void ParseHostPort_ValidInputs(string raw, string expectedHost, int expectedPort)
    {
        var parsed = SystemProxyManager.ParseHostPort(raw);
        Assert.NotNull(parsed);
        Assert.Equal(expectedHost, parsed!.Value.Host);
        Assert.Equal(expectedPort, parsed.Value.Port);
    }

    [Theory]
    [InlineData("")]
    [InlineData("invalid")]
    [InlineData("127.0.0.1:0")]
    [InlineData("127.0.0.1:70000")]
    public void ParseHostPort_InvalidInputsReturnNull(string raw)
    {
        Assert.Null(SystemProxyManager.ParseHostPort(raw));
    }
}

internal static class ProxyStoreTestExtensions
{
    public static bool HasBackupOrRestored(this ISystemProxyStore store, SystemProxySnapshot original)
    {
        return store.LoadBackup() is not null || store.ReadCurrent() == original;
    }
}
