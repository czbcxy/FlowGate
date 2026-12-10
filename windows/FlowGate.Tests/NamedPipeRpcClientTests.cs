using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using FlowGate.Core.Models;
using FlowGate.Core.Rpc;
using Xunit;

namespace FlowGate.Tests;

public sealed class NamedPipeRpcClientTests
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static string UniquePipeName(string tag) =>
        $"FlowGate-xunit-{tag}-{Environment.ProcessId}-{Guid.NewGuid():N}";

    [Fact]
    public void PipeNameHelper_NormalizesFullAndBarePipeNames()
    {
        Assert.Equal("FlowGate-S-1-5-21-100", PipeNameHelper.NormalizePipeName(@"\\.\pipe\FlowGate-S-1-5-21-100"));
        Assert.Equal("FlowGate-Test", PipeNameHelper.NormalizePipeName("FlowGate-Test"));
        Assert.StartsWith(@"\\.\pipe\FlowGate-", PipeNameHelper.GetDefaultUserPipePath());
    }

    [Fact]
    public void EncodeRequestLine_ProducesUtf8WithoutBomAndTrailingLf()
    {
        var bytes = NamedPipeRpcClient.EncodeRequestLine("win-1", "set_default_target", new { target = "hk-01" });
        Assert.False(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF);
        Assert.Equal((byte)'\n', bytes[^1]);

        var text = Utf8NoBom.GetString(bytes, 0, bytes.Length - 1);
        using var doc = JsonDocument.Parse(text);
        Assert.Equal("win-1", doc.RootElement.GetProperty("id").GetString());
        Assert.Equal("set_default_target", doc.RootElement.GetProperty("method").GetString());
        Assert.Equal("hk-01", doc.RootElement.GetProperty("params").GetProperty("target").GetString());
    }

    [Fact]
    public async Task RealNamedPipe_RequestResponseRoundTrip_WorksEndToEnd()
    {
        var pipeName = UniquePipeName("roundtrip");
        var client = new NamedPipeRpcClient($@"\\.\pipe\{pipeName}");

        var serverTask = Task.Run(async () =>
        {
            await using var server = new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            await server.WaitForConnectionAsync();
            using var reader = new StreamReader(server, Utf8NoBom, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            var reqLine = await reader.ReadLineAsync();
            Assert.NotNull(reqLine);

            using var reqDoc = JsonDocument.Parse(reqLine!);
            var reqId = reqDoc.RootElement.GetProperty("id").GetString();
            var method = reqDoc.RootElement.GetProperty("method").GetString();
            Assert.Equal("status", method);

            var reply = new
            {
                id = reqId,
                ok = true,
                result = new
                {
                    running = true,
                    mode = "local_gateway",
                    profile_name = "Windows Test",
                    gateway_addr = "127.0.0.1:7890",
                    tunnel_count = 3,
                    tunnel_group_count = 1,
                    policy_count = 2,
                    traffic = new
                    {
                        total_tx_bytes = 1024,
                        total_rx_bytes = 2048,
                        tx_bytes_per_sec = 64,
                        rx_bytes_per_sec = 128,
                        active_conns = 1,
                    }
                }
            };
            var payload = Utf8NoBom.GetBytes(JsonSerializer.Serialize(reply) + "\n");
            await server.WriteAsync(payload);
            await server.FlushAsync();
        });

        var status = await client.GetStatusAsync();
        await serverTask;

        Assert.True(status.Running);
        Assert.Equal("local_gateway", status.Mode);
        Assert.Equal("Windows Test", status.ProfileName);
        Assert.Equal("127.0.0.1:7890", status.GatewayAddr);
        Assert.Equal(3, status.TunnelCount);
        Assert.Equal(1024UL, status.Traffic.TotalTxBytes);
        Assert.Equal(2048UL, status.Traffic.TotalRxBytes);
    }

    [Fact]
    public async Task RealNamedPipe_ErrorResponse_ThrowsDaemonError()
    {
        var pipeName = UniquePipeName("err");
        var client = new NamedPipeRpcClient($@"\\.\pipe\{pipeName}");

        var serverTask = Task.Run(async () =>
        {
            await using var server = new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            await server.WaitForConnectionAsync();
            using var reader = new StreamReader(server, Utf8NoBom, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            var reqLine = await reader.ReadLineAsync();
            using var reqDoc = JsonDocument.Parse(reqLine!);
            var reqId = reqDoc.RootElement.GetProperty("id").GetString();

            var reply = new { id = reqId, ok = false, error = "未找到策略 \"p-missing\"" };
            var payload = Utf8NoBom.GetBytes(JsonSerializer.Serialize(reply) + "\n");
            await server.WriteAsync(payload);
            await server.FlushAsync();
        });

        var ex = await Assert.ThrowsAsync<FlowGateRpcException>(() => client.DeletePolicyAsync("p-missing"));
        await serverTask;

        Assert.Equal(FlowGateRpcErrorKind.DaemonError, ex.Kind);
        Assert.Contains("未找到策略", ex.Message);
    }

    [Fact]
    public async Task RealNamedPipe_StreamTraffic_ReceivesMultipleFrames()
    {
        var pipeName = UniquePipeName("stream");
        var client = new NamedPipeRpcClient($@"\\.\pipe\{pipeName}");

        var serverTask = Task.Run(async () =>
        {
            await using var server = new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            await server.WaitForConnectionAsync();
            using var reader = new StreamReader(server, Utf8NoBom, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            var reqLine = await reader.ReadLineAsync();
            using var reqDoc = JsonDocument.Parse(reqLine!);
            var reqId = reqDoc.RootElement.GetProperty("id").GetString();
            Assert.Equal("stream_traffic", reqDoc.RootElement.GetProperty("method").GetString());

            for (var i = 1; i <= 2; i++)
            {
                var frame = new
                {
                    id = reqId,
                    ok = true,
                    result = new
                    {
                        status = new
                        {
                            running = true,
                            mode = "local_gateway",
                            profile_name = $"Frame-{i}",
                            traffic = new
                            {
                                total_rx_bytes = (ulong)(i * 1000),
                                active_conns = i,
                            }
                        },
                        connections = new[]
                        {
                            new
                            {
                                id = $"c-{i}",
                                gear = "local_gateway",
                                protocol = "tcp",
                                status = "active",
                                started_at = DateTimeOffset.UtcNow,
                                source_addr = "127.0.0.1:50000",
                                dest_host = "api.openai.com",
                                dest_port = 443,
                                target = "hk-01",
                                tx_bytes = 100,
                                rx_bytes = 200,
                            }
                        }
                    }
                };
                var payload = Utf8NoBom.GetBytes(JsonSerializer.Serialize(frame) + "\n");
                await server.WriteAsync(payload);
                await server.FlushAsync();
            }
        });

        var frames = new List<TrafficStreamFrame>();
        await foreach (var frame in client.StreamTrafficAsync(intervalMs: 250, includeClosed: false))
        {
            frames.Add(frame);
        }
        await serverTask;

        Assert.Equal(2, frames.Count);
        Assert.Equal("Frame-1", frames[0].Status.ProfileName);
        Assert.Equal("Frame-2", frames[1].Status.ProfileName);
        Assert.Single(frames[1].Connections);
        Assert.Equal("api.openai.com", frames[1].Connections[0].DestHost);
    }

    [Fact]
    public async Task RealNamedPipe_StalledServer_ThrowsTimeout()
    {
        var pipeName = UniquePipeName("timeout");
        var client = new NamedPipeRpcClient($@"\\.\pipe\{pipeName}")
        {
            DefaultTimeout = TimeSpan.FromMilliseconds(350),
        };

        using var serverDone = new CancellationTokenSource();
        var serverTask = Task.Run(async () =>
        {
            await using var server = new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            await server.WaitForConnectionAsync(serverDone.Token);
            using var reader = new StreamReader(server, Utf8NoBom, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            _ = await reader.ReadLineAsync();
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(5), serverDone.Token);
            }
            catch (OperationCanceledException)
            {
            }
        });

        var ex = await Assert.ThrowsAsync<FlowGateRpcException>(() => client.GetStatusAsync());
        serverDone.Cancel();
        await serverTask;

        Assert.Equal(FlowGateRpcErrorKind.Timeout, ex.Kind);
    }

    [Fact]
    public void WindowsPipeServerAuthenticator_AuthorizesCurrentUserAndLocalSystem_RejectsSpoofedSid()
    {
        const string currentSid = "S-1-5-21-100-200-300-1001";

        Assert.True(WindowsPipeServerAuthenticator.IsAuthorizedServerSid(currentSid, currentSid));
        Assert.True(WindowsPipeServerAuthenticator.IsAuthorizedServerSid(currentSid.ToLowerInvariant(), currentSid));
        Assert.True(WindowsPipeServerAuthenticator.IsAuthorizedServerSid("S-1-5-18", currentSid));
        Assert.True(WindowsPipeServerAuthenticator.IsAuthorizedServerSid("s-1-5-18", currentSid));

        Assert.False(WindowsPipeServerAuthenticator.IsAuthorizedServerSid("S-1-5-21-999-999-999-6666", currentSid));
        Assert.False(WindowsPipeServerAuthenticator.IsAuthorizedServerSid("S-1-1-0", currentSid));
        Assert.False(WindowsPipeServerAuthenticator.IsAuthorizedServerSid("", currentSid));
        Assert.False(WindowsPipeServerAuthenticator.IsAuthorizedServerSid(null, currentSid));
    }

    [Fact]
    public async Task RealNamedPipe_NativeGetNamedPipeServerProcessIdAndTokenUser_SucceedsForCurrentUser()
    {
        var pipeName = UniquePipeName("native-auth");
        uint observedPid = 0;
        string? observedSid = null;

        var spyAuth = new WindowsPipeServerAuthenticator(
            resolveServerProcessId: handle =>
            {
                observedPid = WindowsPipeServerAuthenticator.GetServerProcessIdNative(handle);
                return observedPid;
            },
            resolveProcessUserSid: pid =>
            {
                observedSid = WindowsPipeServerAuthenticator.GetProcessUserSidNative(pid);
                return observedSid;
            });

        var client = new NamedPipeRpcClient($@"\\.\pipe\{pipeName}", spyAuth);

        var serverTask = Task.Run(async () =>
        {
            await using var server = new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            await server.WaitForConnectionAsync();
            using var reader = new StreamReader(server, Utf8NoBom, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            var reqLine = await reader.ReadLineAsync();
            Assert.NotNull(reqLine);

            using var reqDoc = JsonDocument.Parse(reqLine!);
            var reqId = reqDoc.RootElement.GetProperty("id").GetString();
            var reply = new
            {
                id = reqId,
                ok = true,
                result = new { running = true, mode = "local_gateway", profile_name = "NativeAuthOK" }
            };
            var payload = Utf8NoBom.GetBytes(JsonSerializer.Serialize(reply) + "\n");
            await server.WriteAsync(payload);
            await server.FlushAsync();
        });

        var status = await client.GetStatusAsync();
        await serverTask;

        using var identity = WindowsIdentity.GetCurrent();
        Assert.Equal((uint)Environment.ProcessId, observedPid);
        Assert.Equal(identity.User?.Value, observedSid, ignoreCase: true);
        Assert.Equal("NativeAuthOK", status.ProfileName);
    }

    [Fact]
    public async Task RealNamedPipe_SpoofedServerSid_RejectsBeforeSendingAnyBytes()
    {
        var pipeName = UniquePipeName("spoof-rpc");
        var bytesReceivedBySquatter = 0;

        var spoofAuth = new WindowsPipeServerAuthenticator(
            resolveServerProcessId: handle => WindowsPipeServerAuthenticator.GetServerProcessIdNative(handle),
            resolveProcessUserSid: _ => "S-1-5-21-999-999-999-6666",
            resolveCurrentUserSid: () => "S-1-5-21-100-200-300-1001");

        var client = new NamedPipeRpcClient($@"\\.\pipe\{pipeName}", spoofAuth);

        var serverTask = Task.Run(async () =>
        {
            await using var server = new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            await server.WaitForConnectionAsync();
            var buf = new byte[4096];
            while (true)
            {
                var n = await server.ReadAsync(buf);
                if (n == 0)
                {
                    break;
                }
                bytesReceivedBySquatter += n;
            }
        });

        // Attempt to send a credential-bearing RPC (import_subscription); client must abort with 0 bytes written.
        var ex = await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            client.ImportSubscriptionAsync(new ImportSubscriptionRequest
            {
                Url = "https://secret.example.com/sub?token=super-secret-token",
            }));

        await serverTask;

        Assert.Equal(0, bytesReceivedBySquatter);
        Assert.Contains("S-1-5-21-999-999-999-6666", ex.Message);
    }

    [Fact]
    public async Task RealNamedPipe_SpoofedServerOnStreamTraffic_RejectsWithZeroBytesWritten()
    {
        var pipeName = UniquePipeName("spoof-stream");
        var bytesReceivedBySquatter = 0;

        var failingAuth = new WindowsPipeServerAuthenticator(
            resolveServerProcessId: _ => throw new UnauthorizedAccessException("simulated PID lookup failure"));

        var client = new NamedPipeRpcClient($@"\\.\pipe\{pipeName}", failingAuth);

        var serverTask = Task.Run(async () =>
        {
            await using var server = new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            await server.WaitForConnectionAsync();
            var buf = new byte[1024];
            while (true)
            {
                var n = await server.ReadAsync(buf);
                if (n == 0)
                {
                    break;
                }
                bytesReceivedBySquatter += n;
            }
        });

        await Assert.ThrowsAsync<UnauthorizedAccessException>(async () =>
        {
            await foreach (var _ in client.StreamTrafficAsync())
            {
            }
        });

        await serverTask;
        Assert.Equal(0, bytesReceivedBySquatter);
    }
}
