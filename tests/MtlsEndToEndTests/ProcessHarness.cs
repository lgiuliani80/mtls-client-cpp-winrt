using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;

namespace MtlsEndToEndTests;

internal sealed record ProcessResult(int ExitCode, string Stdout, string Stderr);
internal sealed record SessionResult(ProcessResult Client, string ServerLog);

internal static class ProcessHarness
{
    private static readonly TimeSpan ProcessTimeout = TimeSpan.FromSeconds(150);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WaitNamedPipe(string name, uint timeout);

    private static string Root
    {
        get
        {
            DirectoryInfo? directory = new(AppContext.BaseDirectory);
            while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "CMakeLists.txt")))
                directory = directory.Parent;
            return directory?.FullName ?? throw new InvalidOperationException("Cannot locate the repository root.");
        }
    }

    private static string FindOutput(string variable, params string[] paths)
    {
        string? configured = Environment.GetEnvironmentVariable(variable);
        if (!string.IsNullOrWhiteSpace(configured))
        {
            if (!File.Exists(configured)) throw new FileNotFoundException($"{variable} does not identify a file.", configured);
            return Path.GetFullPath(configured);
        }
        string? result = paths.Select(path => Path.Combine(Root, path))
            .Where(File.Exists).OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
        return result ?? throw new FileNotFoundException($"Build the application first, or set {variable}.");
    }

    private static string ClientPath => FindOutput("MTLS_TEST_CLIENT",
        @"build\Debug\mtls_client.exe", @"build\Release\mtls_client.exe",
        @"Debug\mtls_client.exe", @"Release\mtls_client.exe");

    private static string ServerPath => FindOutput("MTLS_TEST_SERVER",
        @"example\MtlsNamedPipeServer\bin\Debug\net10.0\MtlsNamedPipeServer.dll",
        @"example\MtlsNamedPipeServer\bin\Release\net10.0\MtlsNamedPipeServer.dll",
        @"example\MtlsNamedPipeServer\bin\ARM64\Debug\net10.0\MtlsNamedPipeServer.dll",
        @"example\MtlsNamedPipeServer\bin\ARM64\Release\net10.0\MtlsNamedPipeServer.dll",
        @"example\MtlsNamedPipeServer\bin\x64\Debug\net10.0\MtlsNamedPipeServer.dll",
        @"example\MtlsNamedPipeServer\bin\x64\Release\net10.0\MtlsNamedPipeServer.dll");

    private static Process Start(string executable, IEnumerable<string> arguments, bool stdin = false)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdin,
            CreateNoWindow = true
        };
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        return Process.Start(start) ?? throw new InvalidOperationException($"Could not start {executable}.");
    }

    private static async Task WaitForExit(Process process)
    {
        try
        {
            await process.WaitForExitAsync().WaitAsync(ProcessTimeout);
        }
        catch (TimeoutException)
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            throw new TimeoutException($"Process {process.StartInfo.FileName} did not exit within {ProcessTimeout}.");
        }
    }

    private static async Task WaitForPipe(string name, Process server)
    {
        string path = $@"\\.\pipe\{name}";
        var timer = Stopwatch.StartNew();
        while (timer.Elapsed < TimeSpan.FromSeconds(15))
        {
            if (server.HasExited) throw new InvalidOperationException($"Server exited before opening pipe, code {server.ExitCode}.");
            if (WaitNamedPipe(path, 100)) return;
            await Task.Delay(50);
        }
        throw new TimeoutException("Server did not make its named pipe available.");
    }

    private static string[] ClientArguments(TestCertificates certificates, string? serverPin, string? transport, string[] messageArguments, int timeout)
    {
        var arguments = new List<string> { "--cert-thumbprint", certificates.Client.Thumbprint };
        if (serverPin is not null) arguments.AddRange(["--server-cert-thumbprint", serverPin]);
        if (transport is not null) arguments.AddRange(["--transport", transport]);
        arguments.AddRange(["--timeout-ms", timeout.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
        arguments.AddRange(messageArguments);
        return [.. arguments];
    }

    public static async Task<SessionResult> RunSession(TestCertificates certificates, string? clientPin, string? serverPin,
        string[] messageArguments, bool stdio = false, string? expectedServerLog = null)
    {
        string pipeName = "mtls-test-" + Guid.NewGuid().ToString("N");
        var serverArguments = new List<string> { ServerPath, "--pipe-name", pipeName, "--server-cert-thumbprint", certificates.Server.Thumbprint };
        if (clientPin is not null) serverArguments.AddRange(["--client-cert-thumbprint", clientPin]);
        using Process server = Start("dotnet", serverArguments);
        Task<string> serverOut = server.StandardOutput.ReadToEndAsync();
        var expectedLogSeen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<string> serverErr = ReadServerErrors();
        ProcessResult? result = null;
        try
        {
            await WaitForPipe(pipeName, server);
            string pipePath = $@"\\.\pipe\{pipeName}";
            result = stdio
                ? await RunStdioClient(certificates, pipeName, serverPin, messageArguments)
                : await RunClient(ClientArguments(certificates, serverPin, pipePath, messageArguments, 120000));
            if (expectedServerLog is not null)
                await Task.WhenAny(expectedLogSeen.Task, server.WaitForExitAsync(), Task.Delay(TimeSpan.FromSeconds(5)));
        }
        finally
        {
            if (!server.HasExited) server.Kill(entireProcessTree: true);
            await server.WaitForExitAsync().WaitAsync(ProcessTimeout);
        }
        return new SessionResult(result, await serverOut + await serverErr);

        async Task<string> ReadServerErrors()
        {
            var log = new StringBuilder();
            while (await server.StandardError.ReadLineAsync() is { } line)
            {
                log.AppendLine(line);
                if (expectedServerLog is not null && line.Contains(expectedServerLog, StringComparison.OrdinalIgnoreCase))
                    expectedLogSeen.TrySetResult();
            }
            return log.ToString();
        }
    }

    private static async Task<ProcessResult> RunClient(string[] arguments)
    {
        using Process client = Start(ClientPath, arguments);
        Task<string> stdout = client.StandardOutput.ReadToEndAsync();
        Task<string> stderr = client.StandardError.ReadToEndAsync();
        await WaitForExit(client);
        return new(client.ExitCode, await stdout, await stderr);
    }

    private static async Task<ProcessResult> RunStdioClient(TestCertificates certificates, string pipeName, string? serverPin, string[] messageArguments)
    {
        await using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(15000);
        using Process client = Start(ClientPath, ClientArguments(certificates, serverPin, null, messageArguments, 120000), stdin: true);
        Task<string> stderr = client.StandardError.ReadToEndAsync();
        using var cancellation = new CancellationTokenSource();
        Task send = client.StandardOutput.BaseStream.CopyToAsync(pipe, cancellation.Token);
        Task receive = CopyToStdin();
        try
        {
            await WaitForExit(client);
            await Task.WhenAll(send, receive).WaitAsync(ProcessTimeout);
            return new(client.ExitCode, "", await stderr);
        }
        finally
        {
            cancellation.Cancel();
            if (!client.HasExited)
            {
                client.Kill(entireProcessTree: true);
                await client.WaitForExitAsync();
            }
        }

        async Task CopyToStdin()
        {
            try { await pipe.CopyToAsync(client.StandardInput.BaseStream, cancellation.Token); }
            finally { client.StandardInput.Close(); }
        }
    }

    public static async Task<ProcessResult> RunAgainstStalledPipe(TestCertificates certificates)
    {
        string name = "mtls-stall-" + Guid.NewGuid().ToString("N");
        await using var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using Process client = Start(ClientPath, ClientArguments(certificates, certificates.Server.Thumbprint,
            $@"\\.\pipe\{name}", ["--message", "timeout"], 1000));
        Task<string> stdout = client.StandardOutput.ReadToEndAsync();
        Task<string> stderr = client.StandardError.ReadToEndAsync();
        try
        {
            await pipe.WaitForConnectionAsync().WaitAsync(TimeSpan.FromSeconds(15));
            await WaitForExit(client);
            return new(client.ExitCode, await stdout, await stderr);
        }
        finally
        {
            if (!client.HasExited)
            {
                client.Kill(entireProcessTree: true);
                await client.WaitForExitAsync();
            }
        }
    }
}
