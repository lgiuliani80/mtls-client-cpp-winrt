using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MtlsEndToEndTests;

[TestClass]
public sealed class EndToEndTests
{
    private const string WrongPin = "0000000000000000000000000000000000000000";

    [TestMethod]
    [DataRow(null, StoreLocation.CurrentUser)]
    [DataRow("", StoreLocation.CurrentUser)]
    [DataRow("CurrentUser", StoreLocation.CurrentUser)]
    [DataRow("LocalMachine", StoreLocation.LocalMachine)]
    public void ParseRootStore_SelectsExpectedLocation(string? value, StoreLocation expected)
    {
        Assert.AreEqual(expected, TestCertificates.ParseRootStore(value));
    }

    [TestMethod]
    public void ParseRootStore_RejectsInvalidLocation()
    {
        Assert.ThrowsExactly<InvalidOperationException>(() => TestCertificates.ParseRootStore("invalid"));
    }

    [TestMethod]
    public async Task NamedPipe_MutualTls_EchoAndDone()
    {
        using var certificates = TestCertificates.Create();
        SessionResult result = await ProcessHarness.RunSession(certificates, certificates.Client.Thumbprint,
            certificates.Server.Thumbprint, ["--message", "Hello over mTLS"]);
        AssertSuccess(result, 15);
    }

    [TestMethod]
    public async Task NamedPipe_EmptyPayload_EchoAndDone()
    {
        using var certificates = TestCertificates.Create();
        SessionResult result = await ProcessHarness.RunSession(certificates, null, null, ["--message", ""]);
        AssertSuccess(result, 0);
    }

    [TestMethod]
    public async Task NamedPipe_LargeBinaryPayload_EchoAndDone()
    {
        using var certificates = TestCertificates.Create();
        string path = Path.Combine(Path.GetTempPath(), $"mtls-test-{Guid.NewGuid():N}.bin");
        try
        {
            byte[] data = new byte[128 * 1024 + 17];
            Random.Shared.NextBytes(data);
            await File.WriteAllBytesAsync(path, data);
            SessionResult result = await ProcessHarness.RunSession(certificates,
                certificates.Client.GetCertHashString(HashAlgorithmName.SHA256),
                certificates.Server.GetCertHashString(HashAlgorithmName.SHA256), ["--message-file", path]);
            AssertSuccess(result, data.Length);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [TestMethod]
    public async Task Stdio_MutualTls_EchoAndDone()
    {
        using var certificates = TestCertificates.Create();
        SessionResult result = await ProcessHarness.RunSession(certificates, certificates.Client.Thumbprint,
            certificates.Server.Thumbprint, ["--message", "stdio test"], stdio: true);
        AssertSuccess(result, 10);
    }

    [TestMethod]
    public async Task IncorrectServerPin_IsRejected()
    {
        using var certificates = TestCertificates.Create();
        SessionResult result = await ProcessHarness.RunSession(certificates, certificates.Client.Thumbprint,
            WrongPin, ["--message", "not sent"]);
        Assert.AreNotEqual(0, result.Client.ExitCode, result.Client.Stderr);
        Assert.IsTrue(result.Client.Stderr.Contains("Server certificate thumbprint does not match", StringComparison.Ordinal),
            $"Expected a server pin mismatch.\nClient: {result.Client.Stderr}\nServer: {result.ServerLog}");
    }

    [TestMethod]
    public async Task IncorrectClientPin_IsRejected()
    {
        using var certificates = TestCertificates.Create();
        SessionResult result = await ProcessHarness.RunSession(certificates, WrongPin,
            certificates.Server.Thumbprint, ["--message", "not accepted"],
            expectedServerLog: "client certificate pin mismatch");
        Assert.AreNotEqual(0, result.Client.ExitCode, result.Client.Stderr);
        Assert.IsTrue(result.ServerLog.Contains("client certificate pin mismatch", StringComparison.OrdinalIgnoreCase),
            $"Expected a client pin mismatch.\nClient: {result.Client.Stderr}\nServer: {result.ServerLog}");
    }

    [TestMethod]
    public async Task StalledPeer_ReportsBridgeTimeout()
    {
        using var certificates = TestCertificates.Create();
        ProcessResult result = await ProcessHarness.RunAgainstStalledPipe(certificates);
        Assert.AreNotEqual(0, result.ExitCode, result.Stderr);
        Assert.IsTrue(result.Stderr.Contains("Handle bridge timed out", StringComparison.Ordinal), result.Stderr);
    }

    private static void AssertSuccess(SessionResult result, int bytes)
    {
        string diagnostics = $"Client: {result.Client.Stderr}\nServer: {result.ServerLog}";
        Assert.AreEqual(0, result.Client.ExitCode, diagnostics);
        Assert.IsTrue(result.Client.Stderr.Contains($"Echo verified: {bytes} bytes", StringComparison.Ordinal), diagnostics);
        Assert.IsTrue(result.Client.Stderr.Contains("Session complete", StringComparison.Ordinal), diagnostics);
        Assert.IsTrue(result.ServerLog.Contains("authenticated using", StringComparison.Ordinal), diagnostics);
    }
}
