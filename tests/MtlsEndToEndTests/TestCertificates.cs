using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MtlsEndToEndTests;

internal sealed class TestCertificates : IDisposable
{
    private readonly List<X509Certificate2> certificates = [];
    private readonly List<(StoreLocation Location, StoreName Store, string Thumbprint)> installed = [];
    private readonly string journalPath = Path.Combine(Path.GetTempPath(), $"mtls-e2e-certificates-{Guid.NewGuid():N}.txt");

    public X509Certificate2 Server => certificates[0];
    public X509Certificate2 Client => certificates[1];

    public static TestCertificates Create()
    {
        var fixture = new TestCertificates();
        try
        {
            using (new FileStream(fixture.journalPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read)) { }
            Console.WriteLine($"Test certificate cleanup journal: {fixture.journalPath}");
            string timestamp = DateTime.Now.ToString("yyyyMMddHHmm", System.Globalization.CultureInfo.InvariantCulture);
            using RSA caKey = RSA.Create(2048);
            var caRequest = new CertificateRequest($"CN=MTLSTestCPPWinRT_CA_{timestamp}", caKey,
                HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
            using X509Certificate2 ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(2));
            using X509Certificate2 publicCa = X509CertificateLoader.LoadCertificate(ca.RawData);
            fixture.Install(ParseRootStore(Environment.GetEnvironmentVariable("MTLS_TEST_ROOT_STORE")), StoreName.Root, publicCa);
            fixture.CreateAndInstall($"MTLSTestCPPWinRT_Server_{timestamp}", "1.3.6.1.5.5.7.3.1", ca);
            fixture.CreateAndInstall($"MTLSTestCPPWinRT_Client_{timestamp}", "1.3.6.1.5.5.7.3.2", ca);
            return fixture;
        }
        catch
        {
            fixture.Dispose();
            throw;
        }
    }

    internal static StoreLocation ParseRootStore(string? value) => value switch
    {
        null or "" or "CurrentUser" => StoreLocation.CurrentUser,
        "LocalMachine" => StoreLocation.LocalMachine,
        _ => throw new InvalidOperationException("MTLS_TEST_ROOT_STORE must be CurrentUser or LocalMachine.")
    };

    private void CreateAndInstall(string subject, string usage, X509Certificate2 issuer)
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={subject}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(usage) }, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using X509Certificate2 issued = request.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(16));
        using X509Certificate2 generated = issued.CopyWithPrivateKey(rsa);
        byte[] pfx = generated.Export(X509ContentType.Pkcs12, "");
        X509Certificate2 certificate;
        try
        {
            certificate = X509CertificateLoader.LoadPkcs12(pfx, "", X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
        }
        certificates.Add(certificate);
        Install(StoreLocation.CurrentUser, StoreName.My, certificate);
    }

    private void Install(StoreLocation location, StoreName name, X509Certificate2 certificate)
    {
        using var store = new X509Store(name, location);
        store.Open(OpenFlags.ReadWrite);
        if (store.Certificates.Find(X509FindType.FindByThumbprint, certificate.Thumbprint, false).Count != 0)
            throw new InvalidOperationException($"A certificate with thumbprint {certificate.Thumbprint} already exists in {name}.");
        File.AppendAllText(journalPath, $"{location}\\{name}|{certificate.Thumbprint}|{certificate.Subject}{Environment.NewLine}");
        installed.Add((location, name, certificate.Thumbprint));
        store.Add(certificate);
    }

    public void Dispose()
    {
        var errors = new List<Exception>();
        foreach (var (location, name, thumbprint) in installed.AsEnumerable().Reverse())
        {
            try
            {
                using var store = new X509Store(name, location);
                store.Open(OpenFlags.ReadWrite);
                foreach (X509Certificate2 certificate in store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false))
                {
                    using (certificate) store.Remove(certificate);
                }
                if (store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false).Count != 0)
                    throw new InvalidOperationException($"Certificate {thumbprint} remains in {location}\\{name}.");
            }
            catch (Exception exception)
            {
                errors.Add(new InvalidOperationException($"Could not remove {thumbprint} from {location}\\{name}.", exception));
            }
        }
        installed.Clear();
        foreach (X509Certificate2 certificate in certificates)
        {
            try
            {
                using RSA? key = certificate.GetRSAPrivateKey();
                if (key is RSACng cng && cng.Key.KeyName is not null) cng.Key.Delete();
            }
            catch (Exception exception)
            {
                errors.Add(new InvalidOperationException($"Could not delete the test private key for {certificate.Thumbprint}.", exception));
            }
            finally
            {
                certificate.Dispose();
            }
        }
        certificates.Clear();
        if (errors.Count == 0)
        {
            try { File.Delete(journalPath); }
            catch (Exception exception) { errors.Add(new IOException($"Could not remove cleanup journal {journalPath}.", exception)); }
        }
        if (errors.Count != 0) throw new AggregateException("Test certificate cleanup failed.", errors);
    }
}
