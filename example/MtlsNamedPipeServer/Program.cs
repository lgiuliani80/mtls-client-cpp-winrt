using System.Buffers.Binary;
using System.IO.Pipes;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

const int MaxMessageSize = 1024 * 1024;

if (!TryParseArguments(args, out string pipeName, out string serverThumbprint, out string? clientPin, out bool help))
{
    PrintUsage();
    return 2;
}

if (help)
{
    PrintUsage();
    return 0;
}

try
{
    X509Certificate2 serverCertificate = FindCertificate(serverThumbprint, requirePrivateKey: true);
    Console.WriteLine($"Listening on named pipe: {pipeName}");

    while (true)
    {
        await using NamedPipeServerStream pipe = new(
            pipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous);

        await pipe.WaitForConnectionAsync();
        Console.Error.WriteLine("TLS: pipe connected; starting server authentication");
        await using SslStream ssl = new(pipe, leaveInnerStreamOpen: false);

        try
        {
            var authenticationOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = serverCertificate,
                ClientCertificateRequired = true,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (_, certificate, chain, sslPolicyErrors) =>
                    ValidateClientCertificate(certificate, chain, sslPolicyErrors, clientPin)
            };

            await ssl.AuthenticateAsServerAsync(authenticationOptions);
            Console.Error.WriteLine($"TLS: authenticated using {ssl.SslProtocol}; receiving echo request");
            await EchoAsync(ssl);
            Console.Error.WriteLine("TLS: echo session ended");
        }
        catch (Exception exception) when (exception is AuthenticationException
                                      || exception is IOException
                                      || exception is CryptographicException)
        {
            for (Exception? cause = exception; cause is not null; cause = cause.InnerException)
            {
                int code = cause is System.ComponentModel.Win32Exception native ? native.NativeErrorCode : cause.HResult;
                Console.Error.WriteLine($"TLS session failed: {cause.GetType().Name}: {cause.Message} (0x{code:X8})");
            }
        }
    }
}
catch (Exception exception)
{
    Console.Error.WriteLine(exception.Message);
    return 1;
}

static bool TryParseArguments(string[] args, out string pipeName, out string serverThumbprint,
    out string? clientPin, out bool help)
{
    pipeName = string.Empty;
    serverThumbprint = string.Empty;
    clientPin = null;
    help = false;

    for (int index = 0; index < args.Length; index++)
    {
        string argument = args[index];
        if (argument.Equals("--help", StringComparison.OrdinalIgnoreCase) || argument == "-h")
        {
            help = true;
        }
        else if (argument.Equals("--pipe-name", StringComparison.OrdinalIgnoreCase)
                 || argument.Equals("--pipe", StringComparison.OrdinalIgnoreCase))
        {
            if (++index >= args.Length) return false;
            pipeName = args[index];
        }
        else if (argument.Equals("--server-cert-thumbprint", StringComparison.OrdinalIgnoreCase))
        {
            if (++index >= args.Length) return false;
            serverThumbprint = args[index];
        }
        else if (argument.Equals("--client-cert-thumbprint", StringComparison.OrdinalIgnoreCase))
        {
            if (++index >= args.Length) return false;
            clientPin = args[index];
        }
        else if (!argument.StartsWith('-') && string.IsNullOrEmpty(pipeName))
        {
            pipeName = argument;
        }
        else
        {
            return false;
        }
    }

    if (help) return true;
    if (string.IsNullOrEmpty(pipeName) || string.IsNullOrEmpty(serverThumbprint)) return false;
    return true;
}

static void PrintUsage()
{
    Console.WriteLine("MtlsNamedPipeServer");
    Console.WriteLine("Usage: MtlsNamedPipeServer --pipe-name <name> --server-cert-thumbprint <SHA1_OR_SHA256> [--client-cert-thumbprint <SHA1_OR_SHA256>]");
}

static X509Certificate2 FindCertificate(string thumbprint, bool requirePrivateKey)
{
    string normalized = NormalizeThumbprint(thumbprint);
    foreach (X509Store store in EnumerateStores())
    {
        using (store)
        {
            store.Open(OpenFlags.ReadOnly);
            foreach (X509Certificate2 certificate in store.Certificates)
            {
                if (requirePrivateKey && !certificate.HasPrivateKey)
                    continue;

                string actual = normalized.Length == 40
                    ? certificate.Thumbprint?.Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant() ?? string.Empty
                    : certificate.GetCertHashString(HashAlgorithmName.SHA256).Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant();

                if (normalized.Equals(actual, StringComparison.OrdinalIgnoreCase))
                    return new X509Certificate2(certificate);
            }
        }
    }

    throw new InvalidOperationException($"Certificate with thumbprint {thumbprint} was not found with a private key.");
}

static IEnumerable<X509Store> EnumerateStores()
{
    yield return new X509Store(StoreName.My, StoreLocation.LocalMachine);
    yield return new X509Store(StoreName.My, StoreLocation.CurrentUser);
}

static bool ValidateClientCertificate(X509Certificate? certificate, X509Chain? chain,
    SslPolicyErrors sslPolicyErrors, string? clientPin)
{
    if (certificate is null)
    {
        Console.Error.WriteLine("TLS: client did not provide a certificate");
        return false;
    }

    SslPolicyErrors errors = sslPolicyErrors & ~SslPolicyErrors.RemoteCertificateNameMismatch;
    if (errors != SslPolicyErrors.None)
    {
        Console.Error.WriteLine($"TLS: client certificate rejected: {errors}");
        if (chain is not null)
            foreach (X509ChainStatus status in chain.ChainStatus)
                Console.Error.WriteLine($"TLS: certificate chain: {status.Status}: {status.StatusInformation.Trim()}");
        return false;
    }

    if (clientPin is null)
        return true;

    X509Certificate2 remote = (X509Certificate2)certificate;
    string normalized = NormalizeThumbprint(clientPin);
    string actual = normalized.Length == 40
        ? remote.Thumbprint?.Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant() ?? string.Empty
        : remote.GetCertHashString(HashAlgorithmName.SHA256).Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant();

    if (!normalized.Equals(actual, StringComparison.OrdinalIgnoreCase))
    {
        Console.Error.WriteLine("TLS: client certificate pin mismatch");
        return false;
    }
    return true;
}

static string NormalizeThumbprint(string text)
{
    string normalized = text.Replace(" ", "").Replace(":", "").Replace("-", "").ToUpperInvariant();
    if (normalized.Length != 40 && normalized.Length != 64)
        throw new ArgumentException("Certificate thumbprint must be SHA-1 or SHA-256.", nameof(text));
    if (!normalized.All(character => char.IsAsciiHexDigit(character)))
        throw new ArgumentException("Certificate thumbprint is not hexadecimal.", nameof(text));
    return normalized;
}

static async Task EchoAsync(SslStream ssl)
{
    byte[] header = new byte[4];
    if (!await ReadExactlyAsync(ssl, header.AsMemory()))
        return;

    int size = BinaryPrimitives.ReadInt32BigEndian(header);
    if (size < 0 || size > MaxMessageSize)
        throw new InvalidDataException("Peer message exceeds 1 MiB.");

    byte[] payload = new byte[size];
    if (size != 0 && !await ReadExactlyAsync(ssl, payload.AsMemory()))
        return;

    await ssl.WriteAsync(header);
    await ssl.WriteAsync(payload);
    await ssl.FlushAsync();

    byte[] done = new byte[4];
    if (!await ReadExactlyAsync(ssl, done.AsMemory()))
        return;
    if (!done.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes("DONE")))
        throw new InvalidDataException("Invalid completion acknowledgment.");

    await ssl.WriteAsync(done);
    await ssl.FlushAsync();
}

static async Task<bool> ReadExactlyAsync(Stream stream, Memory<byte> buffer)
{
    int offset = 0;
    while (offset < buffer.Length)
    {
        int read = await stream.ReadAsync(buffer[offset..]);
        if (read == 0)
            return false;
        offset += read;
    }
    return true;
}
