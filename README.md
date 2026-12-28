# WinRT C++ mTLS library

This project contains:

- `mtls_transport.dll`, a C++/WinRT library with `mtls::TlsClient` and
  `mtls::HandleBridge`;
- `mtls_client.exe`, a client that sends an example echo request over TLS;
- `MtlsNamedPipeServer`, a C# 10 example server using TLS over a named pipe.

`HandleBridge` connects the WinRT TCP client to Windows handles by forwarding
bytes through a loopback socket. It supports a single duplex handle such as a
named pipe or serial port, or separate input and output handles. Existing
constructors use synchronous I/O; pass `mtls::HandleIoMode::Overlapped` for
handles opened with `FILE_FLAG_OVERLAPPED`. Use overlapped mode for concurrent
reads and writes on a duplex named pipe. The bridge duplicates the handles and
does not take ownership of the originals.

## Requirements and build

Use Windows 10 1809 or later, the Windows SDK with C++/WinRT, MSVC with C++20,
CMake 3.20 or later, and the .NET 10 SDK or later. No external packages are
required. From the directory containing `CMakeLists.txt`, run:

```powershell
cmake -S . -B build
cmake --build build --config Debug
```

With the Visual Studio generator, CMake includes the .NET server project in the
generated solution. Other generators build it through the
`MtlsNamedPipeServer` target. The following example assumes a multi-configuration
Visual Studio build, where the client is `build\Debug\mtls_client.exe`.

## Limits

WinRT can not access LocalMachine\My certificate store, so the client must use a 
certificate from CurrentUser\My or a PFX.

## Certificates and validation

Both sides need certificates with accessible private keys and chains trusted by
the receiving side's Windows certificate stores. The server selects its
certificate by thumbprint from the Local Machine or Current User Personal
(`My`) store. The client selects its certificate by thumbprint from the Personal
store visible to WinRT, or from a PFX using `--cert-pfx` and optionally
`--cert-password`. A certificate present only in the Local Machine store may
not be visible to WinRT; use a certificate with an accessible private key in
the Current User Personal store or a suitable PFX. The PFX may be imported into
the application certificate store by WinRT.

The client validates the server certificate using WinRT and ignores the server
name mismatch. The server requires a client certificate and builds its chain
using the Windows trust store without checking its name. The example server
disables certificate revocation checks. Neither example verifies the peer's
name, so use them only where this behavior is appropriate.

Optional certificate pins compare the peer certificate's SHA-1 or SHA-256
thumbprint in addition to normal chain validation; a pin does not replace
trust. Thumbprints may contain spaces, colons, or hyphens.

For troubleshooting, both examples log connection and authentication stages to
standard error. The server reports certificate-chain and nested TLS errors.
A certificate appearing to have a private key does not guarantee that the
process can open its key container; check the key association and permissions
if authentication reports missing or unrecognized credentials. A self-signed
peer certificate must also be explicitly trusted by the receiving process;
install trusted roots only after independently verifying them. Pinning alone
does not make an untrusted certificate trusted.

## Named-pipe server and client

Replace `SERVER_THUMBPRINT` and `CLIENT_THUMBPRINT` below with the actual
certificate thumbprints. Run the server first from one PowerShell window:

```powershell
dotnet run --project .\example\MtlsNamedPipeServer\MtlsNamedPipeServer.csproj `
    --configuration Debug -- `
    --pipe-name mtls-example `
    --server-cert-thumbprint SERVER_THUMBPRINT `
    --client-cert-thumbprint CLIENT_THUMBPRINT
```

In another PowerShell window in the same directory, run the client:

```powershell
.\build\Debug\mtls_client.exe `
    --transport '\\.\pipe\mtls-example' `
    --cert-thumbprint CLIENT_THUMBPRINT `
    --server-cert-thumbprint SERVER_THUMBPRINT `
    --message 'Hello over mTLS'
```

The server's `--client-cert-thumbprint` and the client's
`--server-cert-thumbprint` are optional pins. The pipe name supplied to the
server is just `mtls-example`; the client uses the full Windows pipe path. The
server continues listening for new connections until stopped with Ctrl+C.

The request and echo response each consist of a four-byte big-endian payload
length followed by the payload. After checking the echo, the client sends `DONE`;
the server replies with `DONE` and closes the session.

The client also supports `--message-file` for payloads up to 1 MiB and
`--timeout-ms` for the bridge watchdog. If no transport path is supplied, the
client uses stdin and stdout.

## End-to-end tests

The `MtlsEndToEndTests` project uses MSTest and targets .NET 10. Build the
client, server, and test project first:

```powershell
cmake --build build --config Debug --target mtls_tests_build
dotnet test .\tests\MtlsEndToEndTests\MtlsEndToEndTests.csproj --configuration Debug
```

The tests are also available in Visual Studio Test Explorer. They run the real
client and server over uniquely named pipes, and check mTLS, SHA-1 and SHA-256
pins, unpinned connections, echo framing, `DONE`, stdin/stdout, and timeout
behavior. They use the most recently built Debug or Release client and server
outputs under the repository; set the environment variables `MTLS_TEST_CLIENT`
and `MTLS_TEST_SERVER` to absolute paths to select specific binaries. The
latter is the server DLL, not its launcher. The bridge timeout for normal
sessions is 120 seconds because certificate authentication can be slow.

Each test creates a short-lived CA and client and server certificates. The
client and server certificate subjects use
`CN=MTLSTestCPPWinRT_Client_YYYYMMDDHHmm` and
`CN=MTLSTestCPPWinRT_Server_YYYYMMDDHHmm`; the supporting CA uses
`CN=MTLSTestCPPWinRT_CA_YYYYMMDDHHmm`. The private-key certificates are
installed in `CurrentUser\My`, and the CA's public certificate is temporarily
trusted in `CurrentUser\Root`. This changes trust for the current Windows user
while tests are running. No LocalMachine store is changed.

Normal cleanup runs even when a test fails: it removes and verifies the exact
test certificates and deletes their private keys. A forcibly terminated test
host cannot run cleanup. Each test keeps a temporary
`%TEMP%\mtls-e2e-certificates-<id>.txt` cleanup journal with store names and
thumbprints until cleanup succeeds. After an interrupted run, inspect only the
specific journal for that run and remove its listed thumbprints from the
indicated `CurrentUser` stores; use `certutil -user -delstore Root <thumbprint>`
for Root and `Remove-Item -LiteralPath 'Cert:\CurrentUser\My\<thumbprint>'
-DeleteKey` for My. Do not remove certificates by subject alone. Delete the
journal only after verifying that all its listed certificates are absent.

## Library usage

Set the client certificate and, optionally, the server certificate pin before
connecting:

```cpp
#include <mtls/tls_client.h>

mtls::TlsClient client;
client.SetClientCertificate(L"CLIENT_THUMBPRINT");
client.SetServerCertificatePin(L"SERVER_THUMBPRINT");
client.Connect(L"server", L"443");
```

`TlsClient` exposes `Send` and `Receive` for application data. Include
`<mtls/handle_bridge.h>` separately to use the bridge, or `<mtls/mtls.h>` for
both classes.
