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
CMake 3.20 or later, and the .NET 10 SDK or later. The test project requires
MSTest packages from your configured NuGet sources. With Visual Studio generators,
CMake restores both .NET projects during configuration and reconfigures when their
project files change. Other generators use `dotnet build`, which restores
implicitly. From the directory containing `CMakeLists.txt`, run:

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

The manually triggered GitHub Actions workflow builds the x64 Release
configuration, uploads the client, library, and server artifacts, and runs
the end-to-end tests with the test results uploaded separately.

Each test creates a short-lived CA and client and server certificates. The
client and server certificate subjects use
`CN=MTLSTestCPPWinRT_Client_YYYYMMDDHHmm` and
`CN=MTLSTestCPPWinRT_Server_YYYYMMDDHHmm`; the supporting CA uses
`CN=MTLSTestCPPWinRT_CA_YYYYMMDDHHmm`. The private-key certificates are
installed in `CurrentUser\My`, and by default the CA's public certificate is temporarily
trusted in `CurrentUser\Root`. This changes trust for the current Windows user
while tests are running. No LocalMachine store is changed.

For unattended runs, set `MTLS_TEST_ROOT_STORE=LocalMachine` to install the CA
in `LocalMachine\Root` instead, avoiding an interactive trust prompt. This
requires administrator privileges and changes machine-wide trust temporarily.
The GitHub Actions workflow uses this option on its hosted runner. The client
and server private-key certificates remain in `CurrentUser\My`.

Normal cleanup runs even when a test fails: it removes and verifies the exact
test certificates and deletes their private keys. A forcibly terminated test
host cannot run cleanup. Each test keeps a temporary
`%TEMP%\mtls-e2e-certificates-<id>.txt` cleanup journal with store names and
thumbprints until cleanup succeeds. After an interrupted run, inspect only the
specific journal for that run and remove its listed thumbprints from the
indicated stores; use `certutil -user -delstore Root <thumbprint>` for
`CurrentUser\Root`, `certutil -delstore Root <thumbprint>` for
`LocalMachine\Root` (as administrator), and
`Remove-Item -LiteralPath 'Cert:\CurrentUser\My\<thumbprint>' -DeleteKey`
for My. Do not remove certificates by subject alone. Delete the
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

### Using the socket bridge

`HandleBridge` adapts an existing Windows transport handle to the TCP interface
required by `TlsClient`. It listens on an automatically assigned port on
`127.0.0.1`, accepts one connection, and forwards bytes in both directions:

```text
TlsClient <-- TLS over loopback TCP --> HandleBridge <-- TLS bytes over HANDLE --> TLS server
```

The bridge does not terminate TLS or add message framing. The remote endpoint
must perform TLS over the underlying transport, as the named-pipe server does.
Create a new bridge for each connection; `Port()` returns the local port to
pass to `TlsClient::Connect`, not the remote server's port.

For a duplex named pipe, open the handle with `GENERIC_READ | GENERIC_WRITE`
and `FILE_FLAG_OVERLAPPED`, then pass it to the following function:

```cpp
#include <mtls/handle_bridge.h>
#include <mtls/tls_client.h>

#include <array>
#include <cstdint>
#include <exception>
#include <span>
#include <stdexcept>
#include <string>

void UseBridge(HANDLE transport)
{
    mtls::HandleBridge bridge(transport, 120000, mtls::HandleIoMode::Overlapped);
    try {
        {
            mtls::TlsClient client;
            client.SetClientCertificate(L"CLIENT_THUMBPRINT");
            client.SetServerCertificatePin(L"SERVER_THUMBPRINT");
            client.Connect(L"127.0.0.1", std::to_wstring(bridge.Port()));

            auto receiveFour = [&client] {
                std::array<std::uint8_t, 4> bytes{};
                std::size_t offset = 0;
                while (offset < bytes.size()) {
                    const auto count = client.Receive(std::span(bytes).subspan(offset));
                    if (!count) throw std::runtime_error("Unexpected TLS EOF");
                    offset += count;
                }
                return bytes;
            };

            // An empty echo request: four-byte big-endian length, then no payload.
            const std::array<std::uint8_t, 4> request{};
            client.Send(request);
            if (receiveFour() != request) throw std::runtime_error("Invalid echo");
            const std::array<std::uint8_t, 4> done{'D', 'O', 'N', 'E'};
            client.Send(done);
            if (receiveFour() != done) throw std::runtime_error("Invalid acknowledgment");
            std::array<std::uint8_t, 1> trailing{};
            if (client.Receive(trailing)) throw std::runtime_error("Unexpected trailing data");
        }
        bridge.Stop();
        bridge.RethrowError();
    } catch (...) {
        const auto error = std::current_exception();
        bridge.Stop();
        bridge.RethrowError();
        std::rethrow_exception(error);
    }
}
```

This function completes an empty-message exchange with the example server;
`example\main.cpp` also demonstrates sending arbitrary payloads.
The bridge duplicates the supplied handles: the caller remains responsible for
closing the originals. Destroy the TLS client before stopping the bridge.
`Stop()` cancels pending forwarding operations and joins its worker threads;
`RethrowError()` reports forwarding errors or a bridge timeout, since these
occur on background threads. Destruction also stops the bridge, but does not
report those errors.

For separate synchronous input and output handles, such as redirected stdin
and stdout, use the two-handle constructor instead:

```cpp
mtls::HandleBridge bridge(
    GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE), 120000);
```

The constructors without an explicit mode use synchronous I/O. Use
`HandleIoMode::Overlapped` only with handles opened for overlapped I/O; when
passing separate input and output handles with an explicit mode, both must
use that mode. Concurrent reads and writes on a duplex named pipe require the
overlapped mode.

The timeout is in milliseconds (default: 20000) and limits the entire bridge
session after the local TCP connection is accepted; it is not an idle timeout
and is not reset when data flows. Choose a value appropriate for certificate
authentication and the full application exchange.

To try the bridge without writing code, start the example server as shown
above and run `mtls_client` with `--transport '\\.\pipe\mtls-example'`.
The client opens the pipe in overlapped mode and connects to the bridge
internally. Without `--transport`, it uses stdin/stdout, which must be connected
to the remote TLS transport; stdout contains binary TLS data, not console text.
