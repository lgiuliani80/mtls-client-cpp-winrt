#include "mtls/tls_client.h"
#include "mtls/handle_bridge.h"

#include <windows.h>
#include <winrt/Windows.Foundation.h>

#include <array>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
constexpr std::size_t MaxMessage = 1024 * 1024;
constexpr std::array<std::uint8_t, 4> Done{'D', 'O', 'N', 'E'};

struct Options {
	bool help = false;
	std::wstring certificateThumbprint;
	std::wstring serverCertificatePin;
	std::filesystem::path certificatePfx;
	std::wstring certificatePassword;
	bool passwordProvided = false;
	std::filesystem::path transportPath;
	std::filesystem::path messageFile;
	std::wstring message = L"Ciao da WinRT TLS!";
	DWORD timeout = 20000;
};

[[noreturn]] void fail(const char* operation, unsigned long code) {
	std::ostringstream text;
	text << operation << ": 0x" << std::hex << std::setw(8) << std::setfill('0') << code;
	throw std::runtime_error(text.str());
}

DWORD parseTimeout(const std::wstring& text) {
	std::size_t used = 0;
	const auto value = std::stoul(text, &used);
	if (used != text.size() || value < 100 || value > 120000)
		throw std::runtime_error("Timeout must be between 100 and 120000 ms");
	return static_cast<DWORD>(value);
}

Options parse(int argc, wchar_t** argv) {
	Options options;
	for (int index = 1; index < argc; ++index) {
		const std::wstring key = argv[index];
		if (key == L"--help") {
			options.help = true;
			continue;
		}
		if (!key.starts_with(L"--")) {
			if (!options.transportPath.empty()) throw std::runtime_error("Only one transport path is allowed");
			options.transportPath = key;
			continue;
		}
		if (++index == argc) throw std::runtime_error("Missing option value");
		const std::wstring value = argv[index];
		if (key == L"--cert-thumbprint") options.certificateThumbprint = value;
		else if (key == L"--server-cert-thumbprint") options.serverCertificatePin = value;
		else if (key == L"--cert-pfx") options.certificatePfx = value;
		else if (key == L"--cert-password") {
			options.certificatePassword = value;
			options.passwordProvided = true;
		} else if (key == L"--transport") options.transportPath = value;
		else if (key == L"--message") options.message = value;
		else if (key == L"--message-file") options.messageFile = value;
		else if (key == L"--timeout-ms") options.timeout = parseTimeout(value);
		else throw std::runtime_error("Unknown client option");
	}
	if (!options.help) {
		if (options.certificateThumbprint.empty() == options.certificatePfx.empty())
			throw std::runtime_error("Specify exactly one of --cert-thumbprint and --cert-pfx");
		if (options.passwordProvided && options.certificatePfx.empty())
			throw std::runtime_error("--cert-password requires --cert-pfx");
	}
	return options;
}

Bytes readFile(const std::filesystem::path& path) {
	std::ifstream file(path, std::ios::binary | std::ios::ate);
	if (!file) throw std::runtime_error("Cannot open input file");
	const auto length = file.tellg();
	if (length < 0 || static_cast<unsigned long long>(length) > MaxMessage)
		throw std::runtime_error("Input file exceeds 1 MiB");
	Bytes bytes(static_cast<std::size_t>(length));
	file.seekg(0);
	if (!bytes.empty() && !file.read(reinterpret_cast<char*>(bytes.data()), length))
		throw std::runtime_error("Cannot read input file");
	return bytes;
}

Bytes messageBytes(const Options& options) {
	if (!options.messageFile.empty()) return readFile(options.messageFile);
	if (options.message.size() > MaxMessage) throw std::runtime_error("Message exceeds 1 MiB");
	if (options.message.empty()) return {};
	const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, options.message.data(),
										 static_cast<int>(options.message.size()), nullptr, 0,
										 nullptr, nullptr);
	if (!size) fail("WideCharToMultiByte", GetLastError());
	if (size > static_cast<int>(MaxMessage)) throw std::runtime_error("UTF-8 message exceeds 1 MiB");
	Bytes bytes(static_cast<std::size_t>(size));
	if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, options.message.data(),
							 static_cast<int>(options.message.size()),
							 reinterpret_cast<char*>(bytes.data()), size, nullptr, nullptr))
		fail("WideCharToMultiByte", GetLastError());
	return bytes;
}

class Handle {
public:
	explicit Handle(HANDLE value = INVALID_HANDLE_VALUE) noexcept : value_(value) {}
	~Handle() { if (value_ != INVALID_HANDLE_VALUE) CloseHandle(value_); }
	Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, INVALID_HANDLE_VALUE)) {}
	Handle& operator=(Handle&& other) noexcept {
		if (this != &other) {
			if (value_ != INVALID_HANDLE_VALUE) CloseHandle(value_);
			value_ = std::exchange(other.value_, INVALID_HANDLE_VALUE);
		}
		return *this;
	}
	Handle(const Handle&) = delete;
	Handle& operator=(const Handle&) = delete;
	HANDLE get() const noexcept { return value_; }
private:
	HANDLE value_;
};

Handle openTransport(const std::filesystem::path& path) {
	Handle handle(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
							  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, nullptr));
	if (handle.get() == INVALID_HANDLE_VALUE) fail("CreateFile(transport)", GetLastError());
	return handle;
}

void sendMessage(mtls::TlsClient& client, std::span<const std::uint8_t> payload) {
	const auto size = static_cast<std::uint32_t>(payload.size());
	const std::array<std::uint8_t, 4> header{
		static_cast<std::uint8_t>(size >> 24), static_cast<std::uint8_t>(size >> 16),
		static_cast<std::uint8_t>(size >> 8), static_cast<std::uint8_t>(size)};
	client.Send(header);
	client.Send(payload);
}

Bytes receiveExact(mtls::TlsClient& client, std::size_t count) {
	Bytes bytes(count);
	std::size_t offset = 0;
	while (offset < count) {
		const auto received = client.Receive(std::span(bytes).subspan(offset));
		if (!received) throw std::runtime_error("Unexpected TLS EOF");
		offset += received;
	}
	return bytes;
}

Bytes receiveMessage(mtls::TlsClient& client) {
	const auto header = receiveExact(client, 4);
	const std::uint32_t size = (std::uint32_t{header[0]} << 24) |
							   (std::uint32_t{header[1]} << 16) |
							   (std::uint32_t{header[2]} << 8) | std::uint32_t{header[3]};
	if (size > MaxMessage) throw std::runtime_error("Peer message exceeds 1 MiB");
	return receiveExact(client, size);
}

void runClient(const Options& options, mtls::HandleBridge& bridge) {
	const auto request = messageBytes(options);
	mtls::TlsClient client;
	std::cerr << "TLS: selecting client certificate\n";
	if (!options.certificateThumbprint.empty()) {
		client.SetClientCertificate(options.certificateThumbprint);
	} else {
		client.SetClientCertificate(options.certificatePfx,
			options.passwordProvided ? options.certificatePassword.c_str() : nullptr);
	}
	if (!options.serverCertificatePin.empty())
		client.SetServerCertificatePin(options.serverCertificatePin);
	std::cerr << "TLS: connecting to loopback bridge and authenticating server\n";
	client.Connect(L"127.0.0.1", std::to_wstring(bridge.Port()));
	std::cerr << "TLS: connected; sending echo request\n";
	sendMessage(client, request);
	if (receiveMessage(client) != request) throw std::runtime_error("Echo does not match request");
	client.Send(Done);
	if (receiveExact(client, Done.size()) != Bytes(Done.begin(), Done.end()))
		throw std::runtime_error("Invalid authenticated completion acknowledgment");
	std::array<std::uint8_t, 1> trailing{};
	if (client.Receive(trailing)) throw std::runtime_error("Unexpected data following completion");
	std::cerr << "Echo verified: " << request.size() << " bytes\nSession complete\n";
}
} // namespace

int wmain(int argc, wchar_t** argv) {
	try {
		const auto options = parse(argc, argv);
		if (options.help) {
			std::cerr <<
				"WinRT mTLS example using the mtls_transport DLL\n"
				"--cert-thumbprint SHA1_OR_SHA256 | --cert-pfx file.pfx [--cert-password value]\n"
				"[--server-cert-thumbprint SHA1_OR_SHA256]\n"
				"[--transport path | path] [--message text | --message-file path]\n"
				"[--timeout-ms 20000]\n\n"
				"Without a transport path, stdin and stdout are used. A path is opened with\n"
				"CreateFile for read/write and may identify a serial port or a named pipe.\n"
				"The server certificate name is ignored; its chain must terminate at a CA in\n"
				"the local user or machine certificate stores.\n";
			return 0;
		}

		std::unique_ptr<mtls::HandleBridge> bridge;
		Handle transport;
		if (options.transportPath.empty()) {
			bridge = std::make_unique<mtls::HandleBridge>(GetStdHandle(STD_INPUT_HANDLE),
														  GetStdHandle(STD_OUTPUT_HANDLE),
														  options.timeout);
		} else {
			transport = openTransport(options.transportPath);
			bridge = std::make_unique<mtls::HandleBridge>(transport.get(), options.timeout,
				mtls::HandleIoMode::Overlapped);
		}

		try {
			runClient(options, *bridge);
		} catch (...) {
			const auto error = std::current_exception();
			bridge->Stop();
			bridge->RethrowError();
			std::rethrow_exception(error);
		}
		bridge->Stop();
		bridge->RethrowError();
		return 0;
	} catch (const winrt::hresult_error& error) {
		std::cerr << "ERROR: WinRT: " << winrt::to_string(error.message()) << " (0x"
				  << std::hex << static_cast<std::uint32_t>(error.code().value) << ")\n";
		return 1;
	} catch (const std::exception& error) {
		std::cerr << "ERROR: " << error.what() << '\n';
		return 1;
	}
}
