#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string_view>

#if defined(MTLS_TRANSPORT_EXPORTS)
#define MTLS_API __declspec(dllexport)
#else
#define MTLS_API __declspec(dllimport)
#endif

namespace mtls {

class MTLS_API TlsClient final {
public:
	TlsClient();
	~TlsClient();

	TlsClient(TlsClient&&) noexcept;
	TlsClient& operator=(TlsClient&&) noexcept;
	TlsClient(const TlsClient&) = delete;
	TlsClient& operator=(const TlsClient&) = delete;

	void SetClientCertificate(std::wstring_view thumbprint);
	void SetClientCertificate(const std::filesystem::path& pfxPath, const wchar_t* password);
	void SetServerCertificatePin(std::wstring_view thumbprint);

	void Connect(std::wstring_view host, std::wstring_view service);
	void Send(std::span<const std::uint8_t> data);
	std::size_t Receive(std::span<std::uint8_t> buffer);

private:
	class Impl;
	Impl* impl_;
};

} // namespace mtls
