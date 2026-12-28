#include "mtls/tls_client.h"

#include <wincrypt.h>
#include <roapi.h>

#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Networking.h>
#include <winrt/Windows.Networking.Sockets.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Certificates.h>
#include <winrt/Windows.Storage.Streams.h>

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace winrt::Windows::Networking;
using namespace winrt::Windows::Networking::Sockets;
using namespace winrt::Windows::Security::Cryptography;
using namespace winrt::Windows::Security::Cryptography::Certificates;
using namespace winrt::Windows::Storage::Streams;

namespace {

[[noreturn]] void fail(const char* operation, unsigned long code) {
	std::ostringstream text;
	text << operation << ": 0x" << std::hex << std::setw(8) << std::setfill('0') << code;
	throw std::runtime_error(text.str());
}

void ensureApartment() {
	thread_local struct Apartment {
		Apartment() {
			const HRESULT result = RoInitialize(RO_INIT_MULTITHREADED);
			initialized = result == S_OK || result == S_FALSE;
			if (FAILED(result) && result != RPC_E_CHANGED_MODE) winrt::check_hresult(result);
		}
		~Apartment() {
			if (initialized) RoUninitialize();
		}
		bool initialized = false;
	} apartment;
	(void)apartment;
}

std::wstring asString(std::wstring_view value) {
	return {value.begin(), value.end()};
}

std::vector<std::uint8_t> readFile(const std::filesystem::path& path) {
	std::ifstream file(path, std::ios::binary | std::ios::ate);
	if (!file) throw std::runtime_error("Cannot open PFX file");
	const auto length = file.tellg();
	if (length < 0 || static_cast<unsigned long long>(length) > MAXDWORD)
		throw std::runtime_error("PFX file is too large");
	std::vector<std::uint8_t> bytes(static_cast<std::size_t>(length));
	file.seekg(0);
	if (!bytes.empty() && !file.read(reinterpret_cast<char*>(bytes.data()), length))
		throw std::runtime_error("Cannot read PFX file");
	return bytes;
}

std::vector<std::uint8_t> hashBytes(const Certificate& certificate, std::wstring_view algorithm) {
	const auto value = algorithm == L"SHA1" ? certificate.GetHashValue() : certificate.GetHashValue(asString(algorithm));
	return {value.begin(), value.end()};
}

std::wstring normalizeThumbprint(std::wstring_view text) {
	std::wstring result;
	result.reserve(text.size());
	for (wchar_t character : text) {
		if (character == L' ' || character == L':' || character == L'-') continue;
		if (character >= L'a' && character <= L'f') character -= L'a' - L'A';
		if (!((character >= L'0' && character <= L'9') ||
			  (character >= L'A' && character <= L'F')))
			throw std::invalid_argument("Certificate thumbprint is not hexadecimal");
		result.push_back(character);
	}
	if (result.size() != 40 && result.size() != 64)
		throw std::invalid_argument("Certificate thumbprint must be SHA-1 or SHA-256");
	return result;
}

std::wstring toHex(const std::vector<std::uint8_t>& bytes) {
	std::wostringstream text;
	text << std::hex << std::uppercase << std::setfill(L'0');
	for (const auto byte : bytes) text << std::setw(2) << static_cast<unsigned int>(byte);
	return text.str();
}

Certificate findCertificate(std::wstring_view thumbprint) {
	ensureApartment();
	const auto normalized = normalizeThumbprint(thumbprint);
	CertificateQuery query;
	try {
		query.StoreName(StandardCertificateStoreNames::Personal());
		query.IncludeExpiredCertificates(true);
	} catch (const winrt::hresult_error& error) {
		fail("CertificateQuery configuration", static_cast<unsigned long>(error.code().value));
	}
	const auto algorithm = normalized.size() == 40 ? L"SHA1" : L"SHA256";
	winrt::Windows::Foundation::Collections::IVectorView<Certificate> certificates{nullptr};
	try {
		certificates = CertificateStores::FindAllAsync(query).get();
	} catch (const winrt::hresult_error& error) {
		fail("CertificateStores::FindAllAsync", static_cast<unsigned long>(error.code().value));
	}
	for (const auto& certificate : certificates) {
		try {
			if (toHex(hashBytes(certificate, algorithm)) != normalized) continue;
		} catch (const winrt::hresult_error& error) {
			fail("Certificate hash lookup", static_cast<unsigned long>(error.code().value));
		}
		try {
			if (!certificate.HasPrivateKey())
				throw std::runtime_error("The selected client certificate has no private key");
		} catch (const winrt::hresult_error& error) {
			fail("Certificate private key lookup", static_cast<unsigned long>(error.code().value));
		}
		return certificate;
	}
	throw std::runtime_error("Client certificate not found in the Personal store visible to WinRT");
}

struct StoreCloser {
	void operator()(void* store) const noexcept {
		if (store) CertCloseStore(store, 0);
	}
};
using CertificateStoreHandle = std::unique_ptr<void, StoreCloser>;

std::vector<std::wstring> pfxThumbprints(const std::vector<std::uint8_t>& bytes, const wchar_t* password) {
	CRYPT_DATA_BLOB blob{static_cast<DWORD>(bytes.size()), const_cast<BYTE*>(bytes.data())};
	CertificateStoreHandle store(PFXImportCertStore(
		&blob, password, CRYPT_USER_KEYSET | PKCS12_NO_PERSIST_KEY));
	if (!store) fail("PFXImportCertStore", GetLastError());

	std::vector<std::wstring> thumbprints;
	PCCERT_CONTEXT context = nullptr;
	while ((context = CertEnumCertificatesInStore(store.get(), context)) != nullptr) {
		DWORD size = 0;
		if (!CertGetCertificateContextProperty(context, CERT_SHA256_HASH_PROP_ID, nullptr, &size))
			fail("CertGetCertificateContextProperty", GetLastError());
		std::vector<std::uint8_t> hash(size);
		if (!CertGetCertificateContextProperty(context, CERT_SHA256_HASH_PROP_ID, hash.data(), &size))
			fail("CertGetCertificateContextProperty", GetLastError());
		hash.resize(size);
		thumbprints.push_back(toHex(hash));
	}
	return thumbprints;
}

} // namespace

namespace mtls {

class TlsClient::Impl {
public:
	Impl() {
		ensureApartment();
		socket_.Control().NoDelay(true);
		socket_.Control().MinProtectionLevel(SocketProtectionLevel::Tls12);
		socket_.Control().IgnorableServerCertificateErrors().Append(ChainValidationResult::InvalidName);
	}

	void SetClientCertificate(std::wstring_view thumbprint) {
		ensureNotConnected();
		certificate_ = findCertificate(thumbprint);
		try {
			socket_.Control().ClientCertificate(certificate_);
		} catch (const winrt::hresult_error& error) {
			fail("StreamSocketControl::ClientCertificate", static_cast<unsigned long>(error.code().value));
		}
	}

	void SetClientCertificate(const std::filesystem::path& path, const wchar_t* password) {
		ensureNotConnected();
		ensureApartment();
		const auto bytes = readFile(path);
		const auto candidates = pfxThumbprints(bytes, password);
		if (candidates.empty()) throw std::runtime_error("The PFX contains no certificates");

		for (const auto& thumbprint : candidates) {
			try {
				SetClientCertificate(thumbprint);
				return;
			} catch (const std::runtime_error&) {
			}
		}

		const auto buffer = CryptographicBuffer::CreateFromByteArray(bytes);
		CertificateEnrollmentManager::ImportPfxDataAsync(
			CryptographicBuffer::EncodeToBase64String(buffer), password ? password : L"",
			ExportOption::NotExportable, KeyProtectionLevel::NoConsent, InstallOptions::None, L"").get();

		for (const auto& thumbprint : candidates) {
			try {
				SetClientCertificate(thumbprint);
				return;
			} catch (const std::runtime_error&) {
			}
		}
		throw std::runtime_error("No client certificate with a private key was found in the PFX");
	}

	void SetServerCertificatePin(std::wstring_view thumbprint) {
		ensureNotConnected();
		serverCertificatePin_ = normalizeThumbprint(thumbprint);
	}

	void Connect(std::wstring_view host, std::wstring_view service) {
		if (connected_) throw std::logic_error("TlsClient is already connected");
		if (host.empty() || service.empty()) throw std::invalid_argument("Host and service are required");
		ensureApartment();
		socket_.ConnectAsync(HostName(asString(host)), asString(service), SocketProtectionLevel::Tls12).get();
		if (!serverCertificatePin_.empty()) {
			const auto certificate = socket_.Information()
				.as<IStreamSocketInformation2>().ServerCertificate();
			const auto algorithm = serverCertificatePin_.size() == 40 ? L"SHA1" : L"SHA256";
			const auto actual = toHex(hashBytes(certificate, algorithm));
			if (actual != serverCertificatePin_)
				throw std::runtime_error("Server certificate thumbprint does not match the configured pin");
		}
		connected_ = true;
	}

	void Send(std::span<const std::uint8_t> data) {
		ensureConnected();
		ensureApartment();
		while (!data.empty()) {
			const auto count = static_cast<std::uint32_t>(
				std::min<std::size_t>(data.size(), 64 * 1024));
			const auto buffer = CryptographicBuffer::CreateFromByteArray(data.first(count));
			const auto written = socket_.OutputStream().WriteAsync(buffer).get();
			if (!written || written > count) throw std::runtime_error("Invalid TLS write count");
			data = data.subspan(written);
		}
		if (!socket_.OutputStream().FlushAsync().get()) throw std::runtime_error("TLS flush failed");
	}

	std::size_t Receive(std::span<std::uint8_t> output) {
		ensureConnected();
		if (output.empty()) return 0;
		ensureApartment();
		const auto count = static_cast<std::uint32_t>(
			std::min<std::size_t>(output.size(), MAXDWORD));
		const auto buffer = socket_.InputStream()
							.ReadAsync(Buffer(count), count, InputStreamOptions::Partial)
							.get();
		if (!buffer.Length()) return 0;
		DataReader::FromBuffer(buffer).ReadBytes(output.first(buffer.Length()));
		return buffer.Length();
	}

private:
	void ensureNotConnected() const {
		if (connected_) throw std::logic_error("Client certificate must be set before Connect");
	}
	void ensureConnected() const {
		if (!connected_) throw std::logic_error("TlsClient is not connected");
	}

	StreamSocket socket_;
	Certificate certificate_{nullptr};
	std::wstring serverCertificatePin_;
	bool connected_ = false;
};

TlsClient::TlsClient() : impl_(new Impl) {}
TlsClient::~TlsClient() { delete impl_; }
TlsClient::TlsClient(TlsClient&& other) noexcept : impl_(std::exchange(other.impl_, nullptr)) {}
TlsClient& TlsClient::operator=(TlsClient&& other) noexcept {
	if (this != &other) {
		delete impl_;
		impl_ = std::exchange(other.impl_, nullptr);
	}
	return *this;
}
void TlsClient::SetClientCertificate(std::wstring_view thumbprint) {
	impl_->SetClientCertificate(thumbprint);
}
void TlsClient::SetClientCertificate(const std::filesystem::path& path, const wchar_t* password) {
	impl_->SetClientCertificate(path, password);
}
void TlsClient::SetServerCertificatePin(std::wstring_view thumbprint) {
	impl_->SetServerCertificatePin(thumbprint);
}
void TlsClient::Connect(std::wstring_view host, std::wstring_view service) {
	impl_->Connect(host, service);
}
void TlsClient::Send(std::span<const std::uint8_t> data) { impl_->Send(data); }
std::size_t TlsClient::Receive(std::span<std::uint8_t> buffer) { return impl_->Receive(buffer); }

} // namespace mtls
