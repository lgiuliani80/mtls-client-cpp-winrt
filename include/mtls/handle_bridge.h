#pragma once

#include <windows.h>

#include <cstdint>

#if defined(MTLS_TRANSPORT_EXPORTS)
#define MTLS_API __declspec(dllexport)
#else
#define MTLS_API __declspec(dllimport)
#endif

namespace mtls {

enum class HandleIoMode { Synchronous, Overlapped };

class MTLS_API HandleBridge final {
public:
	explicit HandleBridge(HANDLE handle, DWORD timeoutMilliseconds = 20000);
	HandleBridge(HANDLE handle, DWORD timeoutMilliseconds, HandleIoMode mode);
	HandleBridge(HANDLE input, HANDLE output, DWORD timeoutMilliseconds = 20000);
	HandleBridge(HANDLE input, HANDLE output, DWORD timeoutMilliseconds, HandleIoMode mode);
	~HandleBridge();

	HandleBridge(HandleBridge&&) noexcept;
	HandleBridge& operator=(HandleBridge&&) noexcept;
	HandleBridge(const HandleBridge&) = delete;
	HandleBridge& operator=(const HandleBridge&) = delete;

	std::uint16_t Port() const noexcept;
	void Stop() noexcept;
	void RethrowError() const;

private:
	class Impl;
	Impl* impl_;
};

} // namespace mtls
