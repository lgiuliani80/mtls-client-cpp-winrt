#include "mtls/handle_bridge.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <array>
#include <atomic>
#include <exception>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <utility>

namespace {

[[noreturn]] void fail(const char* operation, unsigned long code) {
	std::ostringstream text;
	text << operation << ": 0x" << std::hex << std::setw(8) << std::setfill('0') << code;
	throw std::runtime_error(text.str());
}

HANDLE duplicateHandle(HANDLE handle) {
	if (!handle || handle == INVALID_HANDLE_VALUE) throw std::invalid_argument("Invalid HANDLE");
	HANDLE duplicate = nullptr;
	if (!DuplicateHandle(GetCurrentProcess(), handle, GetCurrentProcess(), &duplicate, 0, FALSE,
						 DUPLICATE_SAME_ACCESS))
		fail("DuplicateHandle", GetLastError());
	return duplicate;
}

SOCKET createTcpSocket() {
	const SOCKET socket = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
								 WSA_FLAG_NO_HANDLE_INHERIT);
	if (socket == INVALID_SOCKET) fail("WSASocket", WSAGetLastError());
	return socket;
}

} // namespace

namespace mtls {

class HandleBridge::Impl {
public:
	Impl(HANDLE input, HANDLE output, DWORD timeout, HandleIoMode mode) : timeout_(timeout), mode_(mode) {
		if (!timeout_) throw std::invalid_argument("Bridge timeout must be greater than zero");
		if (mode_ != HandleIoMode::Synchronous && mode_ != HandleIoMode::Overlapped)
			throw std::invalid_argument("Invalid handle I/O mode");
		try {
			input_ = duplicateHandle(input);
			output_ = duplicateHandle(output);
			WSADATA data{};
			const int error = WSAStartup(MAKEWORD(2, 2), &data);
			if (error) fail("WSAStartup", static_cast<unsigned long>(error));
			winsockStarted_ = true;
			stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
			if (!stopEvent_) fail("CreateEvent", GetLastError());
			createListener();
			acceptThread_ = std::thread([this] { acceptAndPump(); });
		} catch (...) {
			cleanup();
			throw;
		}
	}

	~Impl() { cleanup(); }

	std::uint16_t Port() const noexcept { return port_; }

	void Stop() noexcept {
		requestStop();
		if (acceptThread_.joinable()) acceptThread_.join();
		cancelHandleIo();
		if (inputThread_.joinable()) inputThread_.join();
		if (outputThread_.joinable()) outputThread_.join();
		if (watchdogThread_.joinable()) watchdogThread_.join();
		closeSocket(socket_);
	}

	void RethrowError() const {
		std::lock_guard lock(errorMutex_);
		if (error_) std::rethrow_exception(error_);
	}

private:
	void createListener() {
		const SOCKET listener = createTcpSocket();
		listener_.store(listener);
		u_long nonblocking = 1;
		if (ioctlsocket(listener, FIONBIO, &nonblocking))
			fail("ioctlsocket(FIONBIO)", WSAGetLastError());
		const BOOL exclusive = TRUE;
		if (setsockopt(listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
					   reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)))
			fail("setsockopt(SO_EXCLUSIVEADDRUSE)", WSAGetLastError());
		sockaddr_in address{};
		address.sin_family = AF_INET;
		address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		if (bind(listener, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) ||
			listen(listener, 1))
			fail("Listen on loopback", WSAGetLastError());
		int size = sizeof(address);
		if (getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size))
			fail("getsockname", WSAGetLastError());
		port_ = ntohs(address.sin_port);
	}

	void acceptAndPump() noexcept {
		try {
			sockaddr_in peer{};
			SOCKET accepted = INVALID_SOCKET;
			while (!stopping_) {
				fd_set readSet;
				FD_ZERO(&readSet);
				const SOCKET listener = listener_.load();
				FD_SET(listener, &readSet);
				timeval wait{0, 100000};
				const int ready = select(0, &readSet, nullptr, nullptr, &wait);
				if (ready == SOCKET_ERROR) fail("select(listener)", WSAGetLastError());
				if (!ready) continue;
				int size = sizeof(peer);
				accepted = accept(listener, reinterpret_cast<sockaddr*>(&peer), &size);
				if (accepted != INVALID_SOCKET) break;
				const int error = WSAGetLastError();
				if (error != WSAEWOULDBLOCK) fail("accept", error);
			}
			closeSocket(listener_);
			if (accepted == INVALID_SOCKET) return;
			if (stopping_) {
				closesocket(accepted);
				return;
			}
			if (peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
				closesocket(accepted);
				throw std::runtime_error("Handle bridge rejected a non-loopback peer");
			}
			socket_.store(accepted);
			u_long nonblocking = 1;
			if (ioctlsocket(accepted, FIONBIO, &nonblocking))
				fail("ioctlsocket(accepted)", WSAGetLastError());
			const BOOL noDelay = TRUE;
			if (setsockopt(accepted, IPPROTO_TCP, TCP_NODELAY,
						   reinterpret_cast<const char*>(&noDelay), sizeof(noDelay)))
				fail("setsockopt(TCP_NODELAY)", WSAGetLastError());
			inputThread_ = std::thread([this] { pumpHandleToSocket(); });
			outputThread_ = std::thread([this] { pumpSocketToHandle(); });
			watchdogThread_ = std::thread([this] {
				if (WaitForSingleObject(stopEvent_, timeout_) == WAIT_TIMEOUT) {
					remember(std::make_exception_ptr(std::runtime_error("Handle bridge timed out")));
					requestStop();
				}
			});
		} catch (...) {
			if (!stopping_) remember(std::current_exception());
			requestStop();
		}
	}

	void pumpHandleToSocket() noexcept {
		try {
			std::array<std::uint8_t, 16 * 1024> buffer{};
			while (!stopping_) {
				DWORD read = 0;
				const DWORD readError = handleIo(input_, buffer.data(), static_cast<DWORD>(buffer.size()), read, false);
				if (readError != ERROR_SUCCESS) {
					if (stopping_ && readError == ERROR_OPERATION_ABORTED) break;
					if (readError == ERROR_BROKEN_PIPE || readError == ERROR_HANDLE_EOF) {
						shutdown(socket_.load(), SD_SEND);
						break;
					}
					fail("ReadFile(handle)", readError);
				}
				if (!read) {
					shutdown(socket_.load(), SD_SEND);
					break;
				}
				std::size_t offset = 0;
				while (offset < read && !stopping_) {
					if (!waitForSocket(true)) return;
					const int sent = send(socket_.load(), reinterpret_cast<const char*>(buffer.data() + offset),
										  static_cast<int>(read - offset), 0);
					if (sent == SOCKET_ERROR) {
						const int error = WSAGetLastError();
						if (error == WSAEWOULDBLOCK) continue;
						if (stopping_ && (error == WSAESHUTDOWN || error == WSAECONNABORTED ||
										  error == WSAECONNRESET))
							return;
						fail("send(bridge)", static_cast<unsigned long>(error));
					}
					if (!sent) throw std::runtime_error("Zero-byte bridge send");
					offset += static_cast<std::size_t>(sent);
				}
			}
		} catch (...) {
			if (!stopping_) remember(std::current_exception());
			requestStop();
		}
	}

	void pumpSocketToHandle() noexcept {
		try {
			std::array<std::uint8_t, 16 * 1024> buffer{};
			while (!stopping_) {
				if (!waitForSocket(false)) break;
				const int read = recv(socket_.load(), reinterpret_cast<char*>(buffer.data()),
									  static_cast<int>(buffer.size()), 0);
				if (read == SOCKET_ERROR) {
					const int error = WSAGetLastError();
					if (error == WSAEWOULDBLOCK) continue;
					if (stopping_ && (error == WSAESHUTDOWN || error == WSAECONNABORTED ||
										  error == WSAECONNRESET))
						break;
					fail("recv(bridge)", static_cast<unsigned long>(error));
				}
				if (!read) break;
				DWORD offset = 0;
				while (offset < static_cast<DWORD>(read) && !stopping_) {
					DWORD written = 0;
					const DWORD error = handleIo(output_, buffer.data() + offset,
										 static_cast<DWORD>(read) - offset, written, true);
					if (error != ERROR_SUCCESS) {
						if (stopping_ && error == ERROR_OPERATION_ABORTED) return;
						fail("WriteFile(handle)", error);
					}
					if (!written) throw std::runtime_error("Zero-byte handle write");
					offset += written;
				}
			}
		} catch (...) {
			if (!stopping_) remember(std::current_exception());
			requestStop();
		}
	}

	bool waitForSocket(bool write) {
		while (!stopping_) {
			fd_set sockets;
			FD_ZERO(&sockets);
			FD_SET(socket_.load(), &sockets);
			timeval wait{0, 100000};
			const int ready = select(0, write ? nullptr : &sockets, write ? &sockets : nullptr, nullptr, &wait);
			if (ready == SOCKET_ERROR) {
				const int error = WSAGetLastError();
				if (stopping_) return false;
				fail("select(bridge)", static_cast<unsigned long>(error));
			}
			if (ready) return true;
		}
		return false;
	}

	DWORD handleIo(HANDLE handle, void* buffer, DWORD size, DWORD& transferred, bool write) {
		if (mode_ == HandleIoMode::Synchronous) {
			const BOOL ok = write ? WriteFile(handle, buffer, size, &transferred, nullptr)
								  : ReadFile(handle, buffer, size, &transferred, nullptr);
			return ok ? ERROR_SUCCESS : GetLastError();
		}

		struct Event {
			HANDLE value = CreateEventW(nullptr, TRUE, FALSE, nullptr);
			~Event() { if (value) CloseHandle(value); }
		} event;
		if (!event.value) fail("CreateEvent(handle I/O)", GetLastError());
		OVERLAPPED operation{};
		operation.hEvent = event.value;
		if (stopping_) return ERROR_OPERATION_ABORTED;
		const BOOL ok = write ? WriteFile(handle, buffer, size, &transferred, &operation)
							  : ReadFile(handle, buffer, size, &transferred, &operation);
		if (ok) return ERROR_SUCCESS;
		const DWORD error = GetLastError();
		if (error != ERROR_IO_PENDING) return error;

		const HANDLE events[] = {stopEvent_, event.value};
		const DWORD wait = WaitForMultipleObjects(2, events, FALSE, INFINITE);
		if (wait != WAIT_OBJECT_0 + 1) {
			const DWORD waitError = wait == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
			DWORD cancelError = ERROR_SUCCESS;
			if (!CancelIoEx(handle, &operation)) {
				cancelError = GetLastError();
				if (cancelError == ERROR_NOT_FOUND) cancelError = ERROR_SUCCESS;
			}
			DWORD ignored = 0;
			GetOverlappedResult(handle, &operation, &ignored, TRUE);
			if (waitError != ERROR_SUCCESS) return waitError;
			if (cancelError != ERROR_SUCCESS) return cancelError;
			return wait == WAIT_OBJECT_0 ? ERROR_OPERATION_ABORTED : ERROR_INVALID_FUNCTION;
		}
		return GetOverlappedResult(handle, &operation, &transferred, FALSE) ? ERROR_SUCCESS : GetLastError();
	}

	void remember(std::exception_ptr error) noexcept {
		std::lock_guard lock(errorMutex_);
		if (!error_) error_ = std::move(error);
	}

	void requestStop() noexcept {
		stopping_ = true;
		if (stopEvent_) SetEvent(stopEvent_);
		const SOCKET socket = socket_.load();
		if (socket != INVALID_SOCKET) shutdown(socket, SD_BOTH);
		cancelHandleIo();
	}

	void cancelHandleIo() noexcept {
		if (mode_ == HandleIoMode::Overlapped) return;
		if (inputThread_.joinable()) CancelSynchronousIo(inputThread_.native_handle());
		if (outputThread_.joinable()) CancelSynchronousIo(outputThread_.native_handle());
	}

	static void closeSocket(std::atomic<SOCKET>& socket) noexcept {
		const SOCKET value = socket.exchange(INVALID_SOCKET);
		if (value != INVALID_SOCKET) closesocket(value);
	}

	void cleanup() noexcept {
		Stop();
		closeSocket(listener_);
		if (input_) CloseHandle(std::exchange(input_, nullptr));
		if (output_) CloseHandle(std::exchange(output_, nullptr));
		if (stopEvent_) CloseHandle(std::exchange(stopEvent_, nullptr));
		if (winsockStarted_) {
			WSACleanup();
			winsockStarted_ = false;
		}
	}

	HANDLE input_ = nullptr;
	HANDLE output_ = nullptr;
	HANDLE stopEvent_ = nullptr;
	DWORD timeout_ = 0;
	HandleIoMode mode_;
	bool winsockStarted_ = false;
	std::uint16_t port_ = 0;
	std::atomic<bool> stopping_{false};
	std::atomic<SOCKET> listener_{INVALID_SOCKET};
	std::atomic<SOCKET> socket_{INVALID_SOCKET};
	std::thread acceptThread_;
	std::thread inputThread_;
	std::thread outputThread_;
	std::thread watchdogThread_;
	mutable std::mutex errorMutex_;
	std::exception_ptr error_;
};

HandleBridge::HandleBridge(HANDLE handle, DWORD timeoutMilliseconds)
	: HandleBridge(handle, handle, timeoutMilliseconds, HandleIoMode::Synchronous) {}
HandleBridge::HandleBridge(HANDLE handle, DWORD timeoutMilliseconds, HandleIoMode mode)
	: HandleBridge(handle, handle, timeoutMilliseconds, mode) {}
HandleBridge::HandleBridge(HANDLE input, HANDLE output, DWORD timeoutMilliseconds)
	: HandleBridge(input, output, timeoutMilliseconds, HandleIoMode::Synchronous) {}
HandleBridge::HandleBridge(HANDLE input, HANDLE output, DWORD timeoutMilliseconds, HandleIoMode mode)
	: impl_(new Impl(input, output, timeoutMilliseconds, mode)) {}
HandleBridge::~HandleBridge() { delete impl_; }
HandleBridge::HandleBridge(HandleBridge&& other) noexcept
	: impl_(std::exchange(other.impl_, nullptr)) {}
HandleBridge& HandleBridge::operator=(HandleBridge&& other) noexcept {
	if (this != &other) {
		delete impl_;
		impl_ = std::exchange(other.impl_, nullptr);
	}
	return *this;
}
std::uint16_t HandleBridge::Port() const noexcept { return impl_->Port(); }
void HandleBridge::Stop() noexcept { impl_->Stop(); }
void HandleBridge::RethrowError() const { impl_->RethrowError(); }

} // namespace mtls
