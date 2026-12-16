#ifndef RUNNER_PASSWORD_DERIVATION_HELLO_H_
#define RUNNER_PASSWORD_DERIVATION_HELLO_H_
#include <windows.h>
#include <winrt/Windows.Foundation.h>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>

// One owned request. Secret material and signature bytes never enter Flutter.
struct PasswordDerivationHelloOperation final {
  std::string method, request_id, salt;
  uint64_t factor = 0;
  uint64_t output_handle = 0;
  bool supported = false;
  std::string status = "unavailable";
  std::atomic<bool> cancelled{false};
  std::mutex async_mutex;
  winrt::Windows::Foundation::IAsyncInfo pending{nullptr};
  ~PasswordDerivationHelloOperation();
  void Cancel() noexcept;
  void Execute() noexcept;
};
#endif
