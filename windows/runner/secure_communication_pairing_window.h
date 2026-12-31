#ifndef RUNNER_SECURE_COMMUNICATION_PAIRING_WINDOW_H_
#define RUNNER_SECURE_COMMUNICATION_PAIRING_WINDOW_H_

#include <windows.h>
#include "secure_communication_window_focus.h"
#include <array>
#include <cstdint>
#include <functional>

bool SecureCommunicationPairingEnvironment(HWND owner) noexcept;

class SecureCommunicationPairingWindow final {
 public:
  using Completion = std::function<void(const char*, uint64_t)>;
  SecureCommunicationPairingWindow(HWND owner, uint64_t handle,
      std::array<uint8_t, 16> local_code, Completion completion);
  ~SecureCommunicationPairingWindow();
  void Show();
  void Cancel();
  bool finished() const noexcept { return finished_; }

 private:
  static LRESULT CALLBACK WindowProcedure(HWND, UINT, WPARAM, LPARAM);
  bool Check() noexcept;
  void Paint();
  void Scroll(int offset);
  void Key(WPARAM key);
  RECT ControlRect(int index) const;
  void Activate(int index);
  void Click(int x, int y);
  void Finish(const char* status);
  HWND owner_;
  SecureCommunicationWindowFocus focus_;
  HWND window_ = nullptr;
  uint64_t handle_;
  std::array<uint8_t, 16> local_code_;
  std::array<uint8_t, 16> entered_{};
  size_t digits_ = 0;
  ULONGLONG started_ = 0;
  double scale_ = 1;
  int scroll_ = 0;
  int max_scroll_ = 0;
  int focused_ = -1;
  int wheel_remainder_ = 0;
  bool admitted_ = false;
  bool finished_ = false;
  Completion completion_;
};

#endif
