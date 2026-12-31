#ifndef RUNNER_SECURE_CLIPBOARD_LEASE_H_
#define RUNNER_SECURE_CLIPBOARD_LEASE_H_

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <string>

enum class SecureClipboardWriteStatus {
  kWritten,
  kKnownNotWritten,
  kIndeterminate,
};

struct SecureClipboardWriteOutcome {
  SecureClipboardWriteStatus status =
      SecureClipboardWriteStatus::kKnownNotWritten;
  std::string ownership_id;
  bool cleanup_scheduled = false;
};

enum class SecureClipboardClearStatus {
  kCleared,
  kOwnershipMismatch,
  kIndeterminate,
};

class SecureClipboardLease {
 public:
  explicit SecureClipboardLease(HWND platform_window);
  ~SecureClipboardLease();

  SecureClipboardLease(const SecureClipboardLease&) = delete;
  SecureClipboardLease& operator=(const SecureClipboardLease&) = delete;

  bool sensitive_write_available() const;
  bool ordinary_owned_write_available() const;

  SecureClipboardWriteOutcome Write(const wchar_t* text, size_t text_length,
                                    int32_t ttl_seconds, bool sensitive);
  SecureClipboardWriteStatus FinishCredentialWrite(
      const SecureClipboardWriteOutcome& outcome);
  SecureClipboardClearStatus ClearOwned(const std::string& ownership_id);
  bool HandleWindowMessage(UINT message, WPARAM wparam);

 private:
  UINT_PTR timer_id_ = 0x43565443;
  ULONGLONG deadline_ms_ = 0;

  bool HasSensitiveFormats() const;
  bool ClipboardHasOwnership(const std::string& ownership_id) const;
  bool ScheduleTimer(UINT milliseconds);
  void HandleExpiry();
  void ResetRecord();
  void ClearForShutdown();

  HWND platform_window_ = nullptr;
  UINT ownership_format_ = 0;
  UINT history_format_ = 0;
  UINT cloud_format_ = 0;
  UINT monitor_exclusion_format_ = 0;
  DWORD expected_sequence_ = 0;
  std::string ownership_id_;
  int expiry_retry_count_ = 0;
  bool timer_active_ = false;
};

#endif  // RUNNER_SECURE_CLIPBOARD_LEASE_H_
