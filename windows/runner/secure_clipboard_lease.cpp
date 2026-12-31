#include "secure_clipboard_lease.h"

#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>

namespace {

constexpr wchar_t kOwnershipFormatName[] =
    L"CipherVaultToolboxSecureClipboardOwnershipV1";
constexpr wchar_t kHistoryFormatName[] = L"CanIncludeInClipboardHistory";
constexpr wchar_t kCloudFormatName[] = L"CanUploadToCloudClipboard";
constexpr wchar_t kMonitorExclusionFormatName[] =
    L"ExcludeClipboardContentFromMonitorProcessing";
constexpr int kClipboardOpenAttempts = 8;
constexpr DWORD kClipboardOpenRetryMilliseconds = 5;
constexpr int kMaximumExpiryRetries = 20;
constexpr UINT kExpiryRetryMilliseconds = 100;
constexpr size_t kOwnershipRandomBytes = 32;
constexpr size_t kMaximumTextCodeUnits = 10 * 1024 * 1024;
constexpr int32_t kMaximumTtlSeconds = 600;

bool OpenClipboardWithRetry(HWND owner) {
  for (int attempt = 0; attempt < kClipboardOpenAttempts; ++attempt) {
    if (::OpenClipboard(owner)) {
      return true;
    }
    if (attempt + 1 < kClipboardOpenAttempts) {
      ::Sleep(kClipboardOpenRetryMilliseconds);
    }
  }
  return false;
}

bool SetClipboardBytes(UINT format, const void* bytes, size_t byte_count) {
  if (format == 0 || bytes == nullptr || byte_count == 0) {
    return false;
  }
  HGLOBAL memory = ::GlobalAlloc(GMEM_MOVEABLE, byte_count);
  if (memory == nullptr) {
    return false;
  }
  void* destination = ::GlobalLock(memory);
  if (destination == nullptr) {
    ::GlobalFree(memory);
    return false;
  }
  std::memcpy(destination, bytes, byte_count);
  ::GlobalUnlock(memory);
  if (::SetClipboardData(format, memory) != nullptr) {
    return true;
  }
  destination = ::GlobalLock(memory);
  if (destination != nullptr) {
    ::SecureZeroMemory(destination, ::GlobalSize(memory));
    ::GlobalUnlock(memory);
  }
  ::GlobalFree(memory);
  return false;
}

bool SetClipboardFlag(UINT format) {
  const DWORD disabled = 0;
  return SetClipboardBytes(format, &disabled, sizeof(disabled));
}

bool SetClipboardOwnership(UINT format, const std::string& ownership_id) {
  return SetClipboardBytes(format, ownership_id.c_str(),
                           ownership_id.size() + 1);
}

bool SetClipboardText(const wchar_t* text, size_t text_length) {
  if (text == nullptr || text_length == 0 ||
      text_length > kMaximumTextCodeUnits ||
      std::find(text, text + text_length, L'\0') != text + text_length ||
      text_length >=
          (std::numeric_limits<size_t>::max)() / sizeof(wchar_t)) {
    return false;
  }
  const size_t bytes = (text_length + 1) * sizeof(wchar_t);
  HGLOBAL memory = ::GlobalAlloc(GMEM_MOVEABLE, bytes);
  if (memory == nullptr) {
    return false;
  }
  auto* destination = static_cast<wchar_t*>(::GlobalLock(memory));
  if (destination == nullptr) {
    ::GlobalFree(memory);
    return false;
  }
  std::memcpy(destination, text, text_length * sizeof(wchar_t));
  destination[text_length] = L'\0';
  ::GlobalUnlock(memory);
  if (::SetClipboardData(CF_UNICODETEXT, memory) != nullptr) {
    return true;
  }
  destination = static_cast<wchar_t*>(::GlobalLock(memory));
  if (destination != nullptr) {
    ::SecureZeroMemory(destination, ::GlobalSize(memory));
    ::GlobalUnlock(memory);
  }
  ::GlobalFree(memory);
  return false;
}

std::string GenerateOwnershipId() {
  std::array<unsigned char, kOwnershipRandomBytes> random{};
  const NTSTATUS status = ::BCryptGenRandom(
      nullptr, random.data(), static_cast<ULONG>(random.size()),
      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (status != 0) {
    ::SecureZeroMemory(random.data(), random.size());
    return {};
  }
  constexpr char kHex[] = "0123456789abcdef";
  std::string result(random.size() * 2, '\0');
  for (size_t index = 0; index < random.size(); ++index) {
    result[index * 2] = kHex[random[index] >> 4];
    result[index * 2 + 1] = kHex[random[index] & 0x0F];
  }
  ::SecureZeroMemory(random.data(), random.size());
  return result;
}

}  // namespace

SecureClipboardLease::SecureClipboardLease(HWND platform_window)
    : platform_window_(platform_window),
      ownership_format_(::RegisterClipboardFormatW(kOwnershipFormatName)),
      history_format_(::RegisterClipboardFormatW(kHistoryFormatName)),
      cloud_format_(::RegisterClipboardFormatW(kCloudFormatName)),
      monitor_exclusion_format_(
          ::RegisterClipboardFormatW(kMonitorExclusionFormatName)) {}

SecureClipboardLease::~SecureClipboardLease() { ClearForShutdown(); }

bool SecureClipboardLease::sensitive_write_available() const {
  return ::IsWindow(platform_window_) && HasSensitiveFormats();
}

bool SecureClipboardLease::ordinary_owned_write_available() const {
  return ::IsWindow(platform_window_) && ownership_format_ != 0;
}

SecureClipboardWriteOutcome SecureClipboardLease::Write(
    const wchar_t* text, size_t text_length, int32_t ttl_seconds,
    bool sensitive) {
  if (text == nullptr || text_length == 0 ||
      text_length > kMaximumTextCodeUnits || ttl_seconds <= 0 ||
      ttl_seconds > kMaximumTtlSeconds ||
      (sensitive ? !sensitive_write_available()
                 : !ordinary_owned_write_available())) {
    return {};
  }
  const std::string next_ownership = GenerateOwnershipId();
  if (next_ownership.empty() || !OpenClipboardWithRetry(platform_window_)) {
    return {};
  }
  if (!::EmptyClipboard()) {
    ::CloseClipboard();
    return {};
  }
  ResetRecord();
  const bool flags_written =
      !sensitive ||
      (SetClipboardFlag(monitor_exclusion_format_) &&
       SetClipboardFlag(history_format_) && SetClipboardFlag(cloud_format_));
  const bool metadata_written =
      flags_written && SetClipboardOwnership(ownership_format_, next_ownership);
  if (!metadata_written || !SetClipboardText(text, text_length)) {
    ::EmptyClipboard();
    ::CloseClipboard();
    return {};
  }
  const bool closed = ::CloseClipboard() != FALSE;
  const DWORD sequence = ::GetClipboardSequenceNumber();
  if (sequence == 0) {
    return {SecureClipboardWriteStatus::kIndeterminate, next_ownership,
            false};
  }
  expected_sequence_ = sequence;
  ownership_id_ = next_ownership;
  const bool cleanup_scheduled =
      ScheduleTimer(static_cast<UINT>(ttl_seconds) * 1000U);
  return {closed ? SecureClipboardWriteStatus::kWritten
                 : SecureClipboardWriteStatus::kIndeterminate,
          next_ownership, cleanup_scheduled};
}

SecureClipboardWriteStatus SecureClipboardLease::FinishCredentialWrite(
    const SecureClipboardWriteOutcome& outcome) {
  // Handle-only writes have no Dart expiry timer. Never retry a write which
  // may have committed, even when immediate ownership-bound cleanup succeeds.
  if (outcome.status != SecureClipboardWriteStatus::kKnownNotWritten &&
      !outcome.cleanup_scheduled) {
    ClearOwned(outcome.ownership_id);
    return SecureClipboardWriteStatus::kIndeterminate;
  }
  return outcome.status;
}

SecureClipboardClearStatus SecureClipboardLease::ClearOwned(
    const std::string& ownership_id) {
  if (ownership_id.empty() || ownership_id != ownership_id_) {
    return SecureClipboardClearStatus::kOwnershipMismatch;
  }
  if (expected_sequence_ == 0 ||
      ::GetClipboardSequenceNumber() != expected_sequence_) {
    ResetRecord();
    return SecureClipboardClearStatus::kOwnershipMismatch;
  }
  if (!OpenClipboardWithRetry(platform_window_)) {
    return SecureClipboardClearStatus::kIndeterminate;
  }
  if (::GetClipboardSequenceNumber() != expected_sequence_ ||
      !ClipboardHasOwnership(ownership_id)) {
    ::CloseClipboard();
    ResetRecord();
    return SecureClipboardClearStatus::kOwnershipMismatch;
  }
  const bool cleared = ::EmptyClipboard() != FALSE;
  ::CloseClipboard();
  if (!cleared) {
    return SecureClipboardClearStatus::kIndeterminate;
  }
  ResetRecord();
  return SecureClipboardClearStatus::kCleared;
}

bool SecureClipboardLease::HandleWindowMessage(UINT message, WPARAM wparam) {
  if (message != WM_TIMER || !timer_active_ || wparam != timer_id_) {
    return false;
  }
  if (timer_active_) {
    ::KillTimer(platform_window_, timer_id_);
    timer_active_ = false;
  }
  const auto now = ::GetTickCount64();
  if (now < deadline_ms_ &&
      ScheduleTimer(static_cast<UINT>(deadline_ms_ - now))) {
    return true;
  }
  HandleExpiry();
  return true;
}

bool SecureClipboardLease::HasSensitiveFormats() const {
  return ownership_format_ != 0 && history_format_ != 0 &&
         cloud_format_ != 0 && monitor_exclusion_format_ != 0;
}

bool SecureClipboardLease::ClipboardHasOwnership(
    const std::string& ownership_id) const {
  HANDLE data = ::GetClipboardData(ownership_format_);
  if (data == nullptr || ::GlobalSize(data) != ownership_id.size() + 1) {
    return false;
  }
  const auto* value = static_cast<const char*>(::GlobalLock(data));
  if (value == nullptr) {
    return false;
  }
  const bool matches =
      std::memcmp(value, ownership_id.data(), ownership_id.size()) == 0 &&
      value[ownership_id.size()] == '\0';
  ::GlobalUnlock(data);
  return matches;
}

bool SecureClipboardLease::ScheduleTimer(UINT milliseconds) {
  if (timer_active_) {
    ::KillTimer(platform_window_, timer_id_);
  }
  ++timer_id_;
  deadline_ms_ = ::GetTickCount64() + milliseconds;
  timer_active_ =
      ::SetTimer(platform_window_, timer_id_, milliseconds, nullptr) != 0;
  return timer_active_;
}

void SecureClipboardLease::HandleExpiry() {
  if (ownership_id_.empty()) {
    return;
  }
  const std::string expiring_ownership = ownership_id_;
  const SecureClipboardClearStatus status = ClearOwned(expiring_ownership);
  if (status != SecureClipboardClearStatus::kIndeterminate ||
      ownership_id_ != expiring_ownership) {
    return;
  }
  expiry_retry_count_ += 1;
  if (expiry_retry_count_ <= kMaximumExpiryRetries &&
      ScheduleTimer(kExpiryRetryMilliseconds)) {
    return;
  }
  ResetRecord();
}

void SecureClipboardLease::ResetRecord() {
  if (timer_active_) {
    ::KillTimer(platform_window_, timer_id_);
    timer_active_ = false;
  }
  expected_sequence_ = 0;
  ownership_id_.clear();
  expiry_retry_count_ = 0;
}

void SecureClipboardLease::ClearForShutdown() {
  const std::string ownership = ownership_id_;
  if (!ownership.empty()) {
    ClearOwned(ownership);
  }
  ResetRecord();
}
