#include "veracrypt_container_access_channel.h"

#include <bcrypt.h>

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <iomanip>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <flutter/standard_method_codec.h>

namespace {

constexpr char kChannelName[] =
    "app.vocabulary.cipher_vault_toolbox/veracrypt_container_access";
constexpr int64_t kProtocolVersion = 1;
constexpr int64_t kMaximumChunkBytes = 1024 * 1024;
constexpr size_t kLeaseIdBytes = 16;
constexpr size_t kMaximumOpenLeases = 8;
constexpr size_t kMaximumQueuedTasks = 32;

using EncodableValue = flutter::EncodableValue;
using EncodableMap = flutter::EncodableMap;
using MethodResult = flutter::MethodResult<EncodableValue>;

enum class CompletionKind { kPending, kSuccess, kError, kNotImplemented };

struct CapturedCompletion {
  CompletionKind kind = CompletionKind::kPending;
  EncodableValue value;
  std::string error_code;
  std::string error_message;
  std::optional<EncodableValue> error_details;
};

class CapturingMethodResult final : public MethodResult {
 public:
  explicit CapturingMethodResult(
      std::shared_ptr<CapturedCompletion> completion)
      : completion_(std::move(completion)) {}

 protected:
  void SuccessInternal(const EncodableValue* result) override {
    completion_->kind = CompletionKind::kSuccess;
    completion_->value = result == nullptr ? EncodableValue() : *result;
  }

  void ErrorInternal(const std::string& error_code,
                     const std::string& error_message,
                     const EncodableValue* error_details) override {
    completion_->kind = CompletionKind::kError;
    completion_->error_code = error_code;
    completion_->error_message = error_message;
    if (error_details != nullptr) {
      completion_->error_details = *error_details;
    }
  }

  void NotImplementedInternal() override {
    completion_->kind = CompletionKind::kNotImplemented;
  }

 private:
  std::shared_ptr<CapturedCompletion> completion_;
};

struct FileIdentity {
  uint64_t volume_serial = 0;
  FILE_ID_128 file_id{};

  bool operator==(const FileIdentity& other) const {
    return volume_serial == other.volume_serial &&
           ::memcmp(file_id.Identifier, other.file_id.Identifier,
                    sizeof(file_id.Identifier)) == 0;
  }
};

struct Lease {
  HANDLE handle = INVALID_HANDLE_VALUE;
  int64_t original_length = 0;
  FileIdentity identity;
  std::wstring final_path;
};

class ScopedHandle {
 public:
  explicit ScopedHandle(HANDLE handle = INVALID_HANDLE_VALUE)
      : handle_(handle) {}
  ~ScopedHandle() {
    if (handle_ != INVALID_HANDLE_VALUE) {
      ::CloseHandle(handle_);
    }
  }

  ScopedHandle(const ScopedHandle&) = delete;
  ScopedHandle& operator=(const ScopedHandle&) = delete;

  HANDLE get() const { return handle_; }
  HANDLE release() {
    HANDLE result = handle_;
    handle_ = INVALID_HANDLE_VALUE;
    return result;
  }

 private:
  HANDLE handle_;
};

const EncodableValue* MapValue(const EncodableMap& map, const char* key) {
  const auto iterator = map.find(EncodableValue(key));
  return iterator == map.end() ? nullptr : &iterator->second;
}

const EncodableMap* ExactArguments(
    const EncodableValue* arguments,
    std::initializer_list<const char*> expected_keys) {
  if (arguments == nullptr) {
    return nullptr;
  }
  const auto* map = std::get_if<EncodableMap>(arguments);
  if (map == nullptr || map->size() != expected_keys.size()) {
    return nullptr;
  }
  std::set<std::string> expected;
  for (const char* key : expected_keys) {
    expected.emplace(key);
  }
  for (const auto& entry : *map) {
    const auto* key = std::get_if<std::string>(&entry.first);
    if (key == nullptr || expected.erase(*key) != 1) {
      return nullptr;
    }
  }
  return expected.empty() ? map : nullptr;
}

std::optional<int64_t> NonnegativeInteger(const EncodableValue* value) {
  if (value == nullptr) {
    return std::nullopt;
  }
  const std::optional<int64_t> integer = value->TryGetLongValue();
  if (!integer.has_value() || *integer < 0) {
    return std::nullopt;
  }
  return integer;
}

const std::string* StringValue(const EncodableValue* value) {
  return value == nullptr ? nullptr : std::get_if<std::string>(value);
}

const std::vector<uint8_t>* BytesValue(const EncodableValue* value) {
  return value == nullptr ? nullptr
                          : std::get_if<std::vector<uint8_t>>(value);
}

bool HasProtocol(const EncodableMap& arguments) {
  const std::optional<int64_t> version =
      NonnegativeInteger(MapValue(arguments, "protocolVersion"));
  return version.has_value() && *version == kProtocolVersion;
}

EncodableMap Response(
    std::initializer_list<std::pair<const char*, EncodableValue>> fields = {}) {
  EncodableMap response;
  response.emplace(EncodableValue("protocolVersion"),
                   EncodableValue(kProtocolVersion));
  for (const auto& field : fields) {
    response.emplace(EncodableValue(field.first), field.second);
  }
  return response;
}

void Fail(MethodResult* result, const char* code, const char* message) {
  result->Error(code, message);
}

std::optional<std::wstring> Utf8ToWide(const std::string& value) {
  if (value.empty() || value.size() > 32767 || value.find('\0') != std::string::npos) {
    return std::nullopt;
  }
  const int length = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
      static_cast<int>(value.size()), nullptr, 0);
  if (length <= 0) {
    return std::nullopt;
  }
  std::wstring output(static_cast<size_t>(length), L'\0');
  if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), output.data(),
                            length) != length) {
    return std::nullopt;
  }
  return output;
}

bool IsAbsolutePath(const std::wstring& path) {
  const bool drive_path =
      path.size() >= 3 && path[1] == L':' &&
      (path[2] == L'\\' || path[2] == L'/');
  const bool unc_path =
      path.size() >= 3 && (path[0] == L'\\' || path[0] == L'/') &&
      (path[1] == L'\\' || path[1] == L'/') && path[2] != L'?' &&
      path[2] != L'.';
  return drive_path || unc_path;
}

std::optional<std::wstring> FullPath(const std::wstring& path) {
  if (!IsAbsolutePath(path)) {
    return std::nullopt;
  }
  const DWORD required = ::GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
  if (required == 0 || required > 32767) {
    return std::nullopt;
  }
  std::wstring output(required, L'\0');
  const DWORD written = ::GetFullPathNameW(path.c_str(), required,
                                            output.data(), nullptr);
  if (written == 0 || written >= required) {
    return std::nullopt;
  }
  output.resize(written);
  return output;
}

std::wstring StripDevicePrefix(const std::wstring& path) {
  constexpr wchar_t kUncPrefix[] = L"\\\\?\\UNC\\";
  constexpr wchar_t kDevicePrefix[] = L"\\\\?\\";
  if (path.rfind(kUncPrefix, 0) == 0) {
    return L"\\\\" + path.substr((sizeof(kUncPrefix) / sizeof(wchar_t)) - 1);
  }
  if (path.rfind(kDevicePrefix, 0) == 0) {
    return path.substr((sizeof(kDevicePrefix) / sizeof(wchar_t)) - 1);
  }
  return path;
}

std::optional<std::wstring> FinalPath(HANDLE handle) {
  const DWORD flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
  const DWORD required = ::GetFinalPathNameByHandleW(handle, nullptr, 0, flags);
  if (required == 0 || required > 32767) {
    return std::nullopt;
  }
  std::wstring output(required, L'\0');
  const DWORD written = ::GetFinalPathNameByHandleW(
      handle, output.data(), required, flags);
  if (written == 0 || written >= required) {
    return std::nullopt;
  }
  output.resize(written);
  return StripDevicePrefix(output);
}

bool EqualPath(const std::wstring& left, const std::wstring& right) {
  return ::CompareStringOrdinal(left.c_str(), static_cast<int>(left.size()),
                                right.c_str(), static_cast<int>(right.size()),
                                TRUE) == CSTR_EQUAL;
}

std::optional<FileIdentity> ReadIdentity(HANDLE handle) {
  FILE_ID_INFO information{};
  if (!::GetFileInformationByHandleEx(handle, FileIdInfo, &information,
                                      sizeof(information))) {
    return std::nullopt;
  }
  return FileIdentity{information.VolumeSerialNumber, information.FileId};
}

std::optional<int64_t> ReadLength(HANDLE handle) {
  LARGE_INTEGER length{};
  if (!::GetFileSizeEx(handle, &length) || length.QuadPart < 0) {
    return std::nullopt;
  }
  return length.QuadPart;
}

template <typename T>
std::string FixedHex(T value, size_t width) {
  std::ostringstream output;
  output << std::hex << std::nouppercase << std::setfill('0')
         << std::setw(static_cast<int>(width)) << value;
  return output.str();
}

std::string FileIdHex(const FILE_ID_128& file_id) {
  std::ostringstream output;
  output << std::hex << std::nouppercase << std::setfill('0');
  for (const uint8_t byte : file_id.Identifier) {
    output << std::setw(2) << static_cast<unsigned int>(byte);
  }
  return output.str();
}

std::optional<int64_t> ReadModifiedMicrosUtc(HANDLE handle) {
  FILE_BASIC_INFO information{};
  if (!::GetFileInformationByHandleEx(handle, FileBasicInfo, &information,
                                      sizeof(information)) ||
      information.LastWriteTime.QuadPart < 0) {
    return std::nullopt;
  }
  constexpr int64_t kWindowsToUnixEpochMicros = 11644473600000000LL;
  return information.LastWriteTime.QuadPart / 10 -
         kWindowsToUnixEpochMicros;
}

std::optional<std::string> NewLeaseId() {
  std::array<uint8_t, kLeaseIdBytes> bytes{};
  if (::BCryptGenRandom(nullptr, bytes.data(),
                        static_cast<ULONG>(bytes.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
    return std::nullopt;
  }
  std::ostringstream output;
  output << std::hex << std::nouppercase << std::setfill('0');
  for (const uint8_t byte : bytes) {
    output << std::setw(2) << static_cast<unsigned int>(byte);
  }
  return output.str();
}

EncodableMap IdentityFields(const Lease& lease, int64_t modified_micros_utc) {
  return Response({
      {"volumeSerial",
       EncodableValue(FixedHex(lease.identity.volume_serial, 16))},
      {"fileIndex", EncodableValue(FileIdHex(lease.identity.file_id))},
      {"length", EncodableValue(lease.original_length)},
      {"modifiedMicrosUtc", EncodableValue(modified_micros_utc)},
  });
}

bool FinishPendingIo(HANDLE handle, OVERLAPPED* overlapped,
                     HANDLE cancellation_event, DWORD* transferred) {
  if (cancellation_event == nullptr) {
    return ::GetOverlappedResult(handle, overlapped, transferred, TRUE) !=
           FALSE;
  }
  const HANDLE waits[] = {overlapped->hEvent, cancellation_event};
  const DWORD wait_result = ::WaitForMultipleObjects(
      2, waits, FALSE, INFINITE);
  if (wait_result == WAIT_OBJECT_0) {
    return ::GetOverlappedResult(handle, overlapped, transferred, FALSE) !=
           FALSE;
  }
  if (wait_result == WAIT_OBJECT_0 + 1) {
    ::CancelIoEx(handle, overlapped);
    // The OVERLAPPED and event live on this stack, so wait until cancellation
    // has settled before returning and destroying either one.
    ::GetOverlappedResult(handle, overlapped, transferred, TRUE);
    return false;
  }
  // A failed wait must not leave an operation referring to this stack-owned
  // OVERLAPPED structure.
  ::CancelIoEx(handle, overlapped);
  ::GetOverlappedResult(handle, overlapped, transferred, TRUE);
  return false;
}

bool ReadOverlapped(HANDLE handle, int64_t offset, std::vector<uint8_t>* bytes,
                    HANDLE cancellation_event) {
  if (bytes->empty()) {
    return true;
  }
  ScopedHandle event(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (event.get() == nullptr || event.get() == INVALID_HANDLE_VALUE) {
    return false;
  }
  OVERLAPPED overlapped{};
  overlapped.Offset = static_cast<DWORD>(static_cast<uint64_t>(offset));
  overlapped.OffsetHigh =
      static_cast<DWORD>(static_cast<uint64_t>(offset) >> 32);
  overlapped.hEvent = event.get();
  DWORD transferred = 0;
  const BOOL started = ::ReadFile(handle, bytes->data(),
                                  static_cast<DWORD>(bytes->size()),
                                  &transferred, &overlapped);
  if (!started && ::GetLastError() != ERROR_IO_PENDING) {
    return false;
  }
  if (!started && !FinishPendingIo(handle, &overlapped, cancellation_event,
                                   &transferred)) {
    return false;
  }
  return transferred == bytes->size();
}

bool WriteOverlapped(HANDLE handle, int64_t offset,
                     const std::vector<uint8_t>& bytes,
                     HANDLE cancellation_event, DWORD* error_code, DWORD* written) {
  *error_code = ERROR_SUCCESS;
  *written = 0;
  if (bytes.empty()) {
    return true;
  }
  ScopedHandle event(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (event.get() == nullptr || event.get() == INVALID_HANDLE_VALUE) {
    *error_code = ::GetLastError();
    return false;
  }
  OVERLAPPED overlapped{};
  overlapped.Offset = static_cast<DWORD>(static_cast<uint64_t>(offset));
  overlapped.OffsetHigh =
      static_cast<DWORD>(static_cast<uint64_t>(offset) >> 32);
  overlapped.hEvent = event.get();
  DWORD transferred = 0;
  const BOOL started = ::WriteFile(handle, bytes.data(),
                                   static_cast<DWORD>(bytes.size()),
                                   &transferred, &overlapped);
  if (!started && ::GetLastError() != ERROR_IO_PENDING) {
    *error_code = ::GetLastError();
    return false;
  }
  if (!started && !FinishPendingIo(handle, &overlapped, cancellation_event,
                                   &transferred)) {
    *error_code = ::GetLastError();
    return false;
  }
  *written = transferred;
  return transferred == bytes.size();
}

}  // namespace

class VeraCryptContainerAccessChannel::Store {
 public:
  explicit Store(HANDLE cancellation_event)
      : cancellation_event_(cancellation_event) {}

  ~Store() {
    for (auto& entry : leases_) {
      ::CloseHandle(entry.second.handle);
    }
  }

  void Handle(const flutter::MethodCall<EncodableValue>& call,
              std::unique_ptr<MethodResult> result) {
    if (call.method_name() == "negotiate") {
      Negotiate(call.arguments(), result.get());
    } else if (call.method_name() == "openExistingWritable") {
      Open(call.arguments(), result.get());
    } else if (call.method_name() == "readAt") {
      Read(call.arguments(), result.get());
    } else if (call.method_name() == "writeAt") {
      Write(call.arguments(), result.get());
    } else if (call.method_name() == "length") {
      Length(call.arguments(), result.get());
    } else if (call.method_name() == "flush") {
      Flush(call.arguments(), result.get());
    } else if (call.method_name() == "identity") {
      Identity(call.arguments(), result.get());
    } else if (call.method_name() == "close") {
      Close(call.arguments(), result.get());
    } else {
      result->NotImplemented();
    }
  }

 private:
  Lease* ValidLease(const EncodableMap& arguments, MethodResult* result) {
    const std::string* lease_id = StringValue(MapValue(arguments, "leaseId"));
    if (lease_id == nullptr) {
      Fail(result, "invalid_arguments", "A lease id is required.");
      return nullptr;
    }
    const auto iterator = leases_.find(*lease_id);
    if (iterator == leases_.end()) {
      Fail(result, "invalid_lease", "The container access lease is closed.");
      return nullptr;
    }
    Lease& lease = iterator->second;
    const std::optional<FileIdentity> identity = ReadIdentity(lease.handle);
    const std::optional<int64_t> length = ReadLength(lease.handle);
    const std::optional<std::wstring> final_path = FinalPath(lease.handle);
    if (!identity.has_value() || !length.has_value() ||
        !final_path.has_value() || !(*identity == lease.identity) ||
        *length != lease.original_length ||
        !EqualPath(*final_path, lease.final_path)) {
      ::CloseHandle(lease.handle);
      leases_.erase(iterator);
      Fail(result, "lease_invalidated",
           "The container identity or length changed.");
      return nullptr;
    }
    return &lease;
  }

  bool ValidateProtocol(const EncodableMap* arguments, MethodResult* result) {
    if (arguments == nullptr) {
      Fail(result, "invalid_arguments", "Unexpected method arguments.");
      return false;
    }
    if (!HasProtocol(*arguments)) {
      Fail(result, "unsupported_protocol", "Unsupported protocol version.");
      return false;
    }
    return true;
  }

  void Negotiate(const EncodableValue* value, MethodResult* result) {
    const EncodableMap* arguments = ExactArguments(value, {"protocolVersion"});
    if (!ValidateProtocol(arguments, result)) {
      return;
    }
    result->Success(EncodableValue(Response({
        {"supported", EncodableValue(true)},
        {"platform", EncodableValue("windows")},
        {"maximumChunkBytes", EncodableValue(kMaximumChunkBytes)},
        {"identityKind", EncodableValue("windows-volume-file-id-128")},
    })));
  }

  void Open(const EncodableValue* value, MethodResult* result) {
    const EncodableMap* arguments =
        ExactArguments(value, {"protocolVersion", "path"});
    if (!ValidateProtocol(arguments, result)) {
      return;
    }
    if (leases_.size() >= kMaximumOpenLeases) {
      Fail(result, "busy", "Too many container access leases are open.");
      return;
    }
    const std::string* encoded_path = StringValue(MapValue(*arguments, "path"));
    const std::optional<std::wstring> decoded =
        encoded_path == nullptr ? std::nullopt : Utf8ToWide(*encoded_path);
    const std::optional<std::wstring> full =
        decoded.has_value() ? FullPath(*decoded) : std::nullopt;
    if (!full.has_value()) {
      Fail(result, "unsafe_path", "The container path is not a safe absolute path.");
      return;
    }

    ScopedHandle handle(::CreateFileW(
        full->c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT |
            FILE_FLAG_OVERLAPPED | FILE_FLAG_RANDOM_ACCESS,
        nullptr));
    if (handle.get() == INVALID_HANDLE_VALUE) {
      Fail(result, "open_failed", "The container could not be opened for exclusive writing.");
      return;
    }

    BY_HANDLE_FILE_INFORMATION information{};
    const std::optional<std::wstring> final_path = FinalPath(handle.get());
    if (!::GetFileInformationByHandle(handle.get(), &information) ||
        (information.dwFileAttributes &
         (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        !final_path.has_value() || !EqualPath(*full, *final_path)) {
      Fail(result, "unsafe_path",
           "Directories, links, and redirected container paths are rejected.");
      return;
    }
    const std::optional<FileIdentity> identity = ReadIdentity(handle.get());
    const std::optional<int64_t> length = ReadLength(handle.get());
    const std::optional<int64_t> modified_micros_utc =
        ReadModifiedMicrosUtc(handle.get());
    const std::optional<std::string> lease_id = NewLeaseId();
    if (!identity.has_value() || !length.has_value() ||
        !modified_micros_utc.has_value() || !lease_id.has_value()) {
      Fail(result, "open_failed", "The container metadata could not be secured.");
      return;
    }
    Lease lease{handle.release(), *length, *identity, *final_path};
    if (!leases_.emplace(*lease_id, lease).second) {
      ::CloseHandle(lease.handle);
      Fail(result, "open_failed", "A unique container lease could not be created.");
      return;
    }
    result->Success(EncodableValue(Response({
        {"leaseId", EncodableValue(*lease_id)},
        {"length", EncodableValue(*length)},
        {"volumeSerial", EncodableValue(FixedHex(identity->volume_serial, 16))},
        {"fileIndex", EncodableValue(FileIdHex(identity->file_id))},
        {"modifiedMicrosUtc", EncodableValue(*modified_micros_utc)},
    })));
  }

  void Read(const EncodableValue* value, MethodResult* result) {
    const EncodableMap* arguments = ExactArguments(
        value, {"protocolVersion", "leaseId", "offset", "length"});
    if (!ValidateProtocol(arguments, result)) {
      return;
    }
    const std::optional<int64_t> offset =
        NonnegativeInteger(MapValue(*arguments, "offset"));
    const std::optional<int64_t> length =
        NonnegativeInteger(MapValue(*arguments, "length"));
    if (!offset.has_value() || !length.has_value() ||
        *length > kMaximumChunkBytes) {
      Fail(result, "invalid_arguments", "The read range is invalid.");
      return;
    }
    Lease* lease = ValidLease(*arguments, result);
    if (lease == nullptr) {
      return;
    }
    if (*offset > lease->original_length ||
        *length > lease->original_length - *offset) {
      Fail(result, "out_of_bounds", "The read would cross the container boundary.");
      return;
    }
    std::vector<uint8_t> bytes(static_cast<size_t>(*length));
    if (!ReadOverlapped(lease->handle, *offset, &bytes,
                        cancellation_event_)) {
      Fail(result, "read_failed", "The container read did not complete.");
      return;
    }
    result->Success(EncodableValue(Response({{"bytes", EncodableValue(bytes)}})));
  }

  void Write(const EncodableValue* value, MethodResult* result) {
    const EncodableMap* arguments = ExactArguments(
        value, {"protocolVersion", "leaseId", "offset", "bytes"});
    if (!ValidateProtocol(arguments, result)) {
      return;
    }
    const std::optional<int64_t> offset =
        NonnegativeInteger(MapValue(*arguments, "offset"));
    const std::vector<uint8_t>* bytes = BytesValue(MapValue(*arguments, "bytes"));
    if (!offset.has_value() || bytes == nullptr ||
        bytes->size() > static_cast<size_t>(kMaximumChunkBytes)) {
      Fail(result, "invalid_arguments", "The write range is invalid.");
      return;
    }
    Lease* lease = ValidLease(*arguments, result);
    if (lease == nullptr) {
      return;
    }
    if (*offset > lease->original_length ||
        bytes->size() >
            static_cast<uint64_t>(lease->original_length - *offset)) {
      Fail(result, "out_of_bounds", "The write would change the container length.");
      return;
    }
    DWORD write_error = ERROR_SUCCESS;
    DWORD written = 0;
    if (!WriteOverlapped(lease->handle, *offset, *bytes,
                         cancellation_event_, &write_error, &written)) {
      const EncodableValue details(EncodableMap{
          {EncodableValue("offset"), EncodableValue(*offset)},
          {EncodableValue("writtenBytes"), EncodableValue(static_cast<int64_t>(written))},
          {EncodableValue("win32Error"), EncodableValue(static_cast<int64_t>(write_error))},
      });
      result->Error(write_error == ERROR_SUCCESS ? "short_write" : "write_failed",
                    "The container write did not complete.", details);
      return;
    }
    const std::optional<int64_t> after_length = ReadLength(lease->handle);
    if (!after_length.has_value() || *after_length != lease->original_length) {
      Fail(result, "lease_invalidated", "The container length changed during writing.");
      return;
    }
    result->Success(EncodableValue(Response({
        {"writtenBytes", EncodableValue(static_cast<int64_t>(bytes->size()))},
    })));
  }

  void Length(const EncodableValue* value, MethodResult* result) {
    const EncodableMap* arguments =
        ExactArguments(value, {"protocolVersion", "leaseId"});
    if (!ValidateProtocol(arguments, result)) {
      return;
    }
    Lease* lease = ValidLease(*arguments, result);
    if (lease != nullptr) {
      result->Success(EncodableValue(Response(
          {{"length", EncodableValue(lease->original_length)}})));
    }
  }

  void Flush(const EncodableValue* value, MethodResult* result) {
    const EncodableMap* arguments =
        ExactArguments(value, {"protocolVersion", "leaseId"});
    if (!ValidateProtocol(arguments, result)) {
      return;
    }
    Lease* lease = ValidLease(*arguments, result);
    if (lease == nullptr) {
      return;
    }
    if (!::FlushFileBuffers(lease->handle)) {
      Fail(result, "flush_failed", "The container data could not be flushed.");
      return;
    }
    result->Success(EncodableValue(Response()));
  }

  void Identity(const EncodableValue* value, MethodResult* result) {
    const EncodableMap* arguments =
        ExactArguments(value, {"protocolVersion", "leaseId"});
    if (!ValidateProtocol(arguments, result)) {
      return;
    }
    Lease* lease = ValidLease(*arguments, result);
    if (lease != nullptr) {
      const std::optional<int64_t> modified_micros_utc =
          ReadModifiedMicrosUtc(lease->handle);
      if (!modified_micros_utc.has_value()) {
        Fail(result, "lease_invalidated",
             "The container metadata could not be read.");
        return;
      }
      result->Success(
          EncodableValue(IdentityFields(*lease, *modified_micros_utc)));
    }
  }

  void Close(const EncodableValue* value, MethodResult* result) {
    const EncodableMap* arguments =
        ExactArguments(value, {"protocolVersion", "leaseId"});
    if (!ValidateProtocol(arguments, result)) {
      return;
    }
    const std::string* lease_id = StringValue(MapValue(*arguments, "leaseId"));
    if (lease_id == nullptr) {
      Fail(result, "invalid_arguments", "A lease id is required.");
      return;
    }
    const auto iterator = leases_.find(*lease_id);
    const bool was_open = iterator != leases_.end();
    if (was_open) {
      ::CloseHandle(iterator->second.handle);
      leases_.erase(iterator);
    }
    result->Success(EncodableValue(
        Response({{"wasOpen", EncodableValue(was_open)}})));
  }

  HANDLE cancellation_event_ = nullptr;
  std::map<std::string, Lease> leases_;
};

class VeraCryptContainerAccessChannel::Worker {
 public:
  explicit Worker(HWND platform_window)
      : platform_window_(platform_window),
        platform_thread_id_(::GetCurrentThreadId()),
        cancellation_event_(::CreateEventW(nullptr, TRUE, FALSE, nullptr)),
        store_(std::make_unique<Store>(cancellation_event_)),
        worker_thread_([this]() { Run(); }) {}

  ~Worker() {
    stopping_.store(true);
    if (cancellation_event_ != nullptr) {
      ::SetEvent(cancellation_event_);
    }
    {
      std::lock_guard<std::mutex> lock(worker_mutex_);
      worker_tasks_.clear();
    }
    worker_condition_.notify_one();
    if (worker_thread_.joinable()) {
      // Best effort: interrupt a blocking CreateFile/flush or wait before
      // joining. Store destruction below closes every remaining lease.
      ::CancelSynchronousIo(worker_thread_.native_handle());
      worker_thread_.join();
    }
    {
      std::lock_guard<std::mutex> lock(platform_mutex_);
      platform_tasks_.clear();
    }
    store_.reset();
    if (cancellation_event_ != nullptr) {
      ::CloseHandle(cancellation_event_);
      cancellation_event_ = nullptr;
    }
  }

  void Submit(const flutter::MethodCall<EncodableValue>& call,
              std::unique_ptr<MethodResult> result) {
    const std::string method = call.method_name();
    std::shared_ptr<EncodableValue> arguments;
    if (call.arguments() != nullptr) {
      arguments = std::make_shared<EncodableValue>(*call.arguments());
    }
    auto owned_result = std::shared_ptr<MethodResult>(std::move(result));
    auto task = [this, method, arguments = std::move(arguments),
                 owned_result]() mutable {
      auto completion = std::make_shared<CapturedCompletion>();
      try {
        std::unique_ptr<EncodableValue> worker_arguments;
        if (arguments != nullptr) {
          worker_arguments = std::make_unique<EncodableValue>(*arguments);
        }
        flutter::MethodCall<EncodableValue> worker_call(
            method, std::move(worker_arguments));
        store_->Handle(
            worker_call,
            std::make_unique<CapturingMethodResult>(completion));
      } catch (...) {
        completion->kind = CompletionKind::kError;
        completion->error_code = "native_error";
        completion->error_message =
            "The native container operation failed unexpectedly.";
      }
      if (completion->kind == CompletionKind::kPending) {
        completion->kind = CompletionKind::kError;
        completion->error_code = "native_error";
        completion->error_message =
            "The native container operation did not complete.";
      }
      QueuePlatformTask([owned_result, completion]() {
        Complete(owned_result, *completion);
      });
    };

    bool accepted = false;
    {
      std::lock_guard<std::mutex> lock(worker_mutex_);
      if (!stopping_.load() && worker_tasks_.size() < kMaximumQueuedTasks) {
        worker_tasks_.push_back(std::move(task));
        accepted = true;
      }
    }
    if (!accepted) {
      CapturedCompletion completion;
      completion.kind = CompletionKind::kError;
      completion.error_code = "busy";
      completion.error_message =
          "The native container access queue is full.";
      Complete(owned_result, completion);
      return;
    }
    worker_condition_.notify_one();
  }

  void DrainPlatformTasks() {
    if (::GetCurrentThreadId() != platform_thread_id_) {
      return;
    }
    std::deque<std::function<void()>> tasks;
    {
      std::lock_guard<std::mutex> lock(platform_mutex_);
      tasks.swap(platform_tasks_);
    }
    while (!tasks.empty()) {
      auto task = std::move(tasks.front());
      tasks.pop_front();
      task();
    }
  }

 private:
  static void Complete(const std::shared_ptr<MethodResult>& result,
                       const CapturedCompletion& completion) {
    switch (completion.kind) {
      case CompletionKind::kSuccess:
        result->Success(completion.value);
        return;
      case CompletionKind::kError:
        if (completion.error_details.has_value()) {
          result->Error(completion.error_code, completion.error_message,
                        *completion.error_details);
        } else {
          result->Error(completion.error_code, completion.error_message);
        }
        return;
      case CompletionKind::kNotImplemented:
        result->NotImplemented();
        return;
      case CompletionKind::kPending:
        result->Error("native_error",
                      "The native container operation did not complete.");
        return;
    }
  }

  void Run() {
    for (;;) {
      std::function<void()> task;
      {
        std::unique_lock<std::mutex> lock(worker_mutex_);
        worker_condition_.wait(lock, [this]() {
          return stopping_.load() || !worker_tasks_.empty();
        });
        if (stopping_.load()) {
          return;
        }
        task = std::move(worker_tasks_.front());
        worker_tasks_.pop_front();
      }
      task();
    }
  }

  void QueuePlatformTask(std::function<void()> task) {
    bool needs_dispatch = false;
    {
      std::lock_guard<std::mutex> lock(platform_mutex_);
      if (stopping_.load()) {
        return;
      }
      needs_dispatch = platform_tasks_.empty();
      platform_tasks_.push_back(std::move(task));
    }
    if (!needs_dispatch) {
      return;
    }
    if (!::PostMessageW(platform_window_, kPlatformDispatchMessage, 0, 0)) {
      ::SendNotifyMessageW(platform_window_, kPlatformDispatchMessage, 0, 0);
    }
  }

  HWND platform_window_ = nullptr;
  DWORD platform_thread_id_ = 0;
  HANDLE cancellation_event_ = nullptr;
  std::unique_ptr<Store> store_;
  std::atomic<bool> stopping_{false};
  std::mutex worker_mutex_;
  std::condition_variable worker_condition_;
  std::deque<std::function<void()>> worker_tasks_;
  std::mutex platform_mutex_;
  std::deque<std::function<void()>> platform_tasks_;
  std::thread worker_thread_;
};

VeraCryptContainerAccessChannel::VeraCryptContainerAccessChannel(
    flutter::BinaryMessenger* messenger, HWND platform_window)
    : worker_(std::make_unique<Worker>(platform_window)),
      channel_(std::make_unique<flutter::MethodChannel<EncodableValue>>(
          messenger, kChannelName,
          &flutter::StandardMethodCodec::GetInstance())) {
  channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<EncodableValue>& call,
             std::unique_ptr<MethodResult> result) {
        worker_->Submit(call, std::move(result));
      });
}

VeraCryptContainerAccessChannel::~VeraCryptContainerAccessChannel() {
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
  }
  worker_.reset();
}

void VeraCryptContainerAccessChannel::DrainPlatformTasks() {
  if (worker_) {
    worker_->DrainPlatformTasks();
  }
}
