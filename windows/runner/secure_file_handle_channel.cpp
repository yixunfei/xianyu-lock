#include "secure_file_handle_channel.h"

#include <windows.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <winternl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <condition_variable>
#include <cstdint>
#include <cwctype>
#include <deque>
#include <functional>
#include <initializer_list>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <flutter/method_call.h>
#include <flutter/method_result.h>
#include <flutter/standard_method_codec.h>

namespace {

constexpr int32_t kProtocolVersion = 1;
constexpr int64_t kMaximumChunkBytes = 64 * 1024;
constexpr int64_t kMaximumFileBytes = 16 * 1024 * 1024;
constexpr size_t kMaximumOpenHandles = 4;
constexpr size_t kMaximumQueuedTasks = 8;
constexpr size_t kMaximumPathCodeUnits = 4096;
constexpr size_t kHandleIdBytes = 32;
constexpr size_t kMinimumOpaqueIdLength = 22;
constexpr size_t kMaximumOpaqueIdLength = 128;
constexpr ULONG kTrustedDirectoryShareAccess =
    FILE_SHARE_READ | FILE_SHARE_WRITE;
constexpr ULONG kObjDontReparse = 0x00001000UL;
constexpr ULONG kFileDispositionFlagDelete = 0x00000001UL;
constexpr ULONG kFileDispositionFlagPosixSemantics = 0x00000002UL;
constexpr ULONG kFileDispositionFlagIgnoreReadonly = 0x00000010UL;
constexpr FILE_INFO_BY_HANDLE_CLASS kFileDispositionInfoEx =
    static_cast<FILE_INFO_BY_HANDLE_CLASS>(21);

constexpr NTSTATUS kStatusObjectNameNotFound =
    static_cast<NTSTATUS>(0xC0000034L);
constexpr NTSTATUS kStatusObjectNameCollision =
    static_cast<NTSTATUS>(0xC0000035L);
constexpr NTSTATUS kStatusObjectPathNotFound =
    static_cast<NTSTATUS>(0xC000003AL);
constexpr NTSTATUS kStatusDeletePending =
    static_cast<NTSTATUS>(0xC0000056L);
constexpr NTSTATUS kStatusReparsePointEncountered =
    static_cast<NTSTATUS>(0xC000050BL);

using NtCreateFileFunction = NTSTATUS(NTAPI*)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER,
    ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
using NtSetInformationFileFunction = NTSTATUS(NTAPI*)(
    HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS);

constexpr FILE_INFORMATION_CLASS kFileRenameInformation =
    static_cast<FILE_INFORMATION_CLASS>(10);
constexpr NTSTATUS kStatusObjectNameExists =
    static_cast<NTSTATUS>(0x40000000L);

struct FileDispositionInformationExLocal {
  ULONG flags;
};

struct ScopedHandle {
  ScopedHandle() = default;
  explicit ScopedHandle(HANDLE value) : value(value) {}
  ~ScopedHandle() { Reset(); }

  ScopedHandle(const ScopedHandle&) = delete;
  ScopedHandle& operator=(const ScopedHandle&) = delete;

  ScopedHandle(ScopedHandle&& other) noexcept : value(other.Release()) {}
  ScopedHandle& operator=(ScopedHandle&& other) noexcept {
    if (this != &other) {
      Reset(other.Release());
    }
    return *this;
  }

  bool IsValid() const {
    return value != nullptr && value != INVALID_HANDLE_VALUE;
  }
  HANDLE Get() const { return value; }
  HANDLE Release() {
    HANDLE released = value;
    value = INVALID_HANDLE_VALUE;
    return released;
  }
  void Reset(HANDLE next = INVALID_HANDLE_VALUE) {
    if (IsValid()) {
      ::CloseHandle(value);
    }
    value = next;
  }

  HANDLE value = INVALID_HANDLE_VALUE;
};

struct TrustedPath {
  std::vector<std::wstring> parents;
  std::wstring leaf;
};

struct FileIdentity {
  uint64_t volume_serial = 0;
  FILE_ID_128 file_id{};
};

struct FileState {
  FileIdentity identity;
  int64_t length = -1;
};

struct OwnedOpenFile {
  HANDLE handle = INVALID_HANDLE_VALUE;
  TrustedPath path;
  FileIdentity identity;
  int64_t maximum_bytes = 0;
  int64_t offset = 0;
};

struct BoundFile {
  HANDLE handle = INVALID_HANDLE_VALUE;
  TrustedPath path;
  FileIdentity identity;
  int64_t length = 0;
};

enum class RelativeOpenResult { kOpened, kNotFound, kConflict, kUnavailable };
enum class RenameResult {
  kRenamedDurable,
  kRenamedIndeterminate,
  kConflict,
  kSourceChanged,
  kUnavailable,
};
enum class UnlinkResult {
  kUnlinkedDurable,
  kUnlinkedIndeterminate,
  kSourceChanged,
  kUnavailable,
};

bool NtSucceeded(NTSTATUS status) { return status >= 0; }

bool SameIdentity(const FileIdentity& left, const FileIdentity& right) {
  return left.volume_serial == right.volume_serial &&
         ::memcmp(&left.file_id, &right.file_id, sizeof(FILE_ID_128)) == 0;
}

bool EqualCaseInsensitive(const std::wstring& left,
                          const std::wstring& right) {
  if (left.size() != right.size()) {
    return false;
  }
  return ::CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
                                right.data(), static_cast<int>(right.size()),
                                TRUE) == CSTR_EQUAL;
}

bool SameComponents(const std::vector<std::wstring>& left,
                    const std::vector<std::wstring>& right) {
  if (left.size() != right.size()) {
    return false;
  }
  for (size_t index = 0; index < left.size(); ++index) {
    if (!EqualCaseInsensitive(left[index], right[index])) {
      return false;
    }
  }
  return true;
}

std::optional<std::wstring> Utf16FromUtf8Strict(const std::string& value) {
  if (value.empty() ||
      value.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
    return std::nullopt;
  }
  const int required = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
      nullptr, 0);
  if (required <= 0 || static_cast<size_t>(required) > kMaximumPathCodeUnits) {
    return std::nullopt;
  }
  std::wstring converted(static_cast<size_t>(required), L'\0');
  if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), converted.data(),
                            required) != required) {
    return std::nullopt;
  }
  return converted;
}

std::optional<std::wstring> CanonicalAbsolutePath(const std::wstring& value) {
  if (value.empty() || value.size() > kMaximumPathCodeUnits ||
      value.find(L'/') != std::wstring::npos ||
      value.rfind(L"\\\\?\\", 0) == 0 || value.rfind(L"\\\\.\\", 0) == 0 ||
      value.rfind(L"\\\\", 0) == 0) {
    return std::nullopt;
  }
  const DWORD required = ::GetFullPathNameW(value.c_str(), 0, nullptr, nullptr);
  if (required == 0 || required > kMaximumPathCodeUnits + 1) {
    return std::nullopt;
  }
  std::vector<wchar_t> buffer(static_cast<size_t>(required));
  const DWORD written = ::GetFullPathNameW(value.c_str(), required,
                                           buffer.data(), nullptr);
  if (written == 0 || written >= required) {
    return std::nullopt;
  }
  std::wstring canonical(buffer.data(), written);
  if (!EqualCaseInsensitive(canonical, value)) {
    return std::nullopt;
  }
  return canonical;
}

bool IsReservedDeviceStem(const std::wstring& component) {
  const size_t dot = component.find(L'.');
  std::wstring stem = component.substr(0, dot);
  std::transform(stem.begin(), stem.end(), stem.begin(),
                 [](wchar_t value) { return std::towupper(value); });
  if (stem == L"CON" || stem == L"PRN" || stem == L"AUX" ||
      stem == L"NUL") {
    return true;
  }
  if (stem.size() == 4 &&
      (stem.rfind(L"COM", 0) == 0 || stem.rfind(L"LPT", 0) == 0) &&
      stem[3] >= L'1' && stem[3] <= L'9') {
    return true;
  }
  return false;
}

bool IsSafeComponent(const std::wstring& value) {
  if (value.empty() || value == L"." || value == L".." ||
      value.size() > 255 || value.back() == L'.' ||
      std::iswspace(value.back()) != 0 || IsReservedDeviceStem(value)) {
    return false;
  }
  for (wchar_t code_unit : value) {
    if (code_unit < 0x20 || code_unit == L'<' || code_unit == L'>' ||
        code_unit == L':' || code_unit == L'"' || code_unit == L'/' ||
        code_unit == L'\\' || code_unit == L'|' || code_unit == L'?' ||
        code_unit == L'*' || (code_unit >= 0x202A && code_unit <= 0x202E) ||
        (code_unit >= 0x2066 && code_unit <= 0x2069) ||
        (code_unit >= 0xD800 && code_unit <= 0xDFFF)) {
      return false;
    }
  }
  return true;
}

std::optional<std::pair<std::wstring, std::vector<std::wstring>>>
SplitDriveAbsolute(const std::wstring& path) {
  if (path.size() < 3 || !std::iswalpha(path[0]) || path[1] != L':' ||
      path[2] != L'\\') {
    return std::nullopt;
  }
  std::wstring drive_root = path.substr(0, 3);
  std::vector<std::wstring> components;
  size_t start = 3;
  while (start < path.size()) {
    const size_t separator = path.find(L'\\', start);
    const size_t end = separator == std::wstring::npos ? path.size() : separator;
    const std::wstring component = path.substr(start, end - start);
    if (!IsSafeComponent(component)) {
      return std::nullopt;
    }
    components.push_back(component);
    if (separator == std::wstring::npos) {
      break;
    }
    start = separator + 1;
    if (start == path.size()) {
      return std::nullopt;
    }
  }
  return std::make_pair(std::move(drive_root), std::move(components));
}

std::wstring SanitizeDirectoryName(std::wstring value) {
  for (wchar_t& code_unit : value) {
    if (code_unit == L'<' || code_unit == L'>' || code_unit == L':' ||
        code_unit == L'"' || code_unit == L'/' || code_unit == L'\\' ||
        code_unit == L'|' || code_unit == L'?' || code_unit == L'*') {
      code_unit = L'_';
    }
  }
  while (!value.empty() && std::iswspace(value.back()) != 0) {
    value.pop_back();
  }
  while (!value.empty() && value.back() == L'.') {
    value.pop_back();
  }
  if (value.size() > 255) {
    value.resize(255);
  }
  return value;
}

std::optional<std::wstring> QueryVersionString(const wchar_t* key) {
  std::array<wchar_t, 32768> module_path{};
  const DWORD module_length = ::GetModuleFileNameW(
      nullptr, module_path.data(), static_cast<DWORD>(module_path.size()));
  if (module_length == 0 || module_length >= module_path.size()) {
    return std::nullopt;
  }
  DWORD ignored = 0;
  const DWORD version_size =
      ::GetFileVersionInfoSizeW(module_path.data(), &ignored);
  if (version_size == 0) {
    return std::nullopt;
  }
  std::vector<uint8_t> version(version_size);
  if (!::GetFileVersionInfoW(module_path.data(), 0, version_size,
                             version.data())) {
    return std::nullopt;
  }
  for (const wchar_t* encoding : {L"04e4", L"04b0"}) {
    std::wstring query = L"\\StringFileInfo\\0409";
    query.append(encoding).append(L"\\").append(key);
    void* raw_value = nullptr;
    UINT raw_length = 0;
    if (::VerQueryValueW(version.data(), query.c_str(), &raw_value,
                         &raw_length) &&
        raw_value != nullptr && raw_length > 1) {
      const auto* text = static_cast<const wchar_t*>(raw_value);
      std::wstring sanitized = SanitizeDirectoryName(text);
      if (!sanitized.empty()) {
        return sanitized;
      }
    }
  }
  return std::nullopt;
}

std::optional<std::wstring> ExecutableStem() {
  std::array<wchar_t, 32768> module_path{};
  const DWORD module_length = ::GetModuleFileNameW(
      nullptr, module_path.data(), static_cast<DWORD>(module_path.size()));
  if (module_length == 0 || module_length >= module_path.size()) {
    return std::nullopt;
  }
  std::wstring value(module_path.data(), module_length);
  const size_t separator = value.find_last_of(L"\\/");
  if (separator != std::wstring::npos) {
    value.erase(0, separator + 1);
  }
  const size_t extension = value.find_last_of(L'.');
  if (extension != std::wstring::npos) {
    value.resize(extension);
  }
  value = SanitizeDirectoryName(value);
  return value.empty() ? std::nullopt
                       : std::optional<std::wstring>(std::move(value));
}

std::optional<std::wstring> ApplicationSupportRootPath() {
  PWSTR roaming_raw = nullptr;
  if (FAILED(::SHGetKnownFolderPath(FOLDERID_RoamingAppData, KF_FLAG_DEFAULT,
                                    nullptr, &roaming_raw)) ||
      roaming_raw == nullptr) {
    return std::nullopt;
  }
  std::wstring root(roaming_raw);
  ::CoTaskMemFree(roaming_raw);
  std::optional<std::wstring> product = QueryVersionString(L"ProductName");
  if (!product.has_value()) {
    product = ExecutableStem();
  }
  if (!product.has_value() || product->empty()) {
    return std::nullopt;
  }
  const std::optional<std::wstring> company = QueryVersionString(L"CompanyName");
  if (!root.empty() && root.back() != L'\\') {
    root.push_back(L'\\');
  }
  if (company.has_value() && !company->empty()) {
    root.append(*company).push_back(L'\\');
  }
  root.append(*product);
  return CanonicalAbsolutePath(root);
}

NtCreateFileFunction LoadNtCreateFile() {
  const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
  if (ntdll == nullptr) {
    return nullptr;
  }
  return reinterpret_cast<NtCreateFileFunction>(
      ::GetProcAddress(ntdll, "NtCreateFile"));
}

NtSetInformationFileFunction LoadNtSetInformationFile() {
  const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
  if (ntdll == nullptr) {
    return nullptr;
  }
  return reinterpret_cast<NtSetInformationFileFunction>(
      ::GetProcAddress(ntdll, "NtSetInformationFile"));
}

RelativeOpenResult NtOpenRelative(NtCreateFileFunction nt_create_file,
                                  HANDLE parent,
                                  const std::wstring& component,
                                  ACCESS_MASK access,
                                  ULONG share_access,
                                  ULONG create_disposition,
                                  ULONG create_options,
                                  ScopedHandle* output) {
  if (nt_create_file == nullptr || !IsSafeComponent(component) ||
      component.size() >
          static_cast<size_t>(std::numeric_limits<USHORT>::max() /
                              sizeof(wchar_t))) {
    return RelativeOpenResult::kUnavailable;
  }
  UNICODE_STRING name{};
  name.Length = static_cast<USHORT>(component.size() * sizeof(wchar_t));
  name.MaximumLength = name.Length;
  name.Buffer = const_cast<PWSTR>(component.data());
  OBJECT_ATTRIBUTES attributes{};
  attributes.Length = sizeof(attributes);
  attributes.RootDirectory = parent;
  attributes.ObjectName = &name;
  attributes.Attributes = OBJ_CASE_INSENSITIVE | kObjDontReparse;
  IO_STATUS_BLOCK io_status{};
  HANDLE opened = INVALID_HANDLE_VALUE;
  const NTSTATUS status = nt_create_file(
      &opened, access, &attributes, &io_status, nullptr, FILE_ATTRIBUTE_NORMAL,
      share_access, create_disposition,
      create_options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
      nullptr, 0);
  if (!NtSucceeded(status)) {
    if (status == kStatusObjectNameNotFound ||
        status == kStatusObjectPathNotFound || status == kStatusDeletePending) {
      return RelativeOpenResult::kNotFound;
    }
    if (status == kStatusObjectNameCollision ||
        status == kStatusReparsePointEncountered) {
      return RelativeOpenResult::kConflict;
    }
    return RelativeOpenResult::kUnavailable;
  }
  output->Reset(opened);
  return RelativeOpenResult::kOpened;
}

bool ReadRegularFileState(HANDLE handle, FileState* output) {
  FILE_ATTRIBUTE_TAG_INFO attributes{};
  FILE_STANDARD_INFO standard{};
  FILE_ID_INFO identity{};
  if (!::GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &attributes,
                                      sizeof(attributes)) ||
      !::GetFileInformationByHandleEx(handle, FileStandardInfo, &standard,
                                      sizeof(standard)) ||
      !::GetFileInformationByHandleEx(handle, FileIdInfo, &identity,
                                      sizeof(identity)) ||
      (attributes.FileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT |
        FILE_ATTRIBUTE_DEVICE)) != 0 ||
      standard.EndOfFile.QuadPart < 0) {
    return false;
  }
  output->identity.volume_serial = identity.VolumeSerialNumber;
  output->identity.file_id = identity.FileId;
  output->length = standard.EndOfFile.QuadPart;
  return true;
}

bool IsPlainDirectory(HANDLE handle) {
  FILE_ATTRIBUTE_TAG_INFO attributes{};
  return ::GetFileInformationByHandleEx(handle, FileAttributeTagInfo,
                                        &attributes, sizeof(attributes)) &&
         (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
         (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool IsValidOpaqueId(const std::string& value) {
  if (value.size() < kMinimumOpaqueIdLength ||
      value.size() > kMaximumOpaqueIdLength) {
    return false;
  }
  return std::all_of(value.begin(), value.end(), [](unsigned char value) {
    return std::isalnum(value) != 0 || value == '-' || value == '_';
  });
}

bool IsValidSha256Hex(const std::string& value) {
  return value.size() == 64 &&
         std::all_of(value.begin(), value.end(), [](unsigned char code_unit) {
           return (code_unit >= '0' && code_unit <= '9') ||
                  (code_unit >= 'a' && code_unit <= 'f');
         });
}

std::string HexEncode(const std::array<uint8_t, 32>& bytes) {
  constexpr char kHex[] = "0123456789abcdef";
  std::string output(bytes.size() * 2, '\0');
  for (size_t index = 0; index < bytes.size(); ++index) {
    output[index * 2] = kHex[bytes[index] >> 4];
    output[index * 2 + 1] = kHex[bytes[index] & 0x0F];
  }
  return output;
}

std::string Base64UrlEncode(const std::array<uint8_t, kHandleIdBytes>& bytes) {
  constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string output;
  output.reserve((bytes.size() * 4 + 2) / 3);
  size_t index = 0;
  while (index + 3 <= bytes.size()) {
    const uint32_t value = (static_cast<uint32_t>(bytes[index]) << 16) |
                           (static_cast<uint32_t>(bytes[index + 1]) << 8) |
                           static_cast<uint32_t>(bytes[index + 2]);
    output.push_back(kAlphabet[(value >> 18) & 0x3F]);
    output.push_back(kAlphabet[(value >> 12) & 0x3F]);
    output.push_back(kAlphabet[(value >> 6) & 0x3F]);
    output.push_back(kAlphabet[value & 0x3F]);
    index += 3;
  }
  const size_t remaining = bytes.size() - index;
  if (remaining == 1) {
    const uint32_t value = static_cast<uint32_t>(bytes[index]) << 16;
    output.push_back(kAlphabet[(value >> 18) & 0x3F]);
    output.push_back(kAlphabet[(value >> 12) & 0x3F]);
  } else if (remaining == 2) {
    const uint32_t value = (static_cast<uint32_t>(bytes[index]) << 16) |
                           (static_cast<uint32_t>(bytes[index + 1]) << 8);
    output.push_back(kAlphabet[(value >> 18) & 0x3F]);
    output.push_back(kAlphabet[(value >> 12) & 0x3F]);
    output.push_back(kAlphabet[(value >> 6) & 0x3F]);
  }
  return output;
}

flutter::EncodableMap ResponseMap(
    std::initializer_list<std::pair<const char*, flutter::EncodableValue>>
        fields) {
  flutter::EncodableMap output;
  output.emplace(flutter::EncodableValue("protocolVersion"),
                 flutter::EncodableValue(kProtocolVersion));
  for (const auto& field : fields) {
    output.emplace(flutter::EncodableValue(field.first), field.second);
  }
  return output;
}

std::optional<flutter::EncodableValue> UnavailableResponseForMethod(
    const std::string& method) {
  if (method == "getCapabilities") {
    return flutter::EncodableValue(ResponseMap({
        {"supported", flutter::EncodableValue(false)},
        {"maximumChunkBytes", flutter::EncodableValue(kMaximumChunkBytes)},
        {"maximumFileBytes", flutter::EncodableValue(kMaximumFileBytes)},
    }));
  }
  if (method == "createExclusive") {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue("unavailable")},
        {"handleId", flutter::EncodableValue()},
    }));
  }
  if (method == "write") {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue("unavailable")},
        {"writtenBytes", flutter::EncodableValue(int64_t{0})},
    }));
  }
  if (method == "finalize") {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue("unavailable")},
        {"length", flutter::EncodableValue(int64_t{0})},
        {"sealedId", flutter::EncodableValue()},
    }));
  }
  if (method == "abort" || method == "releaseFinalized" ||
      method == "releaseCaptured") {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue("unavailable")},
    }));
  }
  if (method == "renameFinalizedNoReplace" ||
      method == "renameCapturedNoReplace" || method == "unlinkCaptured") {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue("unavailable")},
        {"consumed", flutter::EncodableValue(false)},
    }));
  }
  if (method == "captureExisting" || method == "captureExistingMetadata") {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue("unavailable")},
        {"captureId", flutter::EncodableValue()},
    }));
  }
  return std::nullopt;
}

const flutter::EncodableValue* MapValue(const flutter::EncodableMap& map,
                                        const char* key) {
  const auto iterator = map.find(flutter::EncodableValue(key));
  return iterator == map.end() ? nullptr : &iterator->second;
}

const flutter::EncodableMap* ExactArguments(
    const flutter::EncodableValue* arguments,
    std::initializer_list<const char*> expected_keys) {
  if (arguments == nullptr) {
    return nullptr;
  }
  const auto* map = std::get_if<flutter::EncodableMap>(arguments);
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

std::optional<int64_t> ExactNonnegativeInt(
    const flutter::EncodableValue* value) {
  if (value == nullptr) {
    return std::nullopt;
  }
  const std::optional<int64_t> integer = value->TryGetLongValue();
  if (!integer.has_value() || *integer < 0) {
    return std::nullopt;
  }
  return integer;
}

const std::string* ExactString(const flutter::EncodableValue* value) {
  return value == nullptr ? nullptr : std::get_if<std::string>(value);
}

const std::vector<uint8_t>* ExactBytes(const flutter::EncodableValue* value) {
  return value == nullptr ? nullptr
                          : std::get_if<std::vector<uint8_t>>(value);
}

bool ValidateCommon(const flutter::EncodableMap& arguments) {
  const std::optional<int64_t> protocol =
      ExactNonnegativeInt(MapValue(arguments, "protocolVersion"));
  const std::string* request_id =
      ExactString(MapValue(arguments, "requestId"));
  return protocol.has_value() && *protocol == kProtocolVersion &&
         request_id != nullptr && IsValidOpaqueId(*request_id);
}

}  // namespace

class SecureFileHandleChannel::Store {
 public:
  Store()
      : nt_create_file_(LoadNtCreateFile()),
        nt_set_information_file_(LoadNtSetInformationFile()) {}

  ~Store() {
    for (auto& entry : open_files_) {
      DeleteByHandle(entry.second.handle);
      ::CloseHandle(entry.second.handle);
    }
    for (auto& entry : sealed_files_) {
      ::CloseHandle(entry.second.handle);
    }
    for (auto& entry : captured_files_) {
      ::CloseHandle(entry.second.handle);
    }
    if (trusted_root_ != INVALID_HANDLE_VALUE) {
      ::CloseHandle(trusted_root_);
    }
  }

  std::optional<flutter::EncodableValue> Handle(
      const std::string& method,
      const flutter::EncodableValue* arguments) {
    if (method == "getCapabilities") {
      return Capabilities(arguments);
    }
    if (method == "createExclusive") {
      return CreateExclusive(arguments);
    }
    if (method == "write") {
      return Write(arguments);
    }
    if (method == "finalize") {
      return Finalize(arguments);
    }
    if (method == "abort") {
      return Abort(arguments);
    }
    if (method == "renameFinalizedNoReplace") {
      return RenameFinalized(arguments);
    }
    if (method == "releaseFinalized") {
      return ReleaseFinalized(arguments);
    }
    if (method == "captureExisting") {
      return CaptureExisting(arguments, true);
    }
    if (method == "captureExistingMetadata") {
      return CaptureExisting(arguments, false);
    }
    if (method == "renameCapturedNoReplace") {
      return RenameCaptured(arguments);
    }
    if (method == "unlinkCaptured") {
      return UnlinkCaptured(arguments);
    }
    if (method == "releaseCaptured") {
      return ReleaseCaptured(arguments);
    }
    return std::nullopt;
  }

 private:
  flutter::EncodableValue Capabilities(
      const flutter::EncodableValue* raw_arguments) {
    const flutter::EncodableMap* arguments = ExactArguments(
        raw_arguments, {"protocolVersion", "requestId"});
    const bool supported = arguments != nullptr && ValidateCommon(*arguments) &&
                           nt_create_file_ != nullptr &&
                           nt_set_information_file_ != nullptr;
    return flutter::EncodableValue(ResponseMap({
        {"supported", flutter::EncodableValue(supported)},
        {"maximumChunkBytes", flutter::EncodableValue(kMaximumChunkBytes)},
        {"maximumFileBytes", flutter::EncodableValue(kMaximumFileBytes)},
    }));
  }

  flutter::EncodableValue OpenResponse(const char* status,
                                        const std::string* handle_id) const {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue(status)},
        {"handleId", handle_id == nullptr
                         ? flutter::EncodableValue()
                         : flutter::EncodableValue(*handle_id)},
    }));
  }

  flutter::EncodableValue WriteResponse(const char* status,
                                         int64_t written_bytes) const {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue(status)},
        {"writtenBytes", flutter::EncodableValue(written_bytes)},
    }));
  }

  flutter::EncodableValue FinalizeResponse(const char* status, int64_t length,
                                            const std::string* sealed_id =
                                                nullptr) const {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue(status)},
        {"length", flutter::EncodableValue(length)},
        {"sealedId", sealed_id == nullptr
                         ? flutter::EncodableValue()
                         : flutter::EncodableValue(*sealed_id)},
    }));
  }

  flutter::EncodableValue StatusResponse(const char* status) const {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue(status)},
    }));
  }

  flutter::EncodableValue RenameResponse(const char* status,
                                           bool consumed) const {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue(status)},
        {"consumed", flutter::EncodableValue(consumed)},
    }));
  }

  flutter::EncodableValue CaptureResponse(const char* status,
                                           const std::string* capture_id) const {
    return flutter::EncodableValue(ResponseMap({
        {"status", flutter::EncodableValue(status)},
        {"captureId", capture_id == nullptr
                          ? flutter::EncodableValue()
                          : flutter::EncodableValue(*capture_id)},
    }));
  }

  size_t BoundHandleCount() const {
    return open_files_.size() + sealed_files_.size() + captured_files_.size();
  }

  bool EnsureTrustedRoot() {
    if (trusted_root_ != INVALID_HANDLE_VALUE) {
      return true;
    }
    const std::optional<std::wstring> root_path = ApplicationSupportRootPath();
    if (!root_path.has_value()) {
      return false;
    }
    const auto split = SplitDriveAbsolute(*root_path);
    if (!split.has_value() || split->second.empty()) {
      return false;
    }
    ScopedHandle current(::CreateFileW(
        split->first.c_str(), FILE_LIST_DIRECTORY | FILE_TRAVERSE |
                                  FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        kTrustedDirectoryShareAccess, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!current.IsValid() || !IsPlainDirectory(current.Get())) {
      return false;
    }
    for (const std::wstring& component : split->second) {
      ScopedHandle next;
      if (NtOpenRelative(nt_create_file_, current.Get(), component,
                         FILE_LIST_DIRECTORY | FILE_TRAVERSE |
                             FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                          kTrustedDirectoryShareAccess, FILE_OPEN,
                         FILE_DIRECTORY_FILE, &next) !=
              RelativeOpenResult::kOpened ||
          !IsPlainDirectory(next.Get())) {
        return false;
      }
      current = std::move(next);
    }
    trusted_root_path_ = *root_path;
    trusted_root_ = current.Release();
    return true;
  }

  bool ResolveTrustedPath(const std::string& raw_path, TrustedPath* output) {
    const std::optional<std::wstring> decoded = Utf16FromUtf8Strict(raw_path);
    if (!decoded.has_value()) {
      return false;
    }
    const std::optional<std::wstring> canonical = CanonicalAbsolutePath(*decoded);
    if (!canonical.has_value() || !EnsureTrustedRoot() ||
        canonical->size() <= trusted_root_path_.size() + 1 ||
        !EqualCaseInsensitive(canonical->substr(0, trusted_root_path_.size()),
                              trusted_root_path_) ||
        (*canonical)[trusted_root_path_.size()] != L'\\') {
      return false;
    }
    const std::wstring relative =
        canonical->substr(trusted_root_path_.size() + 1);
    std::vector<std::wstring> components;
    size_t start = 0;
    while (start < relative.size()) {
      const size_t separator = relative.find(L'\\', start);
      const size_t end =
          separator == std::wstring::npos ? relative.size() : separator;
      const std::wstring component = relative.substr(start, end - start);
      if (!IsSafeComponent(component)) {
        return false;
      }
      components.push_back(component);
      if (separator == std::wstring::npos) {
        break;
      }
      start = separator + 1;
      if (start == relative.size()) {
        return false;
      }
    }
    if (components.empty()) {
      return false;
    }
    output->leaf = std::move(components.back());
    components.pop_back();
    output->parents = std::move(components);
    return true;
  }

  bool OpenTrustedParent(const TrustedPath& path, ScopedHandle* output) {
    if (!EnsureTrustedRoot()) {
      return false;
    }
    HANDLE duplicate = INVALID_HANDLE_VALUE;
    if (!::DuplicateHandle(::GetCurrentProcess(), trusted_root_,
                           ::GetCurrentProcess(), &duplicate, 0, FALSE,
                           DUPLICATE_SAME_ACCESS)) {
      return false;
    }
    ScopedHandle current(duplicate);
    for (const std::wstring& component : path.parents) {
      ScopedHandle next;
      if (NtOpenRelative(nt_create_file_, current.Get(), component,
                         FILE_LIST_DIRECTORY | FILE_TRAVERSE |
                             FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                          kTrustedDirectoryShareAccess, FILE_OPEN,
                         FILE_DIRECTORY_FILE, &next) !=
              RelativeOpenResult::kOpened ||
          !IsPlainDirectory(next.Get())) {
        return false;
      }
      current = std::move(next);
    }
    *output = std::move(current);
    return true;
  }

  RelativeOpenResult OpenTrustedFile(const TrustedPath& path,
                                     ACCESS_MASK access, ULONG share_access,
                                     ULONG disposition, ScopedHandle* output,
                                     ScopedHandle* parent_output = nullptr) {
    ScopedHandle parent;
    if (!OpenTrustedParent(path, &parent)) {
      return RelativeOpenResult::kUnavailable;
    }
    const RelativeOpenResult result = NtOpenRelative(
        nt_create_file_, parent.Get(), path.leaf, access, share_access,
        disposition, FILE_NON_DIRECTORY_FILE, output);
    if (parent_output != nullptr && result == RelativeOpenResult::kOpened) {
      *parent_output = std::move(parent);
    }
    return result;
  }

  bool VerifyPathIdentity(const TrustedPath& path,
                          const FileIdentity& identity, int64_t length) {
    ScopedHandle file;
    if (OpenTrustedFile(path, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        FILE_OPEN, &file) !=
        RelativeOpenResult::kOpened) {
      return false;
    }
    FileState state;
    return ReadRegularFileState(file.Get(), &state) &&
           SameIdentity(state.identity, identity) && state.length == length;
  }

  std::optional<std::string> NewOpaqueId() {
    for (int attempt = 0; attempt < 8; ++attempt) {
      std::array<uint8_t, kHandleIdBytes> bytes{};
      const NTSTATUS status = ::BCryptGenRandom(
          nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
          BCRYPT_USE_SYSTEM_PREFERRED_RNG);
      if (!NtSucceeded(status)) {
        ::SecureZeroMemory(bytes.data(), bytes.size());
        return std::nullopt;
      }
      std::string candidate = Base64UrlEncode(bytes);
      ::SecureZeroMemory(bytes.data(), bytes.size());
      if (open_files_.find(candidate) == open_files_.end() &&
          sealed_files_.find(candidate) == sealed_files_.end() &&
          captured_files_.find(candidate) == captured_files_.end()) {
        return candidate;
      }
    }
    return std::nullopt;
  }

  bool HashFile(HANDLE file, int64_t expected_length,
                std::array<uint8_t, 32>* output) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD object_bytes = 0;
    DWORD copied = 0;
    std::vector<uint8_t> hash_object;
    std::array<uint8_t, kMaximumChunkBytes> buffer{};
    bool succeeded = false;
    LARGE_INTEGER zero{};
    if (!NtSucceeded(::BCryptOpenAlgorithmProvider(
            &algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) ||
        !NtSucceeded(::BCryptGetProperty(
            algorithm, BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&object_bytes), sizeof(object_bytes),
            &copied, 0)) ||
        object_bytes == 0) {
      goto cleanup;
    }
    hash_object.resize(object_bytes);
    if (!NtSucceeded(::BCryptCreateHash(algorithm, &hash, hash_object.data(),
                                        object_bytes, nullptr, 0, 0)) ||
        !::SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) {
      goto cleanup;
    }
    {
      int64_t total = 0;
      while (total < expected_length) {
        const DWORD requested = static_cast<DWORD>(std::min<int64_t>(
            static_cast<int64_t>(buffer.size()), expected_length - total));
        DWORD read = 0;
        if (!::ReadFile(file, buffer.data(), requested, &read, nullptr) ||
            read == 0 || read > requested ||
            !NtSucceeded(::BCryptHashData(hash, buffer.data(), read, 0))) {
          goto cleanup;
        }
        total += read;
        ::SecureZeroMemory(buffer.data(), read);
      }
      uint8_t extra = 0;
      DWORD extra_read = 0;
      if (!::ReadFile(file, &extra, 1, &extra_read, nullptr) ||
          extra_read != 0 ||
          !NtSucceeded(::BCryptFinishHash(
              hash, output->data(), static_cast<ULONG>(output->size()), 0))) {
        goto cleanup;
      }
    }
    succeeded = true;

  cleanup:
    ::SecureZeroMemory(buffer.data(), buffer.size());
    if (!hash_object.empty()) {
      ::SecureZeroMemory(hash_object.data(), hash_object.size());
    }
    if (hash != nullptr) {
      ::BCryptDestroyHash(hash);
    }
    if (algorithm != nullptr) {
      ::BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    return succeeded;
  }

  flutter::EncodableValue CreateExclusive(
      const flutter::EncodableValue* raw_arguments) {
    const flutter::EncodableMap* arguments = ExactArguments(
        raw_arguments,
        {"protocolVersion", "requestId", "absolutePath", "maximumBytes"});
    if (arguments == nullptr || !ValidateCommon(*arguments)) {
      return OpenResponse("rejected", nullptr);
    }
    const std::string* absolute_path =
        ExactString(MapValue(*arguments, "absolutePath"));
    const std::optional<int64_t> maximum_bytes =
        ExactNonnegativeInt(MapValue(*arguments, "maximumBytes"));
    TrustedPath trusted_path;
    if (absolute_path == nullptr || !maximum_bytes.has_value() ||
        *maximum_bytes <= 0 || *maximum_bytes > kMaximumFileBytes ||
        BoundHandleCount() >= kMaximumOpenHandles ||
        !ResolveTrustedPath(*absolute_path, &trusted_path)) {
      return OpenResponse("rejected", nullptr);
    }
    ScopedHandle file;
    const RelativeOpenResult open_result = OpenTrustedFile(
        trusted_path, GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE,
        FILE_SHARE_READ, FILE_CREATE, &file);
    if (open_result != RelativeOpenResult::kOpened) {
      return OpenResponse(
          open_result == RelativeOpenResult::kConflict ? "conflict"
                                                       : "unavailable",
          nullptr);
    }
    FileState state;
    if (!ReadRegularFileState(file.Get(), &state) || state.length != 0) {
      DeleteByHandle(file.Get());
      return OpenResponse("unavailable", nullptr);
    }
    const std::optional<std::string> handle_id = NewOpaqueId();
    if (!handle_id.has_value()) {
      DeleteByHandle(file.Get());
      return OpenResponse("unavailable", nullptr);
    }
    open_files_.emplace(*handle_id,
                        OwnedOpenFile{file.Release(), std::move(trusted_path),
                                 state.identity, *maximum_bytes, 0});
    return OpenResponse("opened", &*handle_id);
  }

  flutter::EncodableValue Write(
      const flutter::EncodableValue* raw_arguments) {
    const flutter::EncodableMap* arguments = ExactArguments(
        raw_arguments,
        {"protocolVersion", "requestId", "handleId", "offset", "bytes"});
    if (arguments == nullptr || !ValidateCommon(*arguments)) {
      return WriteResponse("rejected", 0);
    }
    const std::string* handle_id = ExactString(MapValue(*arguments, "handleId"));
    const std::optional<int64_t> requested_offset =
        ExactNonnegativeInt(MapValue(*arguments, "offset"));
    const std::vector<uint8_t>* input = ExactBytes(MapValue(*arguments, "bytes"));
    if (handle_id == nullptr || !IsValidOpaqueId(*handle_id) ||
        !requested_offset.has_value() || input == nullptr) {
      return WriteResponse("rejected", 0);
    }
    const auto iterator = open_files_.find(*handle_id);
    if (iterator == open_files_.end() || input->empty() ||
        input->size() > static_cast<size_t>(kMaximumChunkBytes) ||
        *requested_offset != iterator->second.offset ||
        iterator->second.offset >
            iterator->second.maximum_bytes - static_cast<int64_t>(input->size())) {
      return WriteResponse("rejected", 0);
    }
    std::vector<uint8_t> bytes(*input);
    size_t written_total = 0;
    bool succeeded = true;
    while (written_total < bytes.size()) {
      DWORD written = 0;
      const DWORD requested = static_cast<DWORD>(bytes.size() - written_total);
      if (!::WriteFile(iterator->second.handle,
                       bytes.data() + written_total, requested, &written,
                       nullptr) ||
          written == 0 || written > requested) {
        succeeded = false;
        break;
      }
      written_total += written;
    }
    ::SecureZeroMemory(bytes.data(), bytes.size());
    iterator->second.offset += static_cast<int64_t>(written_total);
    return WriteResponse(succeeded ? "written" : "unavailable",
                         static_cast<int64_t>(written_total));
  }

  flutter::EncodableValue Finalize(
      const flutter::EncodableValue* raw_arguments) {
    const flutter::EncodableMap* arguments = ExactArguments(
        raw_arguments,
        {"protocolVersion", "requestId", "handleId", "expectedLength"});
    if (arguments == nullptr || !ValidateCommon(*arguments)) {
      return FinalizeResponse("rejected", 0);
    }
    const std::string* handle_id = ExactString(MapValue(*arguments, "handleId"));
    const std::optional<int64_t> expected_length =
        ExactNonnegativeInt(MapValue(*arguments, "expectedLength"));
    if (handle_id == nullptr || !IsValidOpaqueId(*handle_id) ||
        !expected_length.has_value()) {
      return FinalizeResponse("rejected", 0);
    }
    const auto iterator = open_files_.find(*handle_id);
    if (iterator == open_files_.end()) {
      return FinalizeResponse("rejected", 0);
    }
    OwnedOpenFile open = std::move(iterator->second);
    open_files_.erase(iterator);
    if (*expected_length <= 0 || *expected_length != open.offset) {
      DeleteByHandle(open.handle);
      ::CloseHandle(open.handle);
      return FinalizeResponse("rejected", open.offset);
    }
    FileState state;
    if (!::FlushFileBuffers(open.handle) ||
        !ReadRegularFileState(open.handle, &state) ||
        !SameIdentity(state.identity, open.identity) ||
        state.length != *expected_length ||
        !VerifyPathIdentity(open.path, open.identity, *expected_length)) {
      DeleteByHandle(open.handle);
      ::CloseHandle(open.handle);
      return FinalizeResponse("unavailable",
                              state.length < 0 ? 0 : state.length);
    }
    const std::optional<std::string> sealed_id = NewOpaqueId();
    if (!sealed_id.has_value()) {
      ::CloseHandle(open.handle);
      return FinalizeResponse("unavailable", *expected_length);
    }
    sealed_files_.emplace(
        *sealed_id, BoundFile{open.handle, std::move(open.path), open.identity,
                              *expected_length});
    return FinalizeResponse("finalized", *expected_length, &*sealed_id);
  }

  flutter::EncodableValue Abort(
      const flutter::EncodableValue* raw_arguments) {
    const flutter::EncodableMap* arguments = ExactArguments(
        raw_arguments, {"protocolVersion", "requestId", "handleId"});
    if (arguments == nullptr || !ValidateCommon(*arguments)) {
      return StatusResponse("rejected");
    }
    const std::string* handle_id = ExactString(MapValue(*arguments, "handleId"));
    if (handle_id == nullptr || !IsValidOpaqueId(*handle_id)) {
      return StatusResponse("rejected");
    }
    const auto iterator = open_files_.find(*handle_id);
    if (iterator == open_files_.end()) {
      return StatusResponse("alreadyClosed");
    }
    OwnedOpenFile open = std::move(iterator->second);
    open_files_.erase(iterator);
    const bool deleted = DeleteByHandle(open.handle) &&
                         PathIsAbsent(open.path);
    ::CloseHandle(open.handle);
    return StatusResponse(deleted ? "aborted" : "unavailable");
  }

  flutter::EncodableValue RenameFinalized(
      const flutter::EncodableValue* raw_arguments) {
    const flutter::EncodableMap* arguments = ExactArguments(
        raw_arguments,
        {"protocolVersion", "requestId", "sealedId", "targetAbsolutePath"});
    if (arguments == nullptr || !ValidateCommon(*arguments)) {
      return RenameResponse("rejected", false);
    }
    const std::string* sealed_id = ExactString(MapValue(*arguments, "sealedId"));
    const std::string* target_path =
        ExactString(MapValue(*arguments, "targetAbsolutePath"));
    TrustedPath target;
    if (sealed_id == nullptr || !IsValidOpaqueId(*sealed_id) ||
        target_path == nullptr || !ResolveTrustedPath(*target_path, &target)) {
      return RenameResponse("rejected", false);
    }
    const auto iterator = sealed_files_.find(*sealed_id);
    if (iterator == sealed_files_.end()) {
      return RenameResponse("rejected", false);
    }
    const RenameResult outcome = RenameBoundFile(iterator->second, target);
    return SettleRename(sealed_files_, iterator, outcome, false);
  }

  flutter::EncodableValue ReleaseFinalized(
      const flutter::EncodableValue* raw_arguments) {
    const flutter::EncodableMap* arguments = ExactArguments(
        raw_arguments, {"protocolVersion", "requestId", "sealedId"});
    if (arguments == nullptr || !ValidateCommon(*arguments)) {
      return StatusResponse("rejected");
    }
    const std::string* sealed_id = ExactString(MapValue(*arguments, "sealedId"));
    if (sealed_id == nullptr || !IsValidOpaqueId(*sealed_id)) {
      return StatusResponse("rejected");
    }
    const auto iterator = sealed_files_.find(*sealed_id);
    if (iterator == sealed_files_.end()) {
      return StatusResponse("alreadyClosed");
    }
    ::CloseHandle(iterator->second.handle);
    sealed_files_.erase(iterator);
    return StatusResponse("released");
  }

  flutter::EncodableValue CaptureExisting(
      const flutter::EncodableValue* raw_arguments, bool require_hash) {
    const flutter::EncodableMap* arguments = require_hash
        ? ExactArguments(raw_arguments,
                         {"protocolVersion", "requestId", "absolutePath",
                          "expectedLength", "expectedSha256Hex"})
        : ExactArguments(raw_arguments,
                         {"protocolVersion", "requestId", "absolutePath",
                          "expectedLength"});
    if (arguments == nullptr || !ValidateCommon(*arguments)) {
      return CaptureResponse("rejected", nullptr);
    }
    const std::string* absolute_path =
        ExactString(MapValue(*arguments, "absolutePath"));
    const std::optional<int64_t> expected_length =
        ExactNonnegativeInt(MapValue(*arguments, "expectedLength"));
    const std::string* expected_hash = require_hash
        ? ExactString(MapValue(*arguments, "expectedSha256Hex"))
        : nullptr;
    TrustedPath trusted_path;
    if (absolute_path == nullptr || !expected_length.has_value() ||
        *expected_length > kMaximumFileBytes ||
        (require_hash &&
         (*expected_length <= 0 || expected_hash == nullptr ||
          !IsValidSha256Hex(*expected_hash))) ||
        BoundHandleCount() >= kMaximumOpenHandles ||
        !ResolveTrustedPath(*absolute_path, &trusted_path)) {
      return CaptureResponse("rejected", nullptr);
    }
    ScopedHandle file;
    const RelativeOpenResult open_result = OpenTrustedFile(
        trusted_path, GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE,
        FILE_SHARE_READ, FILE_OPEN, &file);
    if (open_result != RelativeOpenResult::kOpened) {
      return CaptureResponse(
          open_result == RelativeOpenResult::kNotFound ||
                  open_result == RelativeOpenResult::kConflict
              ? "conflict"
              : "unavailable",
          nullptr);
    }
    FileState state;
    if (!ReadRegularFileState(file.Get(), &state) ||
        state.length != *expected_length ||
        !VerifyPathIdentity(trusted_path, state.identity, *expected_length)) {
      return CaptureResponse("conflict", nullptr);
    }
    if (require_hash) {
      std::array<uint8_t, 32> digest{};
      const bool hash_matches = HashFile(file.Get(), *expected_length, &digest) &&
                                HexEncode(digest) == *expected_hash;
      ::SecureZeroMemory(digest.data(), digest.size());
      FileState after_hash;
      if (!hash_matches || !ReadRegularFileState(file.Get(), &after_hash) ||
          !SameIdentity(after_hash.identity, state.identity) ||
          after_hash.length != *expected_length ||
          !VerifyPathIdentity(trusted_path, state.identity, *expected_length)) {
        return CaptureResponse("conflict", nullptr);
      }
    }
    const std::optional<std::string> capture_id = NewOpaqueId();
    if (!capture_id.has_value()) {
      return CaptureResponse("unavailable", nullptr);
    }
    captured_files_.emplace(
        *capture_id,
        BoundFile{file.Release(), std::move(trusted_path), state.identity,
                  *expected_length});
    return CaptureResponse("captured", &*capture_id);
  }

  flutter::EncodableValue RenameCaptured(
      const flutter::EncodableValue* raw_arguments) {
    const flutter::EncodableMap* arguments = ExactArguments(
        raw_arguments,
        {"protocolVersion", "requestId", "captureId", "targetAbsolutePath"});
    if (arguments == nullptr || !ValidateCommon(*arguments)) {
      return RenameResponse("rejected", false);
    }
    const std::string* capture_id =
        ExactString(MapValue(*arguments, "captureId"));
    const std::string* target_path =
        ExactString(MapValue(*arguments, "targetAbsolutePath"));
    TrustedPath target;
    if (capture_id == nullptr || !IsValidOpaqueId(*capture_id) ||
        target_path == nullptr || !ResolveTrustedPath(*target_path, &target)) {
      return RenameResponse("rejected", false);
    }
    const auto iterator = captured_files_.find(*capture_id);
    if (iterator == captured_files_.end()) {
      return RenameResponse("rejected", false);
    }
    const RenameResult outcome = RenameBoundFile(iterator->second, target);
    return SettleRename(captured_files_, iterator, outcome, true);
  }

  flutter::EncodableValue UnlinkCaptured(
      const flutter::EncodableValue* raw_arguments) {
    const flutter::EncodableMap* arguments = ExactArguments(
        raw_arguments, {"protocolVersion", "requestId", "captureId"});
    if (arguments == nullptr || !ValidateCommon(*arguments)) {
      return RenameResponse("rejected", false);
    }
    const std::string* capture_id =
        ExactString(MapValue(*arguments, "captureId"));
    if (capture_id == nullptr || !IsValidOpaqueId(*capture_id)) {
      return RenameResponse("rejected", false);
    }
    const auto iterator = captured_files_.find(*capture_id);
    if (iterator == captured_files_.end()) {
      return RenameResponse("rejected", false);
    }
    const UnlinkResult outcome = UnlinkBoundFile(iterator->second);
    if (outcome == UnlinkResult::kUnavailable) {
      return RenameResponse("unavailable", false);
    }
    ::CloseHandle(iterator->second.handle);
    captured_files_.erase(iterator);
    if (outcome == UnlinkResult::kSourceChanged) {
      return RenameResponse("sourceChanged", true);
    }
    if (outcome == UnlinkResult::kUnlinkedIndeterminate) {
      return RenameResponse("unlinkedIndeterminate", true);
    }
    return RenameResponse("unlinked", true);
  }

  flutter::EncodableValue ReleaseCaptured(
      const flutter::EncodableValue* raw_arguments) {
    const flutter::EncodableMap* arguments = ExactArguments(
        raw_arguments, {"protocolVersion", "requestId", "captureId"});
    if (arguments == nullptr || !ValidateCommon(*arguments)) {
      return StatusResponse("rejected");
    }
    const std::string* capture_id =
        ExactString(MapValue(*arguments, "captureId"));
    if (capture_id == nullptr || !IsValidOpaqueId(*capture_id)) {
      return StatusResponse("rejected");
    }
    const auto iterator = captured_files_.find(*capture_id);
    if (iterator == captured_files_.end()) {
      return StatusResponse("alreadyClosed");
    }
    ::CloseHandle(iterator->second.handle);
    captured_files_.erase(iterator);
    return StatusResponse("released");
  }

  template <typename MapType>
  flutter::EncodableValue SettleRename(
      MapType& files, typename MapType::iterator iterator,
      RenameResult outcome, bool captured) {
    if (outcome == RenameResult::kConflict) {
      return RenameResponse("conflict", false);
    }
    if (outcome == RenameResult::kUnavailable) {
      return RenameResponse("unavailable", false);
    }
    ::CloseHandle(iterator->second.handle);
    files.erase(iterator);
    if (outcome == RenameResult::kSourceChanged) {
      return RenameResponse(captured ? "sourceChanged" : "rejected", true);
    }
    if (outcome == RenameResult::kRenamedIndeterminate) {
      return RenameResponse("renamedIndeterminate", true);
    }
    return RenameResponse("renamed", true);
  }

  RenameResult RenameBoundFile(const BoundFile& source,
                               const TrustedPath& target) {
    if (nt_set_information_file_ == nullptr) {
      return RenameResult::kUnavailable;
    }
    if (!SameComponents(source.path.parents, target.parents) ||
        EqualCaseInsensitive(source.path.leaf, target.leaf)) {
      return RenameResult::kSourceChanged;
    }
    FileState handle_state;
    if (!ReadRegularFileState(source.handle, &handle_state) ||
        !SameIdentity(handle_state.identity, source.identity) ||
        handle_state.length != source.length ||
        !VerifyPathIdentity(source.path, source.identity, source.length)) {
      return RenameResult::kSourceChanged;
    }
    ScopedHandle parent;
    if (!OpenTrustedParent(source.path, &parent)) {
      return RenameResult::kUnavailable;
    }
    ScopedHandle existing;
    const RelativeOpenResult target_state = NtOpenRelative(
        nt_create_file_, parent.Get(), target.leaf,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE, &existing);
    if (target_state == RelativeOpenResult::kOpened ||
        target_state == RelativeOpenResult::kConflict) {
      return RenameResult::kConflict;
    }
    if (target_state != RelativeOpenResult::kNotFound) {
      return RenameResult::kUnavailable;
    }
    const size_t name_bytes = target.leaf.size() * sizeof(wchar_t);
    if (name_bytes > std::numeric_limits<DWORD>::max() ||
        name_bytes > std::numeric_limits<size_t>::max() -
                         sizeof(FILE_RENAME_INFO)) {
      return RenameResult::kUnavailable;
    }
    const size_t rename_header_bytes = FIELD_OFFSET(FILE_RENAME_INFO, FileName);
    if (rename_header_bytes > std::numeric_limits<ULONG>::max() ||
        name_bytes > std::numeric_limits<ULONG>::max() - rename_header_bytes) {
      return RenameResult::kUnavailable;
    }
    std::vector<uint8_t> buffer(rename_header_bytes + name_bytes);
    auto* rename = reinterpret_cast<FILE_RENAME_INFO*>(buffer.data());
    rename->ReplaceIfExists = FALSE;
    rename->RootDirectory = parent.Get();
    rename->FileNameLength = static_cast<DWORD>(name_bytes);
    ::memcpy(rename->FileName, target.leaf.data(), name_bytes);
    IO_STATUS_BLOCK io_status{};
    const NTSTATUS rename_status = nt_set_information_file_(
        source.handle, &io_status, rename, static_cast<ULONG>(buffer.size()),
        kFileRenameInformation);
    if (rename_status == kStatusObjectNameCollision ||
        rename_status == kStatusObjectNameExists) {
      return RenameResult::kConflict;
    }
    if (!NtSucceeded(rename_status)) {
      return RenameResult::kUnavailable;
    }
    const bool flushed = ::FlushFileBuffers(source.handle) != FALSE;
    const bool target_matches =
        VerifyPathIdentity(target, source.identity, source.length);
    const bool source_absent = PathIsAbsent(source.path);
    return flushed && target_matches && source_absent
               ? RenameResult::kRenamedDurable
               : RenameResult::kRenamedIndeterminate;
  }

  UnlinkResult UnlinkBoundFile(const BoundFile& source) {
    FileState handle_state;
    if (!ReadRegularFileState(source.handle, &handle_state) ||
        !SameIdentity(handle_state.identity, source.identity) ||
        handle_state.length != source.length ||
        !VerifyPathIdentity(source.path, source.identity, source.length)) {
      return UnlinkResult::kSourceChanged;
    }
    if (!::FlushFileBuffers(source.handle)) {
      return UnlinkResult::kUnavailable;
    }
    FileDispositionInformationExLocal disposition{
        kFileDispositionFlagDelete | kFileDispositionFlagPosixSemantics |
        kFileDispositionFlagIgnoreReadonly};
    if (!::SetFileInformationByHandle(
            source.handle, kFileDispositionInfoEx, &disposition,
            static_cast<DWORD>(sizeof(disposition)))) {
      return UnlinkResult::kUnavailable;
    }
    return PathIsAbsent(source.path) ? UnlinkResult::kUnlinkedDurable
                                     : UnlinkResult::kUnlinkedIndeterminate;
  }

  bool DeleteByHandle(HANDLE handle) {
    FileDispositionInformationExLocal disposition{
        kFileDispositionFlagDelete | kFileDispositionFlagPosixSemantics |
        kFileDispositionFlagIgnoreReadonly};
    return ::SetFileInformationByHandle(
               handle, kFileDispositionInfoEx, &disposition,
               static_cast<DWORD>(sizeof(disposition))) != FALSE;
  }

  bool PathIsAbsent(const TrustedPath& path) {
    ScopedHandle probe;
    const RelativeOpenResult result = OpenTrustedFile(
        path, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
        &probe);
    return result == RelativeOpenResult::kNotFound;
  }

  NtCreateFileFunction nt_create_file_ = nullptr;
  NtSetInformationFileFunction nt_set_information_file_ = nullptr;
  HANDLE trusted_root_ = INVALID_HANDLE_VALUE;
  std::wstring trusted_root_path_;
  std::map<std::string, OwnedOpenFile> open_files_;
  std::map<std::string, BoundFile> sealed_files_;
  std::map<std::string, BoundFile> captured_files_;
};

class SecureFileHandleChannel::Worker {
 public:
  using MethodResult = flutter::MethodResult<flutter::EncodableValue>;

  explicit Worker(HWND platform_window)
      : platform_window_(platform_window),
        platform_thread_id_(::GetCurrentThreadId()),
        store_(std::make_unique<Store>()),
        worker_thread_([this]() { Run(); }) {}

  ~Worker() {
    std::deque<std::function<void()>> abandoned_worker_tasks;
    stopping_.store(true);
    {
      std::lock_guard<std::mutex> lock(worker_mutex_);
      abandoned_worker_tasks.swap(worker_tasks_);
    }
    worker_condition_.notify_one();
    if (worker_thread_.joinable()) {
      worker_thread_.join();
    }

    std::deque<std::function<void()>> abandoned_platform_tasks;
    {
      std::lock_guard<std::mutex> lock(platform_mutex_);
      abandoned_platform_tasks.swap(platform_tasks_);
    }
    store_.reset();
  }

  void Submit(
      const flutter::MethodCall<flutter::EncodableValue>& call,
      std::unique_ptr<MethodResult> result) {
    const std::string method = call.method_name();
    std::shared_ptr<flutter::EncodableValue> arguments;
    if (call.arguments() != nullptr) {
      arguments =
          std::make_shared<flutter::EncodableValue>(*call.arguments());
    }
    auto owned_result = std::shared_ptr<MethodResult>(std::move(result));
    std::function<void()> task =
        [this, method, arguments, owned_result]() {
          std::optional<flutter::EncodableValue> response;
          try {
            response = store_->Handle(method, arguments.get());
          } catch (...) {
            response = UnavailableResponseForMethod(method);
          }
          QueuePlatformTask(
              [owned_result, response = std::move(response)]() mutable {
                Complete(owned_result, std::move(response));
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
      Complete(owned_result, UnavailableResponseForMethod(method));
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
      std::function<void()> task = std::move(tasks.front());
      tasks.pop_front();
      task();
    }
  }

 private:
  static void Complete(
      const std::shared_ptr<MethodResult>& result,
      std::optional<flutter::EncodableValue> response) {
    if (!response.has_value()) {
      result->NotImplemented();
      return;
    }
    result->Success(*response);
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
      needs_dispatch = platform_tasks_.empty();
      platform_tasks_.push_back(std::move(task));
    }
    if (!needs_dispatch || stopping_.load()) {
      return;
    }
    if (!::PostMessageW(platform_window_, kPlatformDispatchMessage, 0, 0)) {
      ::SendNotifyMessageW(platform_window_, kPlatformDispatchMessage, 0, 0);
    }
  }

  HWND platform_window_ = nullptr;
  DWORD platform_thread_id_ = 0;
  std::unique_ptr<Store> store_;
  std::atomic<bool> stopping_{false};
  std::mutex worker_mutex_;
  std::condition_variable worker_condition_;
  std::deque<std::function<void()>> worker_tasks_;
  std::mutex platform_mutex_;
  std::deque<std::function<void()>> platform_tasks_;
  std::thread worker_thread_;
};

SecureFileHandleChannel::SecureFileHandleChannel(
    flutter::BinaryMessenger* messenger, HWND platform_window)
    : worker_(std::make_unique<Worker>(platform_window)),
      channel_(std::make_unique<
               flutter::MethodChannel<flutter::EncodableValue>>(
          messenger,
          "app.vocabulary.cipher_vault_toolbox/secure_file_handle",
          &flutter::StandardMethodCodec::GetInstance())) {
  channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<
                 flutter::MethodResult<flutter::EncodableValue>> result) {
        worker_->Submit(call, std::move(result));
      });
}

SecureFileHandleChannel::~SecureFileHandleChannel() {
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
  }
  worker_.reset();
}

void SecureFileHandleChannel::DrainPlatformTasks() {
  if (worker_) {
    worker_->DrainPlatformTasks();
  }
}
