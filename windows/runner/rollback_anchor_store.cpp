#include "rollback_anchor_store.h"

#include <windows.h>
#include <bcrypt.h>
#include <dpapi.h>
#include <shlobj.h>
#include <winternl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <limits>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

#ifdef CVT_ROLLBACK_ANCHOR_PROCESS_PROBE
constexpr uint32_t kProcessFaultBeforeWrite = 1;
constexpr uint32_t kProcessFaultAfterWrite = 2;
constexpr uint32_t kProcessFaultAfterSlotOpen = 3;
constexpr uint32_t kProcessFaultAfterSlotPartialWrite = 4;
constexpr uint32_t kProcessFaultAfterSlotFlush = 5;
constexpr uint32_t kProcessFaultAfterSlotRename = 6;
constexpr uint32_t kMaximumProcessFaultPoint = kProcessFaultAfterSlotRename;
constexpr UINT kProcessFaultExitCode = 199;
std::atomic<uint32_t> g_process_fault_action{0};
std::atomic<uint32_t> g_process_fault_ordinal{0};
std::atomic<uint32_t> g_process_fault_occurrence{0};

bool IsProcessFaultConfigured(uint32_t action) {
  return g_process_fault_action.load(std::memory_order_relaxed) == action;
}

void ApplyProcessFault(uint32_t action) {
  if (!IsProcessFaultConfigured(action)) {
    return;
  }
  const uint32_t occurrence =
      g_process_fault_occurrence.fetch_add(1, std::memory_order_relaxed) + 1;
  if (g_process_fault_ordinal.load(std::memory_order_relaxed) == occurrence) {
    ::TerminateProcess(::GetCurrentProcess(), kProcessFaultExitCode);
  }
}

#endif

constexpr size_t kRecordBytes = 136;
constexpr size_t kDeviceKeyBytes = 32;
constexpr size_t kMaximumPayloadBytes = 192;
constexpr size_t kMaximumBlobBytes = 4096;
constexpr uint32_t kMaximumStorageEntries = 4096;
constexpr size_t kMaximumPathCodeUnits = 4096;
constexpr ULONG kTrustedDirectoryShareAccess =
    FILE_SHARE_READ | FILE_SHARE_WRITE;
constexpr ULONG kObjDontReparse = 0x00001000UL;
constexpr DWORD kMutexWaitMilliseconds = 2000;
constexpr std::array<uint8_t, 8> kEnvelopeMagic = {
    'C', 'V', 'T', 'W', 'A', '0', '0', '1'};
constexpr std::array<uint8_t, 8> kCountMagic = {
    'C', 'V', 'T', 'A', 'C', '0', '0', '1'};
constexpr char kEntropyDomain[] =
    "CVT/rollback-anchor/windows/current-user-dpapi/v1";
constexpr char kDeviceKeyIdDomain[] =
    "CVT/device-key-record-id/windows/current-user-dpapi/v1";
constexpr wchar_t kStoreDirectory[] = L"rollback_anchors_v1";
constexpr wchar_t kCountFileBase[] = L"anchor_count_v1.meta";
constexpr wchar_t kOperationMutexName[] =
    L"Local\\app.vocabulary.cipher_vault_toolbox.rollback_anchor.v1";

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

enum class RelativeOpenResult { kOpened, kNotFound, kConflict, kUnavailable };
enum class ReadStatus { kMissing, kFound, kUnavailable };
enum class RecordKind : uint8_t {
  kAnchor = 1,
  kCount = 2,
  kDeviceKey = 3,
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

class ScopedMutexLock {
 public:
  explicit ScopedMutexLock(HANDLE mutex) : mutex_(mutex) {
    if (mutex_ == nullptr || mutex_ == INVALID_HANDLE_VALUE) {
      return;
    }
    const DWORD wait = ::WaitForSingleObject(mutex_, kMutexWaitMilliseconds);
    acquired_ = wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED;
  }

  ~ScopedMutexLock() {
    if (acquired_) {
      ::ReleaseMutex(mutex_);
    }
  }

  ScopedMutexLock(const ScopedMutexLock&) = delete;
  ScopedMutexLock& operator=(const ScopedMutexLock&) = delete;

  bool IsAcquired() const { return acquired_; }

 private:
  HANDLE mutex_ = nullptr;
  bool acquired_ = false;
};

struct RecordDescriptor {
  RecordKind kind = RecordKind::kAnchor;
  std::string storage_key;
  std::wstring file_base;
  size_t payload_bytes = 0;
};

struct SlotRecord {
  ReadStatus status = ReadStatus::kMissing;
  uint64_t generation = 0;
  std::vector<uint8_t> payload;
};

struct RecordState {
  ReadStatus status = ReadStatus::kMissing;
  uint64_t generation = 0;
  std::vector<uint8_t> payload;
  std::array<SlotRecord, 2> slots;
};


bool NtSucceeded(NTSTATUS status) { return status >= 0; }

void SecureWipe(std::vector<uint8_t>* value) {
  if (value != nullptr && !value->empty()) {
    ::SecureZeroMemory(value->data(), value->size());
    value->clear();
  }
}

void WipeSlot(SlotRecord* slot) {
  if (slot != nullptr) {
    SecureWipe(&slot->payload);
    slot->generation = 0;
  }
}

void WipeRecord(RecordState* record) {
  if (record == nullptr) {
    return;
  }
  SecureWipe(&record->payload);
  for (SlotRecord& slot : record->slots) {
    WipeSlot(&slot);
  }
  record->generation = 0;
}

bool ConstantTimeEqual(const std::vector<uint8_t>& left,
                       const std::vector<uint8_t>& right) {
  if (left.size() != right.size()) {
    return false;
  }
  uint8_t difference = 0;
  for (size_t index = 0; index < left.size(); ++index) {
    difference = static_cast<uint8_t>(difference | left[index] ^ right[index]);
  }
  return difference == 0;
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

bool IsReservedDeviceStem(const std::wstring& component) {
  const size_t dot = component.find(L'.');
  std::wstring stem = component.substr(0, dot);
  std::transform(stem.begin(), stem.end(), stem.begin(),
                 [](wchar_t value) { return std::towupper(value); });
  if (stem == L"CON" || stem == L"PRN" || stem == L"AUX" ||
      stem == L"NUL") {
    return true;
  }
  return stem.size() == 4 &&
         (stem.rfind(L"COM", 0) == 0 || stem.rfind(L"LPT", 0) == 0) &&
         stem[3] >= L'1' && stem[3] <= L'9';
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
  if (path.size() < 3 || std::iswalpha(path[0]) == 0 || path[1] != L':' ||
      path[2] != L'\\') {
    return std::nullopt;
  }
  std::vector<std::wstring> components;
  size_t start = 3;
  while (start < path.size()) {
    const size_t separator = path.find(L'\\', start);
    const size_t end = separator == std::wstring::npos ? path.size() : separator;
    std::wstring component = path.substr(start, end - start);
    if (!IsSafeComponent(component)) {
      return std::nullopt;
    }
    components.push_back(std::move(component));
    if (separator == std::wstring::npos) {
      break;
    }
    start = separator + 1;
    if (start == path.size()) {
      return std::nullopt;
    }
  }
  return std::make_pair(path.substr(0, 3), std::move(components));
}

std::optional<std::wstring> CanonicalAbsolutePath(const std::wstring& value) {
  if (value.empty() || value.size() > kMaximumPathCodeUnits ||
      value.find(L'/') != std::wstring::npos ||
      value.rfind(L"\\\\?\\", 0) == 0 ||
      value.rfind(L"\\\\.\\", 0) == 0 ||
      value.rfind(L"\\\\", 0) == 0) {
    return std::nullopt;
  }
  const DWORD required = ::GetFullPathNameW(value.c_str(), 0, nullptr, nullptr);
  if (required == 0 || required > kMaximumPathCodeUnits + 1) {
    return std::nullopt;
  }
  std::vector<wchar_t> buffer(static_cast<size_t>(required));
  const DWORD written =
      ::GetFullPathNameW(value.c_str(), required, buffer.data(), nullptr);
  if (written == 0 || written >= required) {
    return std::nullopt;
  }
  std::wstring canonical(buffer.data(), written);
  return EqualCaseInsensitive(canonical, value)
             ? std::optional<std::wstring>(std::move(canonical))
             : std::nullopt;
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
      if (IsSafeComponent(sanitized)) {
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
  value = SanitizeDirectoryName(std::move(value));
  return IsSafeComponent(value)
             ? std::optional<std::wstring>(std::move(value))
             : std::nullopt;
}

std::optional<std::wstring> LocalAppDataPath() {
  PWSTR raw = nullptr;
  if (FAILED(::SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DEFAULT,
                                    nullptr, &raw)) ||
      raw == nullptr) {
    return std::nullopt;
  }
  std::wstring value(raw);
  ::CoTaskMemFree(raw);
  return CanonicalAbsolutePath(value);
}

NtCreateFileFunction LoadNtCreateFile() {
  const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
  return ntdll == nullptr
             ? nullptr
             : reinterpret_cast<NtCreateFileFunction>(
                   ::GetProcAddress(ntdll, "NtCreateFile"));
}

NtSetInformationFileFunction LoadNtSetInformationFile() {
  const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
  return ntdll == nullptr
             ? nullptr
             : reinterpret_cast<NtSetInformationFileFunction>(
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
  // OBJ_DONT_REPARSE rejects even a missing leaf for create dispositions on
  // supported Windows builds. Creation remains confined to the already-open
  // parent; FILE_OPEN_REPARSE_POINT opens an existing leaf reparse point
  // itself so the caller's plain-file/directory check can reject it.
  attributes.Attributes = OBJ_CASE_INSENSITIVE;
  if (create_disposition == FILE_OPEN) {
    attributes.Attributes |= kObjDontReparse;
  }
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

bool IsPlainDirectory(HANDLE handle) {
  FILE_ATTRIBUTE_TAG_INFO attributes{};
  return ::GetFileInformationByHandleEx(handle, FileAttributeTagInfo,
                                        &attributes, sizeof(attributes)) &&
         (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
         (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool IsPlainFile(HANDLE handle) {
  FILE_ATTRIBUTE_TAG_INFO attributes{};
  return ::GetFileInformationByHandleEx(handle, FileAttributeTagInfo,
                                        &attributes, sizeof(attributes)) &&
         (attributes.FileAttributes &
          (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT |
           FILE_ATTRIBUTE_DEVICE)) == 0;
}

bool IsPlainBoundedFile(HANDLE handle, size_t* length) {
  FILE_STANDARD_INFO standard{};
  if (!IsPlainFile(handle) ||
      !::GetFileInformationByHandleEx(handle, FileStandardInfo, &standard,
                                      sizeof(standard)) ||
      standard.EndOfFile.QuadPart <= 0 ||
      standard.EndOfFile.QuadPart > static_cast<LONGLONG>(kMaximumBlobBytes)) {
    return false;
  }
  *length = static_cast<size_t>(standard.EndOfFile.QuadPart);
  return true;
}

bool IsStorageKey(const std::string& value) {
  return value.size() == 64 &&
         std::all_of(value.begin(), value.end(), [](unsigned char code_unit) {
           return (code_unit >= '0' && code_unit <= '9') ||
                  (code_unit >= 'a' && code_unit <= 'f');
         });
}

bool HasStorageIdentity(RecordKind kind) {
  return kind == RecordKind::kAnchor || kind == RecordKind::kDeviceKey;
}

char RecordKindTag(RecordKind kind) {
  switch (kind) {
    case RecordKind::kAnchor:
      return 'A';
    case RecordKind::kCount:
      return 'C';
    case RecordKind::kDeviceKey:
      return 'K';
  }
  return '?';
}

std::string EncodeStorageKey(const uint8_t* value, size_t length) {
  constexpr char kHex[] = "0123456789abcdef";
  if (value == nullptr || length != 32) {
    return std::string();
  }
  std::string encoded(length * 2, '0');
  for (size_t index = 0; index < length; ++index) {
    encoded[index * 2] = kHex[value[index] >> 4];
    encoded[index * 2 + 1] = kHex[value[index] & 0x0f];
  }
  return encoded;
}

std::string DeriveDeviceKeyStorageId(const uint8_t* key_id,
                                     size_t key_id_len, uint32_t purpose) {
  if (key_id == nullptr || key_id_len != kDeviceKeyBytes || purpose == 0) {
    return std::string();
  }
  std::vector<uint8_t> material(std::begin(kDeviceKeyIdDomain),
                                std::end(kDeviceKeyIdDomain) - 1);
  for (size_t index = 0; index < sizeof(purpose); ++index) {
    material.push_back(
        static_cast<uint8_t>((purpose >> (index * 8)) & 0xffU));
  }
  material.insert(material.end(), key_id, key_id + key_id_len);
  std::array<uint8_t, kDeviceKeyBytes> digest{};
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  const NTSTATUS opened = ::BCryptOpenAlgorithmProvider(
      &algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
  const NTSTATUS hashed =
      opened >= 0
          ? ::BCryptHash(algorithm, nullptr, 0, material.data(),
                         static_cast<ULONG>(material.size()), digest.data(),
                         static_cast<ULONG>(digest.size()))
          : opened;
  if (algorithm != nullptr) {
    ::BCryptCloseAlgorithmProvider(algorithm, 0);
  }
  SecureWipe(&material);
  const std::string encoded =
      hashed >= 0 ? EncodeStorageKey(digest.data(), digest.size())
                  : std::string();
  ::SecureZeroMemory(digest.data(), digest.size());
  return encoded;
}

bool GenerateDeviceKey(std::array<uint8_t, kDeviceKeyBytes>* output) {
  if (output == nullptr) {
    return false;
  }
  for (size_t attempt = 0; attempt < 2; ++attempt) {
    if (::BCryptGenRandom(nullptr, output->data(),
                          static_cast<ULONG>(output->size()),
                          BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0 &&
        std::any_of(output->begin(), output->end(),
                    [](uint8_t value) { return value != 0; })) {
      return true;
    }
    ::SecureZeroMemory(output->data(), output->size());
  }
  return false;
}

void AppendUint32(std::vector<uint8_t>* output, uint32_t value) {
  for (size_t index = 0; index < 4; ++index) {
    output->push_back(static_cast<uint8_t>((value >> (index * 8)) & 0xffU));
  }
}

void AppendUint64(std::vector<uint8_t>* output, uint64_t value) {
  for (size_t index = 0; index < 8; ++index) {
    output->push_back(static_cast<uint8_t>((value >> (index * 8)) & 0xffU));
  }
}

bool ReadUint32(const std::vector<uint8_t>& input, size_t offset,
                uint32_t* output) {
  if (offset > input.size() || input.size() - offset < 4) {
    return false;
  }
  uint32_t value = 0;
  for (size_t index = 0; index < 4; ++index) {
    value |= static_cast<uint32_t>(input[offset + index]) << (index * 8);
  }
  *output = value;
  return true;
}

bool ReadUint64(const std::vector<uint8_t>& input, size_t offset,
                uint64_t* output) {
  if (offset > input.size() || input.size() - offset < 8) {
    return false;
  }
  uint64_t value = 0;
  for (size_t index = 0; index < 8; ++index) {
    value |= static_cast<uint64_t>(input[offset + index]) << (index * 8);
  }
  *output = value;
  return true;
}

std::vector<uint8_t> EntropyFor(const RecordDescriptor& descriptor,
                                size_t slot) {
  std::string value(kEntropyDomain);
  value.push_back(':');
  value.push_back(RecordKindTag(descriptor.kind));
  value.push_back(':');
  value.append(descriptor.storage_key);
  value.push_back(':');
  value.push_back(slot == 0 ? '0' : '1');
  return std::vector<uint8_t>(value.begin(), value.end());
}

std::vector<uint8_t> EncodeEnvelope(const RecordDescriptor& descriptor,
                                    size_t slot, uint64_t generation,
                                    const std::vector<uint8_t>& payload) {
  std::vector<uint8_t> output;
  output.reserve(88 + payload.size());
  output.insert(output.end(), kEnvelopeMagic.begin(), kEnvelopeMagic.end());
  output.push_back(static_cast<uint8_t>(descriptor.kind));
  output.push_back(static_cast<uint8_t>(slot));
  output.push_back(0);
  output.push_back(0);
  AppendUint64(&output, generation);
  if (HasStorageIdentity(descriptor.kind)) {
    output.insert(output.end(), descriptor.storage_key.begin(),
                  descriptor.storage_key.end());
  } else {
    output.insert(output.end(), 64, 0);
  }
  AppendUint32(&output, static_cast<uint32_t>(payload.size()));
  output.insert(output.end(), payload.begin(), payload.end());
  return output;
}

bool DecodeEnvelope(const RecordDescriptor& descriptor, size_t slot,
                    const std::vector<uint8_t>& plaintext,
                    SlotRecord* output) {
  constexpr size_t kHeaderBytes = 88;
  if (plaintext.size() < kHeaderBytes ||
      !std::equal(kEnvelopeMagic.begin(), kEnvelopeMagic.end(),
                  plaintext.begin()) ||
      plaintext[8] != static_cast<uint8_t>(descriptor.kind) ||
      plaintext[9] != static_cast<uint8_t>(slot) || plaintext[10] != 0 ||
      plaintext[11] != 0) {
    return false;
  }
  uint64_t generation = 0;
  uint32_t payload_length = 0;
  if (!ReadUint64(plaintext, 12, &generation) ||
      !ReadUint32(plaintext, 84, &payload_length) ||
      payload_length > kMaximumPayloadBytes ||
      plaintext.size() != kHeaderBytes + static_cast<size_t>(payload_length)) {
    return false;
  }
  if (HasStorageIdentity(descriptor.kind)) {
    if (!std::equal(descriptor.storage_key.begin(), descriptor.storage_key.end(),
                    plaintext.begin() + 20)) {
      return false;
    }
  } else if (!std::all_of(plaintext.begin() + 20, plaintext.begin() + 84,
                          [](uint8_t value) { return value == 0; })) {
    return false;
  }
  const bool is_marker =
      generation == 0 && slot == 1 &&
      (payload_length == 0 || payload_length == descriptor.payload_bytes);
  const bool is_committed =
      generation > 0 && payload_length == descriptor.payload_bytes &&
      static_cast<size_t>((generation - 1) & 1U) == slot;
  if (!is_marker && !is_committed) {
    return false;
  }
  output->status = ReadStatus::kFound;
  output->generation = generation;
  output->payload.assign(plaintext.begin() + kHeaderBytes, plaintext.end());
  return true;
}

bool ProtectEnvelope(const RecordDescriptor& descriptor, size_t slot,
                     const std::vector<uint8_t>& plaintext,
                     std::vector<uint8_t>* protected_blob) {
  std::vector<uint8_t> entropy = EntropyFor(descriptor, slot);
  DATA_BLOB input{};
  input.cbData = static_cast<DWORD>(plaintext.size());
  input.pbData = const_cast<BYTE*>(plaintext.data());
  DATA_BLOB optional_entropy{};
  optional_entropy.cbData = static_cast<DWORD>(entropy.size());
  optional_entropy.pbData = entropy.data();
  DATA_BLOB output{};
  const BOOL protected_ok = ::CryptProtectData(
      &input, L"Cipher Vault rollback anchor", &optional_entropy, nullptr,
      nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output);
  SecureWipe(&entropy);
  if (!protected_ok || output.pbData == nullptr || output.cbData == 0 ||
      output.cbData > kMaximumBlobBytes) {
    if (output.pbData != nullptr) {
      ::SecureZeroMemory(output.pbData, output.cbData);
      ::LocalFree(output.pbData);
    }
    return false;
  }
  protected_blob->assign(output.pbData, output.pbData + output.cbData);
  ::SecureZeroMemory(output.pbData, output.cbData);
  ::LocalFree(output.pbData);
  return true;
}

bool UnprotectEnvelope(const RecordDescriptor& descriptor, size_t slot,
                       const std::vector<uint8_t>& protected_blob,
                       SlotRecord* output) {
  std::vector<uint8_t> entropy = EntropyFor(descriptor, slot);
  DATA_BLOB input{};
  input.cbData = static_cast<DWORD>(protected_blob.size());
  input.pbData = const_cast<BYTE*>(protected_blob.data());
  DATA_BLOB optional_entropy{};
  optional_entropy.cbData = static_cast<DWORD>(entropy.size());
  optional_entropy.pbData = entropy.data();
  DATA_BLOB plaintext{};
  LPWSTR description = nullptr;
  const BOOL unprotected = ::CryptUnprotectData(
      &input, &description, &optional_entropy, nullptr, nullptr,
      CRYPTPROTECT_UI_FORBIDDEN, &plaintext);
  SecureWipe(&entropy);
  if (description != nullptr) {
    const size_t description_bytes =
        (::wcslen(description) + 1) * sizeof(wchar_t);
    ::SecureZeroMemory(description, description_bytes);
    ::LocalFree(description);
  }
  if (!unprotected || plaintext.pbData == nullptr || plaintext.cbData == 0 ||
      plaintext.cbData > kMaximumPayloadBytes + 88) {
    if (plaintext.pbData != nullptr) {
      ::SecureZeroMemory(plaintext.pbData, plaintext.cbData);
      ::LocalFree(plaintext.pbData);
    }
    return false;
  }
  std::vector<uint8_t> decoded(plaintext.pbData,
                               plaintext.pbData + plaintext.cbData);
  ::SecureZeroMemory(plaintext.pbData, plaintext.cbData);
  ::LocalFree(plaintext.pbData);
  const bool valid = DecodeEnvelope(descriptor, slot, decoded, output);
  SecureWipe(&decoded);
  return valid;
}

}  // namespace

class Store {
 public:
  Store()
      : nt_create_file_(LoadNtCreateFile()),
        nt_set_information_file_(LoadNtSetInformationFile()),
        operation_mutex_(::CreateMutexW(nullptr, FALSE, kOperationMutexName)) {}

  static Store& ProcessInstance() {
    static Store store;
    return store;
  }

  uintptr_t NativeContext() const noexcept {
    return reinterpret_cast<uintptr_t>(this);
  }

  bool ProbeDatabasePath(uint64_t schema_id, std::wstring* output) {
    ScopedMutexLock lock(operation_mutex_.Get());
    const uint64_t application = schema_id >> 32;
    const uint64_t openmls = schema_id & 0xffffffffULL;
    if (output == nullptr || application == 0 || openmls == 0 ||
        !lock.IsAcquired() || !EnsureTrustedRoot()) {
      return false;
    }
    std::array<wchar_t, 32768> path{};
    const DWORD length = ::GetFinalPathNameByHandleW(
        trusted_root_.Get(), path.data(), static_cast<DWORD>(path.size()),
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (length == 0 || length >= path.size()) return false;
    output->assign(path.data(), length);
    output->append(L"\\cvt_communication_probe_v1_schema_" +
                   std::to_wstring(application) + L"_mls_" +
                   std::to_wstring(openmls) + L".sqlite3");
    return true;
  }

  int32_t CompareAndWriteFromRust(
      const uint8_t* storage_key, size_t storage_key_len,
      uint8_t expected_present, const uint8_t* expected, size_t expected_len,
      const uint8_t* replacement, size_t replacement_len) {
    if (storage_key == nullptr || replacement == nullptr ||
        replacement_len != kRecordBytes ||
        expected_present > 1 ||
        (expected_present == 0 &&
         (expected != nullptr || expected_len != 0)) ||
        (expected_present == 1 &&
         (expected == nullptr || expected_len != kRecordBytes))) {
      return kRollbackAnchorWriteUnavailable;
    }
    const std::string storage_key_hex =
        EncodeStorageKey(storage_key, storage_key_len);
    if (!IsStorageKey(storage_key_hex)) {
      return kRollbackAnchorWriteUnavailable;
    }
    ScopedMutexLock lock(operation_mutex_.Get());
    if (!lock.IsAcquired() || !EnsureTrustedRoot()) {
      return kRollbackAnchorWriteUnavailable;
    }
    const RecordDescriptor descriptor{
        RecordKind::kAnchor, storage_key_hex,
        std::wstring(storage_key_hex.begin(), storage_key_hex.end()) +
            L".anchor",
        kRecordBytes};
    RecordState current = ReadRecord(descriptor);
    if (current.status == ReadStatus::kUnavailable) {
      WipeRecord(&current);
      return kRollbackAnchorWriteIndeterminate;
    }
    bool matches = current.status == ReadStatus::kMissing;
    if (expected_present == 1) {
      std::vector<uint8_t> expected_value(expected, expected + expected_len);
      matches = current.status == ReadStatus::kFound &&
                ConstantTimeEqual(current.payload, expected_value);
      SecureWipe(&expected_value);
    }
    if (!matches) {
      WipeRecord(&current);
      return kRollbackAnchorWriteConflict;
    }
    if (current.status == ReadStatus::kMissing && !ReserveCreationCapacity()) {
      WipeRecord(&current);
      return kRollbackAnchorWriteIndeterminate;
    }
    std::vector<uint8_t> value(replacement, replacement + replacement_len);
    const bool written = WriteRecord(descriptor, current, value);
    SecureWipe(&value);
    WipeRecord(&current);
    return written ? kRollbackAnchorWriteWritten
                   : kRollbackAnchorWriteIndeterminate;
  }

  int32_t ReadFromRust(const uint8_t* storage_key, size_t storage_key_len,
                       uint8_t* output, size_t output_capacity,
                       size_t* output_len) {
    if (storage_key == nullptr || output == nullptr ||
        output_capacity != kRecordBytes || output_len == nullptr) {
      return kRollbackAnchorReadUnavailable;
    }
    *output_len = 0;
    const std::string storage_key_hex =
        EncodeStorageKey(storage_key, storage_key_len);
    if (!IsStorageKey(storage_key_hex)) {
      return kRollbackAnchorReadUnavailable;
    }
    ScopedMutexLock lock(operation_mutex_.Get());
    if (!lock.IsAcquired() || !EnsureTrustedRoot()) {
      return kRollbackAnchorReadUnavailable;
    }
    const RecordDescriptor descriptor{
        RecordKind::kAnchor, storage_key_hex,
        std::wstring(storage_key_hex.begin(), storage_key_hex.end()) +
            L".anchor",
        kRecordBytes};
    RecordState current = ReadRecord(descriptor);
    if (current.status == ReadStatus::kMissing) {
      WipeRecord(&current);
      return kRollbackAnchorReadMissing;
    }
    if (current.status != ReadStatus::kFound ||
        current.payload.size() != kRecordBytes) {
      WipeRecord(&current);
      return kRollbackAnchorReadUnavailable;
    }
    std::memcpy(output, current.payload.data(), current.payload.size());
    *output_len = current.payload.size();
    WipeRecord(&current);
    return kRollbackAnchorReadFound;
  }

  int32_t LoadOrCreateDeviceKey(
      const uint8_t* key_id, size_t key_id_len, uint32_t purpose,
      uint8_t* output, size_t output_capacity, size_t* output_len,
      uint32_t* protection) {
    if (output_len != nullptr) {
      *output_len = 0;
    }
    if (protection != nullptr) {
      *protection = 0;
    }
    if (key_id == nullptr || output == nullptr || output_len == nullptr ||
        protection == nullptr || output_capacity != kDeviceKeyBytes ||
        (purpose != 1 && purpose != 2 && purpose != 255)) {
      return kDeviceKeyUnavailable;
    }
    const std::string storage_id =
        DeriveDeviceKeyStorageId(key_id, key_id_len, purpose);
    if (!IsStorageKey(storage_id)) {
      return kDeviceKeyUnavailable;
    }
    ScopedMutexLock lock(operation_mutex_.Get());
    if (!lock.IsAcquired() || !EnsureTrustedRoot()) {
      return kDeviceKeyUnavailable;
    }
    const RecordDescriptor descriptor{
        RecordKind::kDeviceKey, storage_id,
        std::wstring(storage_id.begin(), storage_id.end()) + L".device_key",
        kDeviceKeyBytes};
    RecordState current = ReadRecord(descriptor);
    if (current.status == ReadStatus::kUnavailable) {
      WipeRecord(&current);
      return kDeviceKeyIndeterminate;
    }
    if (current.status == ReadStatus::kMissing) {
      std::array<uint8_t, kDeviceKeyBytes> generated{};
      if (!ReserveCreationCapacity() || !GenerateDeviceKey(&generated)) {
        ::SecureZeroMemory(generated.data(), generated.size());
        WipeRecord(&current);
        return kDeviceKeyIndeterminate;
      }
      std::vector<uint8_t> value(generated.begin(), generated.end());
      const bool written = WriteRecord(descriptor, current, value);
      SecureWipe(&value);
      WipeRecord(&current);
      if (!written) {
        ::SecureZeroMemory(generated.data(), generated.size());
        return kDeviceKeyIndeterminate;
      }
      std::memcpy(output, generated.data(), generated.size());
      ::SecureZeroMemory(generated.data(), generated.size());
    } else {
      if (current.payload.size() != kDeviceKeyBytes ||
          std::all_of(current.payload.begin(), current.payload.end(),
                      [](uint8_t value) { return value == 0; })) {
        WipeRecord(&current);
        return kDeviceKeyCorrupt;
      }
      std::memcpy(output, current.payload.data(), current.payload.size());
      WipeRecord(&current);
    }
    *output_len = kDeviceKeyBytes;
    *protection = kDeviceKeyProtectionOsBound;
    return kDeviceKeyReady;
  }

 private:
  bool EnsureTrustedRoot() {
    if (trusted_root_.IsValid()) {
      return true;
    }
    if (nt_create_file_ == nullptr || !operation_mutex_.IsValid()) {
      return false;
    }
    const std::optional<std::wstring> local_path = LocalAppDataPath();
    std::optional<std::wstring> product = QueryVersionString(L"ProductName");
    if (!product.has_value()) {
      product = ExecutableStem();
    }
    if (!local_path.has_value()) {
      return false;
    }
    if (!product.has_value()) {
      return false;
    }
    const auto split = SplitDriveAbsolute(*local_path);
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
    for (size_t index = 0; index < split->second.size(); ++index) {
      ScopedHandle next;
      ACCESS_MASK access = FILE_LIST_DIRECTORY | FILE_TRAVERSE |
                           FILE_READ_ATTRIBUTES | SYNCHRONIZE;
      if (index + 1 == split->second.size()) {
        access |= FILE_ADD_SUBDIRECTORY;
      }
      if (NtOpenRelative(nt_create_file_, current.Get(), split->second[index],
                         access, kTrustedDirectoryShareAccess, FILE_OPEN,
                         FILE_DIRECTORY_FILE, &next) !=
              RelativeOpenResult::kOpened ||
          !IsPlainDirectory(next.Get())) {
        return false;
      }
      current = std::move(next);
    }

    std::vector<std::wstring> managed;
    const std::optional<std::wstring> company =
        QueryVersionString(L"CompanyName");
    if (company.has_value()) {
      managed.push_back(*company);
    }
    managed.push_back(*product);
    managed.emplace_back(kStoreDirectory);
    for (size_t index = 0; index < managed.size(); ++index) {
      if (!IsSafeComponent(managed[index])) {
        return false;
      }
      ScopedHandle next;
      ACCESS_MASK access = FILE_LIST_DIRECTORY | FILE_TRAVERSE |
                           FILE_ADD_SUBDIRECTORY | FILE_READ_ATTRIBUTES |
                           SYNCHRONIZE;
      if (index + 1 == managed.size()) {
        access |= FILE_ADD_FILE | FILE_DELETE_CHILD;
      }
      if (NtOpenRelative(nt_create_file_, current.Get(), managed[index], access,
                         kTrustedDirectoryShareAccess, FILE_OPEN_IF,
                         FILE_DIRECTORY_FILE, &next) !=
              RelativeOpenResult::kOpened ||
          !IsPlainDirectory(next.Get())) {
        return false;
      }
      current = std::move(next);
    }
    trusted_root_ = std::move(current);
    return true;
  }

  std::wstring SlotFileName(const RecordDescriptor& descriptor,
                            size_t slot) const {
    return descriptor.file_base + (slot == 0 ? L".0" : L".1");
  }

  std::wstring PendingSlotFileName(const RecordDescriptor& descriptor,
                                   size_t slot) const {
    return SlotFileName(descriptor, slot) + L".pending";
  }

  bool PublishSlot(HANDLE pending_file, const std::wstring& destination,
                   bool replace_existing) {
    if (nt_set_information_file_ == nullptr || !trusted_root_.IsValid() ||
        !IsSafeComponent(destination) ||
        destination.size() >
            static_cast<size_t>(std::numeric_limits<DWORD>::max() /
                                sizeof(wchar_t))) {
      return false;
    }
    const size_t name_bytes = destination.size() * sizeof(wchar_t);
    const size_t buffer_bytes = offsetof(FILE_RENAME_INFO, FileName) + name_bytes;
    if (buffer_bytes > std::numeric_limits<DWORD>::max()) {
      return false;
    }
    HLOCAL allocation = ::LocalAlloc(LPTR, buffer_bytes);
    if (allocation == nullptr) {
      return false;
    }
    auto* rename = static_cast<FILE_RENAME_INFO*>(allocation);
    rename->ReplaceIfExists = replace_existing ? TRUE : FALSE;
    rename->RootDirectory = trusted_root_.Get();
    rename->FileNameLength = static_cast<DWORD>(name_bytes);
    std::memcpy(rename->FileName, destination.data(), name_bytes);
    IO_STATUS_BLOCK io_status{};
    const NTSTATUS status = nt_set_information_file_(
        pending_file, &io_status, rename, static_cast<ULONG>(buffer_bytes),
        kFileRenameInformation);
    const bool published = NtSucceeded(status);
    ::LocalFree(allocation);
    return published;
  }

  SlotRecord ReadSlotFromHandle(const RecordDescriptor& descriptor,
                                size_t slot, HANDLE file) {
    SlotRecord output;
    output.status = ReadStatus::kUnavailable;
    size_t length = 0;
    if (!IsPlainBoundedFile(file, &length)) {
      return output;
    }
    LARGE_INTEGER zero{};
    if (!::SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) {
      return output;
    }
    std::vector<uint8_t> blob(length);
    size_t offset = 0;
    while (offset < blob.size()) {
      DWORD read = 0;
      const DWORD requested = static_cast<DWORD>(blob.size() - offset);
      if (!::ReadFile(file, blob.data() + offset, requested, &read, nullptr) ||
          read == 0) {
        SecureWipe(&blob);
        return output;
      }
      offset += read;
    }
    size_t final_length = 0;
    if (!IsPlainBoundedFile(file, &final_length) || final_length != length ||
        !UnprotectEnvelope(descriptor, slot, blob, &output)) {
      SecureWipe(&blob);
      WipeSlot(&output);
      output.status = ReadStatus::kUnavailable;
      return output;
    }
    SecureWipe(&blob);
    return output;
  }

  SlotRecord ReadSlot(const RecordDescriptor& descriptor, size_t slot) {
    ScopedHandle file;
    const RelativeOpenResult opened = NtOpenRelative(
        nt_create_file_, trusted_root_.Get(), SlotFileName(descriptor, slot),
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, 0, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE, &file);
    if (opened == RelativeOpenResult::kNotFound) {
      return SlotRecord{};
    }
    if (opened != RelativeOpenResult::kOpened) {
      SlotRecord unavailable;
      unavailable.status = ReadStatus::kUnavailable;
      return unavailable;
    }
    return ReadSlotFromHandle(descriptor, slot, file.Get());
  }

  RecordState ReadRecord(const RecordDescriptor& descriptor) {
    // Once created, both leaves must exist. The generation-zero slot-one
    // marker commits to the first payload so a marker-only process crash can
    // restore only the exact authenticated value, never an attacker-selected
    // replacement.
    RecordState output;
    output.slots[0] = ReadSlot(descriptor, 0);
    output.slots[1] = ReadSlot(descriptor, 1);
    if (output.slots[0].status == ReadStatus::kUnavailable ||
        output.slots[1].status == ReadStatus::kUnavailable) {
      output.status = ReadStatus::kUnavailable;
      return output;
    }
    bool missing_zero = output.slots[0].status == ReadStatus::kMissing;
    const bool missing_one = output.slots[1].status == ReadStatus::kMissing;
    if (missing_zero && missing_one) {
      output.status = ReadStatus::kMissing;
      return output;
    }
    const SlotRecord& marker = output.slots[1];
    if (missing_zero && !missing_one && marker.generation == 0 &&
        marker.payload.size() == descriptor.payload_bytes) {
      if (!WriteSlot(descriptor, 0, 1, marker.payload, nullptr)) {
        output.status = ReadStatus::kUnavailable;
        return output;
      }
      output.slots[0] = ReadSlot(descriptor, 0);
      missing_zero = output.slots[0].status == ReadStatus::kMissing;
    }
    if (missing_zero || missing_one) {
      output.status = ReadStatus::kUnavailable;
      return output;
    }
    const SlotRecord& zero = output.slots[0];
    const SlotRecord& one = output.slots[1];
    if (zero.generation == 0 ||
        (one.generation == 0 && zero.generation != 1) ||
        zero.generation == one.generation) {
      output.status = ReadStatus::kUnavailable;
      return output;
    }
    const SlotRecord& current =
        zero.generation > one.generation ? zero : one;
    const SlotRecord& previous =
        zero.generation > one.generation ? one : zero;
    if (current.generation - previous.generation != 1) {
      output.status = ReadStatus::kUnavailable;
      return output;
    }
    if (previous.generation == 0 && !previous.payload.empty() &&
        !ConstantTimeEqual(previous.payload, current.payload)) {
      output.status = ReadStatus::kUnavailable;
      return output;
    }
    output.status = ReadStatus::kFound;
    output.generation = current.generation;
    output.payload = current.payload;
    return output;
  }

  bool WriteAll(HANDLE file, const std::vector<uint8_t>& bytes) {
    LARGE_INTEGER zero{};
    if (!::SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) {
      return false;
    }
    size_t offset = 0;
#ifdef CVT_ROLLBACK_ANCHOR_PROCESS_PROBE
    if (IsProcessFaultConfigured(kProcessFaultAfterSlotPartialWrite) &&
        !bytes.empty()) {
      DWORD written = 0;
      const DWORD requested = static_cast<DWORD>(
          std::max<size_t>(1, bytes.size() / static_cast<size_t>(2)));
      if (!::WriteFile(file, bytes.data(), requested, &written, nullptr) ||
          written == 0 || !::FlushFileBuffers(file)) {
        return false;
      }
      offset = written;
      ApplyProcessFault(kProcessFaultAfterSlotPartialWrite);
    }
#endif
    while (offset < bytes.size()) {
      DWORD written = 0;
      const DWORD requested = static_cast<DWORD>(bytes.size() - offset);
      if (!::WriteFile(file, bytes.data() + offset, requested, &written,
                       nullptr) ||
          written == 0) {
        return false;
      }
      offset += written;
    }
    if (!::SetEndOfFile(file) || !::FlushFileBuffers(file)) {
      return false;
    }
#ifdef CVT_ROLLBACK_ANCHOR_PROCESS_PROBE
    ApplyProcessFault(kProcessFaultAfterSlotFlush);
#endif
    return true;
  }

  bool WriteSlot(const RecordDescriptor& descriptor, size_t slot,
                 uint64_t generation, const std::vector<uint8_t>& payload,
                 const SlotRecord* expected) {
    std::vector<uint8_t> plaintext =
        EncodeEnvelope(descriptor, slot, generation, payload);
    std::vector<uint8_t> protected_blob;
    if (!ProtectEnvelope(descriptor, slot, plaintext, &protected_blob)) {
      SecureWipe(&plaintext);
      return false;
    }
    SecureWipe(&plaintext);
    SlotRecord actual = ReadSlot(descriptor, slot);
    const bool expected_matches =
        expected == nullptr
            ? actual.status == ReadStatus::kMissing
            : actual.status == ReadStatus::kFound &&
                  actual.generation == expected->generation &&
                  ConstantTimeEqual(actual.payload, expected->payload);
    WipeSlot(&actual);
    if (!expected_matches) {
      SecureWipe(&protected_blob);
      return false;
    }
    const std::wstring pending_name = PendingSlotFileName(descriptor, slot);
    const ACCESS_MASK pending_access =
        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | DELETE |
        SYNCHRONIZE;
    ScopedHandle pending;
    RelativeOpenResult opened =
        NtOpenRelative(nt_create_file_, trusted_root_.Get(), pending_name,
                       pending_access, 0, FILE_OPEN, FILE_NON_DIRECTORY_FILE,
                       &pending);
    if (opened == RelativeOpenResult::kNotFound) {
      opened = NtOpenRelative(nt_create_file_, trusted_root_.Get(),
                              pending_name, pending_access, 0, FILE_CREATE,
                              FILE_NON_DIRECTORY_FILE, &pending);
    }
    if (opened != RelativeOpenResult::kOpened ||
        !IsPlainFile(pending.Get())) {
      SecureWipe(&protected_blob);
      return false;
    }
#ifdef CVT_ROLLBACK_ANCHOR_PROCESS_PROBE
    ApplyProcessFault(kProcessFaultAfterSlotOpen);
#endif
    const bool written = WriteAll(pending.Get(), protected_blob);
    SecureWipe(&protected_blob);
    if (!written) {
      return false;
    }
    SlotRecord verified = ReadSlotFromHandle(descriptor, slot, pending.Get());
    const bool matches = verified.status == ReadStatus::kFound &&
                          verified.generation == generation &&
                          ConstantTimeEqual(verified.payload, payload);
    WipeSlot(&verified);
    if (!matches ||
        !PublishSlot(pending.Get(), SlotFileName(descriptor, slot),
                     expected != nullptr)) {
      return false;
    }
#ifdef CVT_ROLLBACK_ANCHOR_PROCESS_PROBE
    ApplyProcessFault(kProcessFaultAfterSlotRename);
#endif
    return true;
  }

  bool WriteRecord(const RecordDescriptor& descriptor,
                   const RecordState& previous,
                   const std::vector<uint8_t>& payload) {
    if (payload.size() != descriptor.payload_bytes ||
        payload.size() > kMaximumPayloadBytes ||
        previous.status == ReadStatus::kUnavailable ||
        previous.generation == std::numeric_limits<uint64_t>::max()) {
      return false;
    }
    if (previous.status == ReadStatus::kMissing) {
      if (!WriteSlot(descriptor, 1, 0, payload, nullptr) ||
          !WriteSlot(descriptor, 0, 1, payload, nullptr)) {
        return false;
      }
      return true;
    }
    const uint64_t generation = previous.generation + 1;
    const size_t slot = static_cast<size_t>((generation - 1) & 1U);
    return WriteSlot(descriptor, slot, generation, payload,
                     &previous.slots[slot]);
  }

  bool ReserveCreationCapacity() {
    const RecordDescriptor descriptor{RecordKind::kCount, "",
                                      kCountFileBase, 12};
    RecordState state = ReadRecord(descriptor);
    if (state.status == ReadStatus::kUnavailable) {
      WipeRecord(&state);
      return false;
    }
    uint32_t count = 0;
    if (state.status == ReadStatus::kFound) {
      if (state.payload.size() != 12 ||
          !std::equal(kCountMagic.begin(), kCountMagic.end(),
                      state.payload.begin()) ||
          !ReadUint32(state.payload, 8, &count) ||
          count > kMaximumStorageEntries) {
        WipeRecord(&state);
        return false;
      }
    }
    if (count >= kMaximumStorageEntries) {
      WipeRecord(&state);
      return false;
    }
    std::vector<uint8_t> next(kCountMagic.begin(), kCountMagic.end());
    AppendUint32(&next, count + 1);
    // Reserve first. A crash may consume capacity, but cannot make the
    // persistent tombstone count underestimate successful creations.
    const bool written = WriteRecord(descriptor, state, next);
    SecureWipe(&next);
    WipeRecord(&state);
    return written;
  }

  NtCreateFileFunction nt_create_file_ = nullptr;
  NtSetInformationFileFunction nt_set_information_file_ = nullptr;
  ScopedHandle operation_mutex_;
  ScopedHandle trusted_root_;
};

extern "C" uintptr_t cvt_windows_rollback_anchor_context() noexcept {
  return Store::ProcessInstance().NativeContext();
}

bool SecureCommunicationProbeDatabasePath(uint64_t schema_id,
                                          std::wstring* output) noexcept {
  if (output == nullptr) return false;
  output->clear();
  try {
    return Store::ProcessInstance().ProbeDatabasePath(schema_id, output);
  } catch (...) {
    output->clear();
    return false;
  }
}

extern "C" int32_t cvt_windows_rollback_anchor_read(
    uintptr_t context, const uint8_t* storage_key, size_t storage_key_len,
    uint8_t* output, size_t output_capacity, size_t* output_len) noexcept {
  Store& store = Store::ProcessInstance();
  if (context != store.NativeContext()) {
    return kRollbackAnchorReadUnavailable;
  }
  try {
    return store.ReadFromRust(storage_key, storage_key_len, output,
                              output_capacity, output_len);
  } catch (...) {
    return kRollbackAnchorReadUnavailable;
  }
}

extern "C" int32_t cvt_windows_rollback_anchor_compare_and_write(
    uintptr_t context, const uint8_t* storage_key, size_t storage_key_len,
    uint8_t expected_present, const uint8_t* expected, size_t expected_len,
    const uint8_t* replacement, size_t replacement_len) noexcept {
  Store& store = Store::ProcessInstance();
  if (context != store.NativeContext()) {
    return kRollbackAnchorWriteUnavailable;
  }
#ifdef CVT_ROLLBACK_ANCHOR_PROCESS_PROBE
  ApplyProcessFault(kProcessFaultBeforeWrite);
#endif
  try {
    const int32_t status = store.CompareAndWriteFromRust(
        storage_key, storage_key_len, expected_present, expected, expected_len,
        replacement, replacement_len);
#ifdef CVT_ROLLBACK_ANCHOR_PROCESS_PROBE
    if (status == kRollbackAnchorWriteWritten) {
      ApplyProcessFault(kProcessFaultAfterWrite);
    }
#endif
    return status;
  } catch (...) {
    return kRollbackAnchorWriteIndeterminate;
  }
}

extern "C" int32_t cvt_windows_device_key_load_or_create(
    uintptr_t context, const uint8_t* key_id, size_t key_id_len,
    uint32_t purpose, uint8_t* output, size_t output_capacity,
    size_t* output_len, uint32_t* protection) noexcept {
  Store& store = Store::ProcessInstance();
  if (context != store.NativeContext()) {
    if (output_len != nullptr) {
      *output_len = 0;
    }
    if (protection != nullptr) {
      *protection = 0;
    }
    return kDeviceKeyUnavailable;
  }
  try {
    return store.LoadOrCreateDeviceKey(key_id, key_id_len, purpose, output,
                                       output_capacity, output_len, protection);
  } catch (...) {
    if (output_len != nullptr) {
      *output_len = 0;
    }
    if (protection != nullptr) {
      *protection = 0;
    }
    return kDeviceKeyIndeterminate;
  }
}

#ifdef CVT_ROLLBACK_ANCHOR_PROCESS_PROBE
extern "C" int32_t cvt_windows_rollback_anchor_configure_process_fault(
    uint32_t action, uint32_t write_ordinal) noexcept {
  if (action == 0 || action > kMaximumProcessFaultPoint ||
      write_ordinal == 0 || write_ordinal > 16) {
    return ERROR_INVALID_PARAMETER;
  }
  g_process_fault_occurrence.store(0, std::memory_order_relaxed);
  g_process_fault_ordinal.store(write_ordinal, std::memory_order_relaxed);
  g_process_fault_action.store(action, std::memory_order_relaxed);
  return ERROR_SUCCESS;
}
#endif
