#include "secure_communication_storage_probe.h"

#include <windows.h>

#include <array>
#include <fstream>
#include <string>

#include "rollback_anchor_store.h"
#include "secure_communication_checkpoint_host.h"
#include "secure_communication_device_key_host.h"
#include "windows_code_integrity.h"

namespace {

struct ScopedCoreLibrary {
  HMODULE module = LoadTrustedApplicationCore();
  ~ScopedCoreLibrary() { if (module != nullptr) ::FreeLibrary(module); }
  ScopedCoreLibrary() = default;
  ScopedCoreLibrary(const ScopedCoreLibrary&) = delete;
  ScopedCoreLibrary& operator=(const ScopedCoreLibrary&) = delete;
};

// Opt-in diagnostics contain only fixed stages and status codes, never paths,
// keys, record bytes or identity values. Logging cannot affect admission.
void Trace(const char* stage, int64_t code) noexcept {
  try {
    std::array<wchar_t, 4096> directory{};
    const DWORD length = ::GetEnvironmentVariableW(
        L"CVT_COMMUNICATION_NATIVE_DIAGNOSTICS_DIR", directory.data(),
        static_cast<DWORD>(directory.size()));
    if (length < 3 || length >= directory.size() || directory[1] != L':' ||
        directory[2] != L'\\') return;
    const auto file = std::wstring(directory.data(), length) + L"\\storage-probe.jsonl";
    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    if (::GetFileAttributesExW(file.c_str(), GetFileExInfoStandard, &attributes) &&
        (attributes.nFileSizeHigh != 0 || attributes.nFileSizeLow >= 128 * 1024)) return;
    std::ofstream output(file, std::ios::app);
    output << "{\"stage\":\"" << stage << "\",\"code\":" << code << "}\n";
  } catch (...) {}
}

bool VerifyDatabaseFiles(const std::wstring& path) {
  for (const auto* suffix : {L"", L"-wal", L"-shm", L"-journal"}) {
    const std::wstring file = path + suffix;
    const HANDLE handle = ::CreateFileW(
        file.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
      if (::GetLastError() == ERROR_FILE_NOT_FOUND) continue;
      return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    const bool valid = ::GetFileInformationByHandle(handle, &info) &&
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT |
                                 FILE_ATTRIBUTE_DIRECTORY)) == 0 &&
        info.nNumberOfLinks == 1;
    ::CloseHandle(handle);
    if (!valid) return false;
  }
  return true;
}

bool ProbeDatabase() {
  const ScopedCoreLibrary core;
  if (core.module == nullptr) { Trace("probe_module", ::GetLastError()); return false; }
  using Schema = uint64_t (*)();
  const auto schema = reinterpret_cast<Schema>(::GetProcAddress(
      core.module, "cvt_secure_communication_encrypted_store_probe_schema"));
  if (schema == nullptr) { Trace("probe_schema", ::GetLastError()); return false; }
  std::wstring path;
  if (!SecureCommunicationProbeDatabasePath(schema(), &path)) { Trace("probe_path", 1); return false; }
  if (!VerifyDatabaseFiles(path)) { Trace("probe_files_before", ::GetLastError()); return false; }
  std::array<char, 4096> utf8{};
  const int length = ::WideCharToMultiByte(
      CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()),
      utf8.data(), static_cast<int>(utf8.size()), nullptr, nullptr);
  if (length <= 0) { Trace("probe_path_encoding", ::GetLastError()); return false; }
  using Probe = int32_t (*)(const uint8_t*, size_t);
  const auto probe = reinterpret_cast<Probe>(::GetProcAddress(
      core.module, "cvt_secure_communication_encrypted_store_probe"));
  const auto code = probe == nullptr ? -1 :
      probe(reinterpret_cast<const uint8_t*>(utf8.data()), static_cast<size_t>(length));
  Trace("encrypted_store", code);
  return code == 0 && VerifyDatabaseFiles(path);
}

}  // namespace

SecureCommunicationStorageStatus ProbeSecureCommunicationStorage() noexcept {
  SecureCommunicationStorageStatus result;
  try {
    const auto context = cvt_windows_rollback_anchor_context();
    auto& keys = SecureCommunicationDeviceKeyHost::Instance();
    result.device_key = keys.Initialize(context, cvt_windows_device_key_load_or_create) &&
                        keys.ProbeRuntime();
    Trace("device_key", keys.last_error());
    auto& checkpoints = SecureCommunicationCheckpointHost::Instance();
    result.exact_checkpoint = checkpoints.Initialize(
        context, cvt_windows_rollback_anchor_read,
        cvt_windows_rollback_anchor_compare_and_write) && checkpoints.ProbeRuntime();
    Trace("checkpoint", checkpoints.last_error());
    result.encrypted_store = result.device_key && result.exact_checkpoint && ProbeDatabase();
    if (!result.encrypted_store) RevokeSecureCommunicationRuntime();
  } catch (...) {
    RevokeSecureCommunicationRuntime();
    return {};
  }
  return result;
}

void RevokeSecureCommunicationRuntime() noexcept {
  const HMODULE module = LoadTrustedApplicationCore();
  if (module == nullptr) return;
  using Revoke = void (*)();
  const auto revoke = reinterpret_cast<Revoke>(::GetProcAddress(
      module, "cvt_secure_communication_runtime_revoke"));
  if (revoke != nullptr) revoke();
  ::FreeLibrary(module);
}
