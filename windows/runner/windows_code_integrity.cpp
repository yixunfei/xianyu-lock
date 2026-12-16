#include "windows_code_integrity.h"

#include <softpub.h>
#include <wintrust.h>

#include <array>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace {

constexpr wchar_t kCoreLibraryName[] = L"cipher_vault_crypto_core.dll";

class ScopedHandle final {
 public:
  explicit ScopedHandle(HANDLE value = INVALID_HANDLE_VALUE) : value_(value) {}
  ~ScopedHandle() {
    if (value_ != INVALID_HANDLE_VALUE) {
      ::CloseHandle(value_);
    }
  }

  ScopedHandle(const ScopedHandle&) = delete;
  ScopedHandle& operator=(const ScopedHandle&) = delete;

  HANDLE get() const { return value_; }
  bool valid() const { return value_ != INVALID_HANDLE_VALUE; }

 private:
  HANDLE value_;
};

std::optional<std::wstring> ModulePath(HMODULE module) {
  std::array<wchar_t, 32768> path{};
  const DWORD length = ::GetModuleFileNameW(
      module, path.data(), static_cast<DWORD>(path.size()));
  if (length == 0 || length >= path.size()) {
    return std::nullopt;
  }
  return std::wstring(path.data(), length);
}

std::optional<std::wstring> CoreLibraryPath() {
  const auto executable_path = ModulePath(nullptr);
  if (!executable_path) {
    return std::nullopt;
  }
  const size_t separator = executable_path->find_last_of(L"\\/");
  if (separator == std::wstring::npos) {
    return std::nullopt;
  }
  std::wstring core_path = executable_path->substr(0, separator + 1);
  core_path.append(kCoreLibraryName);
  std::array<wchar_t, 32768> absolute_path{};
  const DWORD required = ::GetFullPathNameW(
      core_path.c_str(), static_cast<DWORD>(absolute_path.size()),
      absolute_path.data(), nullptr);
  if (required == 0 || required >= absolute_path.size()) {
    return std::nullopt;
  }
  return std::wstring(absolute_path.data(), required);
}

ScopedHandle OpenPinnedFile(const std::wstring& path) {
  return ScopedHandle(::CreateFileW(
      path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
}

ScopedHandle OpenPinnedDirectory(const std::wstring& file_path) {
  const size_t separator = file_path.find_last_of(L"\\/");
  if (separator == std::wstring::npos) {
    return ScopedHandle();
  }
  const std::wstring directory = file_path.substr(0, separator);
  return ScopedHandle(::CreateFileW(
      directory.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
}

bool CopySignerCertificate(const WINTRUST_DATA& trust_data,
                           std::vector<unsigned char>* certificate) {
  if (certificate == nullptr || trust_data.hWVTStateData == nullptr) {
    return false;
  }
  auto* provider_data =
      ::WTHelperProvDataFromStateData(trust_data.hWVTStateData);
  auto* signer = provider_data == nullptr
                     ? nullptr
                     : ::WTHelperGetProvSignerFromChain(provider_data, 0,
                                                        FALSE, 0);
  if (signer == nullptr || signer->csCertChain == 0 ||
      signer->pasCertChain == nullptr ||
      signer->pasCertChain[0].pCert == nullptr) {
    return false;
  }
  const PCCERT_CONTEXT context = signer->pasCertChain[0].pCert;
  certificate->assign(context->pbCertEncoded,
                      context->pbCertEncoded + context->cbCertEncoded);
  return !certificate->empty();
}

enum class AuthenticodeStatus { kUnsigned, kTrusted, kInvalid };

AuthenticodeStatus ReadAuthenticodeSigner(
    const std::wstring& path, HANDLE file,
    std::vector<unsigned char>* certificate) {
  WINTRUST_FILE_INFO file_info{};
  file_info.cbStruct = sizeof(file_info);
  file_info.pcwszFilePath = path.c_str();
  file_info.hFile = file;

  WINTRUST_DATA trust_data{};
  trust_data.cbStruct = sizeof(trust_data);
  trust_data.dwUIChoice = WTD_UI_NONE;
  trust_data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
  trust_data.dwUnionChoice = WTD_CHOICE_FILE;
  trust_data.pFile = &file_info;
  trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
  trust_data.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;

  GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  const LONG status = ::WinVerifyTrust(nullptr, &policy, &trust_data);
  const bool valid = status == ERROR_SUCCESS &&
                     CopySignerCertificate(trust_data, certificate);
  trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
  ::WinVerifyTrust(nullptr, &policy, &trust_data);
  if (valid) {
    return AuthenticodeStatus::kTrusted;
  }
  return status == TRUST_E_NOSIGNATURE ? AuthenticodeStatus::kUnsigned
                                       : AuthenticodeStatus::kInvalid;
}

bool SameFileIdentity(HANDLE left, HANDLE right) {
  BY_HANDLE_FILE_INFORMATION left_info{};
  BY_HANDLE_FILE_INFORMATION right_info{};
  if (!::GetFileInformationByHandle(left, &left_info) ||
      !::GetFileInformationByHandle(right, &right_info)) {
    return false;
  }
  return left_info.dwVolumeSerialNumber == right_info.dwVolumeSerialNumber &&
         left_info.nFileIndexHigh == right_info.nFileIndexHigh &&
         left_info.nFileIndexLow == right_info.nFileIndexLow;
}

bool LoadedModuleMatchesFile(HMODULE module, HANDLE expected_file) {
  const auto loaded_path = ModulePath(module);
  if (!loaded_path) {
    return false;
  }
  const ScopedHandle loaded_file = OpenPinnedFile(*loaded_path);
  return loaded_file.valid() && SameFileIdentity(expected_file, loaded_file.get());
}

bool VerifyPublisherPolicy(const std::wstring& executable_path,
                           HANDLE executable_file,
                           const std::wstring& core_path, HANDLE core_file) {
  std::vector<unsigned char> executable_signer;
  std::vector<unsigned char> core_signer;
  const AuthenticodeStatus executable_status = ReadAuthenticodeSigner(
      executable_path, executable_file, &executable_signer);
  if (executable_status == AuthenticodeStatus::kInvalid) {
    return false;
  }
  const AuthenticodeStatus core_status =
      ReadAuthenticodeSigner(core_path, core_file, &core_signer);
  if (executable_status == AuthenticodeStatus::kUnsigned) {
    return core_status == AuthenticodeStatus::kUnsigned;
  }
  return core_status == AuthenticodeStatus::kTrusted &&
         executable_signer.size() == core_signer.size() &&
         std::memcmp(executable_signer.data(), core_signer.data(),
                     executable_signer.size()) == 0;
}

}  // namespace

HMODULE LoadTrustedApplicationCore() noexcept {
  const auto executable_path = ModulePath(nullptr);
  const auto core_path = CoreLibraryPath();
  if (!executable_path || !core_path) {
    ::SetLastError(ERROR_PATH_NOT_FOUND);
    return nullptr;
  }
  const ScopedHandle application_directory = OpenPinnedDirectory(*core_path);
  const ScopedHandle core_file = OpenPinnedFile(*core_path);
  if (!application_directory.valid() || !core_file.valid()) {
    if (::GetLastError() == ERROR_SUCCESS) {
      ::SetLastError(ERROR_FILE_NOT_FOUND);
    }
    return nullptr;
  }
  const ScopedHandle executable_file = OpenPinnedFile(*executable_path);
  if (!executable_file.valid() ||
      !VerifyPublisherPolicy(*executable_path, executable_file.get(),
                             *core_path, core_file.get())) {
    ::SetLastError(static_cast<DWORD>(TRUST_E_SUBJECT_NOT_TRUSTED));
    return nullptr;
  }
  HMODULE module = ::LoadLibraryExW(
      core_path->c_str(), nullptr,
      LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
  // LoadLibraryExW may reuse an existing mapping. Accept it only when that
  // mapping resolves to the exact pinned file opened above; a planted module
  // with the same base name is rejected after releasing our loader reference.
  if (module != nullptr && !LoadedModuleMatchesFile(module, core_file.get())) {
    ::FreeLibrary(module);
    ::SetLastError(ERROR_FILE_INVALID);
    return nullptr;
  }
  if (module != nullptr) {
    ::SetLastError(ERROR_SUCCESS);
  }
  return module;
}
