#include "password_derivation_hello.h"
#include "secure_secret_native_core.h"

#include <robuffer.h>
#include <winrt/Windows.Security.Credentials.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.Streams.h>
#include <array>
#include <cstring>
#include <vector>

namespace {
using namespace winrt::Windows::Security::Credentials;
using namespace winrt::Windows::Security::Cryptography;
using namespace winrt::Windows::Security::Cryptography::Core;
constexpr size_t kSealedBytes = 71;
constexpr char kNamePrefix[] = "CipherVault.PasswordDerivation.v1.";
#ifdef CVT_TEST_PRODUCT_NAME
constexpr wchar_t kRegistry[] = L"Software\\" CVT_TEST_PRODUCT_NAME L"\\PasswordDerivationHelloV1";
#else
constexpr wchar_t kRegistry[] = L"Software\\CipherVaultToolbox\\PasswordDerivationHelloV1";
#endif

using DeviceSeal = int32_t (*)(uint64_t, const uint8_t*, size_t, const uint8_t*, size_t, uint8_t*, size_t);
using DeviceOpen = int32_t (*)(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, uint64_t*);

struct Record {
  std::string name;
  std::array<uint8_t, kSealedBytes> encrypted{};
};

std::wstring Wide(const std::string& value) { return std::wstring(value.begin(), value.end()); }

// An unreadable or malformed record may still be the user's only binding.
bool RecordAbsent(const std::string& salt) {
  DWORD size = 0;
  const auto status = ::RegGetValueW(HKEY_CURRENT_USER, kRegistry, Wide(salt).c_str(),
                                    RRF_RT_ANY, nullptr, nullptr, &size);
  return status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND;
}

bool ReadRecord(const std::string& salt, Record* record) {
  DWORD size = 0;
  const auto name = Wide(salt);
  if (::RegGetValueW(HKEY_CURRENT_USER, kRegistry, name.c_str(), RRF_RT_REG_BINARY, nullptr, nullptr, &size) != ERROR_SUCCESS ||
      size < kSealedBytes + 4 || size > 512) return false;
  std::vector<uint8_t> bytes(size);
  if (::RegGetValueW(HKEY_CURRENT_USER, kRegistry, name.c_str(), RRF_RT_REG_BINARY, nullptr, bytes.data(), &size) != ERROR_SUCCESS || size != bytes.size()) return false;
  uint32_t length = 0;
  std::memcpy(&length, bytes.data(), 4);
  if (length > 200 || size != 4 + length + kSealedBytes) return false;
  record->name.assign(reinterpret_cast<const char*>(bytes.data() + 4), length);
  const std::string prefix = std::string(kNamePrefix) + salt + ".";
  if (record->name.rfind(prefix, 0) != 0) return false;
  for (const unsigned char c : record->name) {
    if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') &&
        c != '.' && c != '-' && c != '_' && c != '{' && c != '}') return false;
  }
  std::memcpy(record->encrypted.data(), bytes.data() + 4 + length, kSealedBytes);
  return true;
}

bool WriteRecord(const std::string& salt, const Record& record) {
  HKEY key = nullptr;
  if (::RegCreateKeyExW(HKEY_CURRENT_USER, kRegistry, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) return false;
  const auto length = static_cast<uint32_t>(record.name.size());
  std::vector<uint8_t> bytes(4 + length + kSealedBytes);
  std::memcpy(bytes.data(), &length, 4);
  std::memcpy(bytes.data() + 4, record.name.data(), length);
  std::memcpy(bytes.data() + 4 + length, record.encrypted.data(), kSealedBytes);
  const auto name = Wide(salt);
  const bool ok = ::RegSetValueExW(key, name.c_str(), 0, REG_BINARY, bytes.data(), static_cast<DWORD>(bytes.size())) == ERROR_SUCCESS;
  ::RegCloseKey(key);
  return ok;
}

template <typename T>
auto Await(PasswordDerivationHelloOperation& operation, const T& task) {
  {
    std::lock_guard<std::mutex> lock(operation.async_mutex);
    if (operation.cancelled.load()) throw winrt::hresult_canceled();
    operation.pending = task.template as<winrt::Windows::Foundation::IAsyncInfo>();
  }
  auto result = task.get();
  {
    std::lock_guard<std::mutex> lock(operation.async_mutex);
    operation.pending = nullptr;
  }
  if (operation.cancelled.load()) throw winrt::hresult_canceled();
  return result;
}

struct SignatureBytes final {
  winrt::Windows::Storage::Streams::IBuffer buffer{nullptr};
  uint8_t* data = nullptr;
  explicit SignatureBytes(winrt::Windows::Storage::Streams::IBuffer value) : buffer(value) {
    auto access = buffer.as<::Windows::Storage::Streams::IBufferByteAccess>();
    winrt::check_hresult(access->Buffer(&data));
  }
  ~SignatureBytes() { if (data != nullptr) ::SecureZeroMemory(data, buffer.Length()); }
};

void Transform(PasswordDerivationHelloOperation& operation, const KeyCredential& credential, Record& record) {
  // This message is dedicated to wrapping and includes the exact key alias.
  // Its signature is confidential key material: it must never be logged or sent
  // to a relying party. Verify the deterministic RSA-PKCS1/SHA256 contract.
  const std::string challenge = "cipher-vault/password-derivation/hello-wrap/v1:" + record.name;
  auto input = CryptographicBuffer::ConvertStringToBinary(winrt::to_hstring(challenge), BinaryStringEncoding::Utf8);
  auto signed_value = Await(operation, credential.RequestSignAsync(input));
  if (signed_value.Status() != KeyCredentialStatus::Success) return;
  SignatureBytes signature(signed_value.Result());
  if (signature.buffer.Length() != 256) return;
  auto provider = AsymmetricKeyAlgorithmProvider::OpenAlgorithm(AsymmetricAlgorithmNames::RsaSignPkcs1Sha256());
  auto public_key = provider.ImportPublicKey(credential.RetrievePublicKey(CryptographicPublicKeyBlobType::X509SubjectPublicKeyInfo),
      CryptographicPublicKeyBlobType::X509SubjectPublicKeyInfo);
  if (!CryptographicEngine::VerifySignature(public_key, input, signature.buffer)) return;
  const auto salt = reinterpret_cast<const uint8_t*>(operation.salt.data());
  if (operation.cancelled.load()) return;
  if (operation.method == "enroll" || operation.method == "restore") {
    auto seal = reinterpret_cast<DeviceSeal>(::GetProcAddress(CoreApi().module, "cvt_password_derivation_device_seal"));
    if (seal == nullptr || seal(operation.factor, signature.data, 256, salt, operation.salt.size(),
        record.encrypted.data(), record.encrypted.size()) != 0) return;
    if (operation.method == "enroll" && !RecordAbsent(operation.salt)) return;
    if (!operation.cancelled.load() && WriteRecord(operation.salt, record)) operation.status = "accepted";
  } else {
    auto open = reinterpret_cast<DeviceOpen>(::GetProcAddress(CoreApi().module, "cvt_password_derivation_device_open"));
    if (open != nullptr && open(signature.data, 256, salt, operation.salt.size(), record.encrypted.data(),
        record.encrypted.size(), &operation.output_handle) == 0) operation.status = "accepted";
  }
}

struct NewKeyCleanup final {
  std::string name;
  bool committed = false;
  ~NewKeyCleanup() {
    if (name.empty() || committed) return;
    try { KeyCredentialManager::DeleteAsync(winrt::to_hstring(name)).get(); } catch (...) {}
  }
};

void ExecuteBound(PasswordDerivationHelloOperation& operation) {
  operation.supported = Await(operation, KeyCredentialManager::IsSupportedAsync());
  if (!operation.supported || operation.method == "capabilities") return;
  Record record, previous;
  if (operation.method == "enroll" && !RecordAbsent(operation.salt)) return;
  const bool replacing = ReadRecord(operation.salt, &previous);
  KeyCredentialRetrievalResult retrieval{nullptr};
  NewKeyCleanup new_key;
  if (operation.method == "enroll" || operation.method == "restore") {
    GUID id{}; winrt::check_hresult(::CoCreateGuid(&id));
    wchar_t formatted[40]{}; ::StringFromGUID2(id, formatted, 40);
    record.name = std::string(kNamePrefix) + operation.salt + "." + winrt::to_string(formatted);
    retrieval = Await(operation, KeyCredentialManager::RequestCreateAsync(winrt::to_hstring(record.name), KeyCredentialCreationOption::FailIfExists));
  } else {
    if (!replacing) return;
    record = previous;
    retrieval = Await(operation, KeyCredentialManager::OpenAsync(winrt::to_hstring(record.name)));
  }
  if (retrieval.Status() != KeyCredentialStatus::Success) return;
  if (operation.method != "unlock") new_key.name = record.name;
  try { Transform(operation, retrieval.Credential(), record); }
  catch (...) { operation.status = operation.cancelled.load() ? "cancelled" : "unavailable"; }
  // A failed replacement leaves the previous key and encrypted record intact.
  if (operation.method == "enroll" || operation.method == "restore") {
    new_key.committed = operation.status == "accepted";
    const auto obsolete = new_key.committed && replacing ? previous.name : "";
    if (!obsolete.empty()) {
      try { KeyCredentialManager::DeleteAsync(winrt::to_hstring(obsolete)).get(); } catch (...) {}
    }
  }
}
}

PasswordDerivationHelloOperation::~PasswordDerivationHelloOperation() {
  if (output_handle != 0 && CoreApi().destroy_secret != nullptr) CoreApi().destroy_secret(output_handle);
}

void PasswordDerivationHelloOperation::Cancel() noexcept {
  cancelled.store(true);
  try { std::lock_guard<std::mutex> lock(async_mutex); if (pending) pending.Cancel(); } catch (...) {}
}

void PasswordDerivationHelloOperation::Execute() noexcept {
  bool initialized = false;
  try {
    winrt::init_apartment(winrt::apartment_type::multi_threaded); initialized = true;
    ExecuteBound(*this);
  } catch (...) { status = cancelled.load() ? "cancelled" : "unavailable"; }
  { std::lock_guard<std::mutex> lock(async_mutex); pending = nullptr; }
  if (initialized) winrt::uninit_apartment();
}
