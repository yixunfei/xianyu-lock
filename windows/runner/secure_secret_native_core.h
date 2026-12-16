#ifndef RUNNER_SECURE_SECRET_NATIVE_CORE_H_
#define RUNNER_SECURE_SECRET_NATIVE_CORE_H_

#include <windows.h>

#include <cstddef>
#include <cstdint>

using CreateCredential = int32_t (*)(const uint16_t*, size_t, size_t,
                                     uint64_t*, uint8_t*);
using EditCredentialScalarRange = int32_t (*)(
    uint64_t, size_t, size_t, const uint16_t*, size_t, size_t*, size_t*,
    size_t*);
using DestroySecret = int32_t (*)(uint64_t);
using CredentialMetadata = int32_t (*)(uint64_t, uint8_t*, size_t*, size_t*,
                                       size_t*, uint8_t*);
using CredentialUtf16Length = int32_t (*)(uint64_t, size_t*);
using CredentialWriteUtf16 = int32_t (*)(uint64_t, uint16_t*, size_t);

struct NativeCoreApi {
  HMODULE module = nullptr;
  CreateCredential create_credential = nullptr;
  EditCredentialScalarRange edit_credential_scalar_range = nullptr;
  DestroySecret destroy_secret = nullptr;
  CredentialMetadata credential_metadata = nullptr;
  CredentialUtf16Length credential_utf16_length = nullptr;
  CredentialWriteUtf16 credential_write_utf16 = nullptr;

  bool Load();
  DWORD last_error() const noexcept { return last_error_; }

 private:
  DWORD last_error_ = ERROR_SUCCESS;
};

NativeCoreApi& CoreApi();

#endif  // RUNNER_SECURE_SECRET_NATIVE_CORE_H_
