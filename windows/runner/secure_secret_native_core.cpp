#include "secure_secret_native_core.h"

#include "windows_code_integrity.h"

bool NativeCoreApi::Load() {
  if (create_credential != nullptr &&
      edit_credential_scalar_range != nullptr && destroy_secret != nullptr &&
      credential_metadata != nullptr && credential_utf16_length != nullptr &&
      credential_write_utf16 != nullptr) {
    return true;
  }
  module = LoadTrustedApplicationCore();
  if (module == nullptr) {
    last_error_ = ::GetLastError();
    if (last_error_ == ERROR_SUCCESS) {
      last_error_ = ERROR_BAD_EXE_FORMAT;
    }
    return false;
  }
  create_credential = reinterpret_cast<CreateCredential>(::GetProcAddress(
      module, "cvt_crypto_protected_secret_create_utf16"));
  edit_credential_scalar_range =
      reinterpret_cast<EditCredentialScalarRange>(::GetProcAddress(
          module, "cvt_crypto_protected_credential_edit_scalar_range"));
  destroy_secret = reinterpret_cast<DestroySecret>(
      ::GetProcAddress(module, "cvt_crypto_protected_secret_destroy"));
  credential_metadata = reinterpret_cast<CredentialMetadata>(
      ::GetProcAddress(module, "cvt_crypto_protected_secret_metadata"));
  credential_utf16_length = reinterpret_cast<CredentialUtf16Length>(
      ::GetProcAddress(module,
                       "cvt_crypto_protected_credential_utf16_length"));
  credential_write_utf16 = reinterpret_cast<CredentialWriteUtf16>(
      ::GetProcAddress(module,
                       "cvt_crypto_protected_credential_write_utf16"));
  const bool complete = create_credential != nullptr &&
                        edit_credential_scalar_range != nullptr &&
                        destroy_secret != nullptr &&
                        credential_metadata != nullptr &&
                        credential_utf16_length != nullptr &&
                        credential_write_utf16 != nullptr;
  if (!complete) {
    ::FreeLibrary(module);
    module = nullptr;
    create_credential = nullptr;
    edit_credential_scalar_range = nullptr;
    destroy_secret = nullptr;
    credential_metadata = nullptr;
    credential_utf16_length = nullptr;
    credential_write_utf16 = nullptr;
    last_error_ = ERROR_PROC_NOT_FOUND;
  } else {
    last_error_ = ERROR_SUCCESS;
  }
  return complete;
}

NativeCoreApi& CoreApi() {
  static NativeCoreApi api;
  return api;
}
