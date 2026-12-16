import 'dart:typed_data';

import 'package:meta/meta.dart';

import 'authenticator_file_store_base.dart';
import 'authenticator_file_store_contracts.dart';

@internal
mixin AuthenticatorFileStoreValidation on AuthenticatorFileStoreBase {
  void authFileValidateExpectedSource(
    ToolboxAuthenticatorRepositoryFileVersion? expectedSource,
  ) {
    if (expectedSource != null && expectedSource.length > maxBytes) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.invalidInput,
        'Expected authenticator repository size exceeds the limit.',
      );
    }
  }

  void authFileValidateCandidateSize(Uint8List bytes) {
    if (bytes.isEmpty || bytes.length > maxBytes) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
        'Authenticator repository candidate size is outside the limit.',
      );
    }
  }

  void authFileValidateConfiguration() {
    if (maxBytes <= 0 ||
        maxBytes > authenticatorFileStoreHardMaximumBytes ||
        maxRecoveryCandidates <= 0 ||
        maxRecoveryCandidates > 4096 ||
        maxRecoveryScanBytes <= 0 ||
        maxRecoveryScanBytes > 512 * 1024 * 1024 ||
        maxRecoveryAuthenticationAttempts <= 0 ||
        maxRecoveryAuthenticationAttempts > 64 ||
        maxRecoveryDirectoryEntries <= 0 ||
        maxRecoveryDirectoryEntries > 65536) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.invalidInput,
        'Authenticator file store configuration is invalid.',
      );
    }
  }
}
