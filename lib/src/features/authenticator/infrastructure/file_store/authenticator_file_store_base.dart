import 'dart:math' as math;

import 'package:meta/meta.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

import 'authenticator_file_store_contracts.dart';

const int authenticatorFileStoreIoChunkBytes = 64 * 1024;
const int authenticatorFileStoreDefaultMaximumBytes = 2 * 1024 * 1024;
// A full vault container plus the Extended Authenticator v1 file signature.
const int authenticatorFileStoreHardMaximumBytes = 16 * 1024 * 1024 + 8;

Duration authenticatorFilePositiveDuration(
  Duration? value,
  Duration fallback,
  String parameterName,
) {
  final resolved = value ?? fallback;
  if (resolved <= Duration.zero) {
    throw ArgumentError.value(value, parameterName, 'must be positive');
  }
  return resolved;
}

@internal
abstract class AuthenticatorFileStoreBase {
  AuthenticatorFileStoreBase({
    this.maxBytes = authenticatorFileStoreDefaultMaximumBytes,
    this.maxRecoveryCandidates = 256,
    this.maxRecoveryScanBytes = 16 * 1024 * 1024,
    this.maxRecoveryAuthenticationAttempts = 4,
    this.maxRecoveryDirectoryEntries = 1024,
    this.beforeTargetRenameForTesting,
    this.afterTargetRenameForTesting,
    this.ioChunkObserverForTesting,
    this.beforeSidecarDeleteForTesting,
    this.afterSidecarDeleteForTesting,
    Duration? fileLockTimeoutForTesting,
    Duration? fileLockRetryDelayForTesting,
  }) : authenticatorFileLockTimeout = authenticatorFilePositiveDuration(
         fileLockTimeoutForTesting,
         const Duration(seconds: 3),
         'fileLockTimeoutForTesting',
       ),
       authenticatorFileLockRetryDelay = authenticatorFilePositiveDuration(
         fileLockRetryDelayForTesting,
         const Duration(milliseconds: 25),
         'fileLockRetryDelayForTesting',
       );

  final int maxBytes;
  final int maxRecoveryCandidates;
  final int maxRecoveryScanBytes;
  final int maxRecoveryAuthenticationAttempts;
  final int maxRecoveryDirectoryEntries;
  final ToolboxAuthenticatorRepositoryBeforeTargetRename?
  beforeTargetRenameForTesting;
  final ToolboxAuthenticatorRepositoryAfterTargetRename?
  afterTargetRenameForTesting;
  final ToolboxAuthenticatorRepositoryIoChunkObserver?
  ioChunkObserverForTesting;
  final ToolboxAuthenticatorRepositoryBeforeSidecarDelete?
  beforeSidecarDeleteForTesting;
  final ToolboxAuthenticatorRepositoryAfterSidecarDelete?
  afterSidecarDeleteForTesting;
  final Duration authenticatorFileLockTimeout;
  final Duration authenticatorFileLockRetryDelay;

  final math.Random authenticatorFileSecureRandom = CryptoNativeRandom();
  final String authenticatorDirectorySidecarLockName =
      '.cvt_authenticator_sidecars.lock';
  final String authenticatorRepositoryExtension = '.cvtauth';
}
