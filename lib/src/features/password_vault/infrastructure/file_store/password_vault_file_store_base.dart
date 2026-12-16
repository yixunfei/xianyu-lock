import 'dart:async';
import 'dart:math' as math;

import 'package:meta/meta.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

import '../../../../services/toolbox_secure_file_handle.dart';
import 'password_vault_file_store_contracts.dart';

@internal
abstract class PasswordVaultFileStoreBase {
  PasswordVaultFileStoreBase({
    required this.maxBytes,
    this.maxRecoveryCandidates = 256,
    this.maxRecoveryScanBytes = 64 * 1024 * 1024,
    this.maxRecoveryAuthenticationAttempts = 4,
    this.maxRecoveryDirectoryEntries = 1024,
    this.beforeTargetRenameForTesting,
    this.afterTargetRenameForTesting,
    this.ioChunkObserverForTesting,
    this.sidecarTokenGeneratorForTesting,
    this.afterDeleteAuthenticationForTesting,
    this.afterSidecarPurgeAuthenticationForTesting,
    this.afterSidecarPurgeDirectoryLockForTesting,
    this.beforeSidecarDeleteForTesting,
    this.afterSidecarDeleteForTesting,
    ToolboxSecureFileHandleProvider? secureFileHandleProviderForTesting,
    Duration? fileLockTimeoutForTesting,
    Duration? fileLockRetryDelayForTesting,
  }) : vaultSecureFileHandleProvider =
           secureFileHandleProviderForTesting ??
           const ToolboxPlatformSecureFileHandleProvider(),
       vaultFileLockTimeout = passwordVaultPositiveDuration(
         fileLockTimeoutForTesting,
         _defaultFileLockTimeout,
         'fileLockTimeoutForTesting',
       ),
       vaultFileLockRetryDelay = passwordVaultPositiveDuration(
         fileLockRetryDelayForTesting,
         _defaultFileLockRetryDelay,
         'fileLockRetryDelayForTesting',
       );

  final math.Random vaultSecureRandom = CryptoNativeRandom();
  final int vaultIoChunkBytes = 64 * 1024;
  static const Duration _defaultFileLockTimeout = Duration(seconds: 3);
  static const Duration _defaultFileLockRetryDelay = Duration(milliseconds: 25);
  final String vaultDirectorySidecarLockName =
      '.cvt_password_vault_sidecars.lock';

  final int maxBytes;
  final int maxRecoveryCandidates;
  final int maxRecoveryScanBytes;
  final int maxRecoveryAuthenticationAttempts;
  final int maxRecoveryDirectoryEntries;
  final ToolboxPasswordVaultBeforeTargetRename? beforeTargetRenameForTesting;
  final ToolboxPasswordVaultBeforeTargetRename? afterTargetRenameForTesting;
  final ToolboxPasswordVaultIoChunkObserver? ioChunkObserverForTesting;

  /// Test-only seam for deterministic sidecar leaf collision coverage.
  final ToolboxPasswordVaultSidecarTokenGenerator?
  sidecarTokenGeneratorForTesting;
  final ToolboxPasswordVaultBeforeTargetRename?
  afterDeleteAuthenticationForTesting;
  final ToolboxPasswordVaultBeforeTargetRename?
  afterSidecarPurgeAuthenticationForTesting;
  final ToolboxPasswordVaultBeforeTargetRename?
  afterSidecarPurgeDirectoryLockForTesting;
  final ToolboxPasswordVaultBeforeSidecarDelete? beforeSidecarDeleteForTesting;
  final ToolboxPasswordVaultAfterSidecarDelete? afterSidecarDeleteForTesting;
  final ToolboxSecureFileHandleProvider vaultSecureFileHandleProvider;
  Future<ToolboxSecureFileHandleSupport>? vaultSecureFileHandleSupport;
  final Duration vaultFileLockTimeout;
  final Duration vaultFileLockRetryDelay;
}
