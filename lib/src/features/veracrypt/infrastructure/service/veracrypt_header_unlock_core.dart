import 'dart:typed_data';
import 'dart:async';

import 'package:meta/meta.dart';

import '../../../../core/security/sensitive_bytes.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/toolbox_veracrypt_crypto.dart';
import 'veracrypt_contracts.dart';
import 'veracrypt_inspection.dart';
import 'veracrypt_internal_models.dart';
import 'veracrypt_policy.dart';

@internal
mixin VeraCryptHeaderUnlockCore on VeraCryptInspection {
  Future<VeraCryptHeaderUnlockWorkProduct>
  veracryptAttemptHeaderUnlockSequentially({
    required Uint8List headerBytes,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptCancellationToken? cancellationToken,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
    List<ToolboxVeraCryptKdf> candidateKdfs = veracryptCandidateKdfs,
    List<ToolboxVeraCryptCipherChain> candidateCipherChains =
        veracryptCandidateCipherChains,
    ToolboxVeraCryptHeaderWindowKind headerWindowKind =
        ToolboxVeraCryptHeaderWindowKind.primary,
  }) async {
    try {
      cancellationToken?.throwIfCancelled();
      final result = await _attemptNativeHeaderUnlock(
        background: true,
        headerBytes: headerBytes,
        credential: credential,
        pim: pim,
        keyFile: keyFile,
        iterationOverrideForTesting: iterationOverrideForTesting,
        argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
        candidateKdfs: candidateKdfs,
        candidateCipherChains: candidateCipherChains,
        headerWindowKind: headerWindowKind,
      );
      if (cancellationToken?.isCancelled ?? false) {
        result.dispose();
        cancellationToken!.throwIfCancelled();
      }
      return result;
    } finally {
      wipeSensitiveListBestEffort(headerBytes);
    }
  }

  VeraCryptHeaderUnlockWorkProduct veracryptAttemptHeaderUnlockBytesInternal({
    required Uint8List headerBytes,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
    ToolboxVeraCryptHeaderWindowKind headerWindowKind =
        ToolboxVeraCryptHeaderWindowKind.primary,
    List<ToolboxVeraCryptKdf> candidateKdfs = veracryptCandidateKdfs,
    List<ToolboxVeraCryptCipherChain> candidateCipherChains =
        veracryptCandidateCipherChains,
  }) {
    return _attemptNativeHeaderUnlock(
      background: false,
      headerBytes: headerBytes,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      candidateKdfs: candidateKdfs,
      candidateCipherChains: candidateCipherChains,
      headerWindowKind: headerWindowKind,
    ) as VeraCryptHeaderUnlockWorkProduct;
  }

  FutureOr<VeraCryptHeaderUnlockWorkProduct> _attemptNativeHeaderUnlock({
    required bool background,
    required Uint8List headerBytes,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required int? iterationOverrideForTesting,
    required int? argon2MemoryKiBOverrideForTesting,
    required List<ToolboxVeraCryptKdf> candidateKdfs,
    required List<ToolboxVeraCryptCipherChain> candidateCipherChains,
    required ToolboxVeraCryptHeaderWindowKind headerWindowKind,
  }) {
    veracryptRejectTestingKdfOverridesInRelease(
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
    );
    final uniqueKdfs = _validatedUniqueKdfs(candidateKdfs);
    final uniqueCipherChains = _validatedUniqueCipherChains(
      candidateCipherChains,
    );
    final preflight = _preflight(
      headerBytes: headerBytes,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      headerWindowKind: headerWindowKind,
    );
    if (preflight != null) {
      return preflight;
    }
    VeraCryptHeaderUnlockWorkProduct adopt(
      CryptoNativeVeraCryptOpenResult native,
    ) {
      try {
        final decoded = _decodedHeader(native.metadata);
        final result = VeraCryptHeaderUnlockWorkProduct(
          result: ToolboxVeraCryptHeaderUnlockResult(
            workspaceProtection: native.metadata.workspaceProtection,
            status: ToolboxVeraCryptHeaderUnlockStatus.success,
            headerWindowKind: headerWindowKind,
            attemptedKdfs: uniqueKdfs,
            decodedHeader: decoded,
            notes: const <String>[
              'toolbox.crypto.veracrypt.note.header_unlock_success',
              'toolbox.crypto.veracrypt.note.header_unlock_boundary',
            ],
          ),
          nativeSession: native.session,
        );

        return result;
      } on Object {
        native.session.dispose();
        rethrow;
      }
    }

    VeraCryptHeaderUnlockWorkProduct failure(
      CryptoNativeException error,
      StackTrace stack,
    ) => _unlockFailure(error, stack, headerWindowKind, uniqueKdfs);

    try {
      final credentialLength = credential?.utf8Length ?? 0;
      final open = background
          ? openVeraCryptSessionAsync
          : CryptoNative.openVeraCryptSession;
      final native = open(
        credential: credential,
        keyFilePool: keyFile?.poolForPasswordLength(credentialLength),
        header: Uint8List.sublistView(headerBytes, 0, veracryptHeaderSize),
        pim: pim,
        kdfMask: _kdfMask(uniqueKdfs),
        cipherChainMask: _cipherChainMask(uniqueCipherChains),
        iterationOverride: iterationOverrideForTesting,
        argon2MemoryKibOverride: argon2MemoryKiBOverrideForTesting,
      );

      if (native is Future<CryptoNativeVeraCryptOpenResult>) {
        return native.then(adopt).onError<CryptoNativeException>(failure);
      }
      return adopt(native as CryptoNativeVeraCryptOpenResult);
    } on CryptoNativeException catch (error, stack) {
      return failure(error, stack);
    }
  }

  VeraCryptHeaderUnlockWorkProduct _unlockFailure(
    CryptoNativeException error,
    StackTrace stack,
    ToolboxVeraCryptHeaderWindowKind headerWindowKind,
    List<ToolboxVeraCryptKdf> uniqueKdfs,
  ) {
    if (error.code == 20) {
      return _failure(
        ToolboxVeraCryptHeaderUnlockStatus.resourceLimited,
        headerWindowKind,
        'toolbox.crypto.veracrypt.note.resource_limited',
      );
    }
    if (!error.isAuthenticationFailure) {
      Error.throwWithStackTrace(error, stack);
    }
    return VeraCryptHeaderUnlockWorkProduct(
      result: ToolboxVeraCryptHeaderUnlockResult(
        status: ToolboxVeraCryptHeaderUnlockStatus.failed,
        headerWindowKind: headerWindowKind,
        attemptedKdfs: uniqueKdfs,
        notes: const <String>[
          'toolbox.crypto.veracrypt.note.header_unlock_failed',
          'toolbox.crypto.veracrypt.note.header_unlock_failed_scope',
        ],
      ),
    );
  }

  VeraCryptHeaderUnlockWorkProduct? _preflight({
    required Uint8List headerBytes,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required ToolboxVeraCryptHeaderWindowKind headerWindowKind,
  }) {
    if (headerBytes.length < veracryptHeaderSize) {
      return _failure(
        ToolboxVeraCryptHeaderUnlockStatus.missingHeader,
        headerWindowKind,
        'toolbox.crypto.veracrypt.note.header_unlock_missing_header',
      );
    }
    if (pim > veracryptMaxPimValue) {
      return _failure(
        ToolboxVeraCryptHeaderUnlockStatus.resourceLimited,
        headerWindowKind,
        'toolbox.crypto.veracrypt.note.resource_limited',
      );
    }
    if (pim < 0) {
      return _failure(
        ToolboxVeraCryptHeaderUnlockStatus.invalidPim,
        headerWindowKind,
        'toolbox.crypto.veracrypt.note.header_unlock_invalid_pim',
      );
    }
    if (credential == null && keyFile == null) {
      return _failure(
        ToolboxVeraCryptHeaderUnlockStatus.missingMaterial,
        headerWindowKind,
        'toolbox.crypto.veracrypt.note.header_unlock_missing_material',
      );
    }
    if (credential != null &&
        credential.utf8Length > veracryptMaxPassphraseBytes) {
      return _failure(
        ToolboxVeraCryptHeaderUnlockStatus.unsupportedMaterial,
        headerWindowKind,
        'toolbox.crypto.veracrypt.note.header_unlock_passphrase_too_long',
      );
    }
    return null;
  }

  VeraCryptHeaderUnlockWorkProduct _failure(
    ToolboxVeraCryptHeaderUnlockStatus status,
    ToolboxVeraCryptHeaderWindowKind kind,
    String note,
  ) {
    return VeraCryptHeaderUnlockWorkProduct(
      result: ToolboxVeraCryptHeaderUnlockResult(
        status: status,
        headerWindowKind: kind,
        attemptedKdfs: const <ToolboxVeraCryptKdf>[],
        notes: <String>[note],
      ),
    );
  }

  List<ToolboxVeraCryptKdf> _validatedUniqueKdfs(
    List<ToolboxVeraCryptKdf> candidates,
  ) {
    if (candidates.isEmpty ||
        candidates.length > ToolboxVeraCryptKdf.values.length) {
      throw ArgumentError.value(candidates.length, 'candidateKdfs.length');
    }
    return candidates.toSet().toList(growable: false);
  }

  List<ToolboxVeraCryptCipherChain> _validatedUniqueCipherChains(
    List<ToolboxVeraCryptCipherChain> candidates,
  ) {
    if (candidates.isEmpty ||
        candidates.length > ToolboxVeraCryptCipherChain.values.length) {
      throw ArgumentError.value(
        candidates.length,
        'candidateCipherChains.length',
      );
    }
    return candidates.toSet().toList(growable: false);
  }

  int _kdfMask(List<ToolboxVeraCryptKdf> kdfs) {
    return kdfs.fold<int>(0, (mask, kdf) => mask | (1 << kdf.index));
  }

  int _cipherChainMask(List<ToolboxVeraCryptCipherChain> chains) {
    return chains.fold<int>(0, (mask, chain) => mask | (1 << chain.index));
  }

  ToolboxVeraCryptDecodedHeader _decodedHeader(
    CryptoNativeVeraCryptSessionMetadata metadata,
  ) {
    return ToolboxVeraCryptDecodedHeader(
      kdf: ToolboxVeraCryptKdf.values[metadata.kdfId],
      cipherChain: ToolboxVeraCryptCipherChain.values[metadata.cipherChainId],
      iterations: metadata.iterations,
      memoryKiB: metadata.memoryKib,
      headerVersion: metadata.headerVersion,
      requiredProgramVersion: metadata.requiredProgramVersion,
      hiddenVolume: metadata.hiddenVolumeSize > 0,
      hiddenVolumeSize: metadata.hiddenVolumeSize,
      volumeSize: metadata.volumeSize,
      encryptedAreaStart: metadata.encryptedAreaStart,
      encryptedAreaLength: metadata.encryptedAreaLength,
      flags: metadata.flags,
      sectorSize: metadata.sectorSize,
    );
  }
}
