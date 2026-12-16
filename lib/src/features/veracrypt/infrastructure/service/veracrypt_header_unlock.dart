import 'dart:io';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../../../core/security/sensitive_bytes.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/toolbox_veracrypt_crypto.dart';
import 'veracrypt_contracts.dart';
import 'veracrypt_foundation.dart';
import 'veracrypt_header_unlock_core.dart';
import 'veracrypt_policy.dart';

@internal
mixin VeraCryptHeaderUnlock on VeraCryptHeaderUnlockCore {
  Future<ToolboxVeraCryptHeaderUnlockResult> attemptPrimaryHeaderUnlock({
    required File file,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final randomAccessFile = await file.open();
    try {
      final fileSize = await file.length();
      final headerBytes = await veracryptReadFileWindow(
        randomAccessFile,
        fileSize: fileSize,
        offset: 0,
        length: veracryptHeaderSize,
      );
      final workProduct = await veracryptAttemptHeaderUnlockSequentially(
        headerBytes: headerBytes,
        credential: credential,
        pim: pim,
        keyFile: keyFile,
        cancellationToken: cancellationToken,
      );
      try {
        return validateVeraCryptHeaderUnlockLayout(
          workProduct.result,
          containerSize: fileSize,
        );
      } finally {
        workProduct.zeroSensitiveBytes();
      }
    } finally {
      await randomAccessFile.close();
    }
  }

  ToolboxVeraCryptHeaderUnlockResult attemptHeaderUnlockBytes({
    required Uint8List headerBytes,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
  }) {
    final workProduct = veracryptAttemptHeaderUnlockBytesInternal(
      headerBytes: headerBytes,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
    );
    try {
      return validateVeraCryptHeaderUnlockLayout(workProduct.result);
    } finally {
      workProduct.zeroSensitiveBytes();
    }
  }

  @visibleForTesting
  Uint8List buildSyntheticAesXtsHeaderForTesting({
    required CryptoNativeCredentialHandle credential,
    required ToolboxVeraCryptKdf kdf,
    ToolboxVeraCryptCipherChain cipherChain = ToolboxVeraCryptCipherChain.aes,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    int volumeSize = 8 * 1024 * 1024,
    int encryptedAreaStart = veracryptDataAreaOffset,
    int? encryptedAreaLength,
    int sectorSize = 512,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
  }) {
    veracryptRejectTestOnlyApiInRelease('buildSyntheticAesXtsHeaderForTesting');
    veracryptRejectTestingKdfOverridesInRelease(
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
    );
    if (credential.utf8Length > veracryptMaxPassphraseBytes) {
      throw ArgumentError.value(
        credential.utf8Length,
        'credential',
        'exceeds $veracryptMaxPassphraseBytes-byte VeraCrypt limit',
      );
    }
    final created = CryptoNative.createVeraCryptSession(
      credential: credential,
      keyFilePool: keyFile?.poolForPasswordLength(credential.utf8Length),
      pim: pim,
      kdfId: kdf.index,
      cipherChainId: cipherChain.index,
      hiddenVolumeSize: 0,
      volumeSize: volumeSize,
      encryptedAreaStart: encryptedAreaStart,
      encryptedAreaLength: encryptedAreaLength ?? volumeSize,
      sectorSize: sectorSize,
      iterationOverride: iterationOverrideForTesting,
      argon2MemoryKibOverride: argon2MemoryKiBOverrideForTesting,
    );
    try {
      return Uint8List.fromList(created.primaryHeader);
    } finally {
      created.session.dispose();
      wipeSensitiveListBestEffort(created.primaryHeader);
      wipeSensitiveListBestEffort(created.backupHeader);
    }
  }
}
