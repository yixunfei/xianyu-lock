import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

import '../../../../services/crypto_native/crypto_native_models.dart';

import 'password_vault_file_store_base.dart';
import 'password_vault_file_store_contracts.dart';

import 'package:meta/meta.dart';

@internal
mixin PasswordVaultFileStoreValidation on PasswordVaultFileStoreBase {
  Future<bool> vaultIsValidFile(
    File file,
    ToolboxPasswordVaultBytesValidator validator, {
    PasswordVaultRecoveryScanBudget? recoveryBudget,
  }) async {
    if (!await file.exists()) {
      return false;
    }
    Uint8List? bytes;
    try {
      bytes = await vaultReadBounded(file, recoveryBudget: recoveryBudget);
      await vaultValidateBytes(bytes, validator);
      return true;
    } on PasswordVaultRecoveryScanBudgetExceeded {
      rethrow;
    } on Object {
      return false;
    } finally {
      vaultWipe(bytes);
    }
  }

  Future<Uint8List> vaultReadBounded(
    File file, {
    PasswordVaultRecoveryScanBudget? recoveryBudget,
  }) async {
    RandomAccessFile? reader;
    Uint8List? output;
    Uint8List? chunk;
    try {
      if (await FileSystemEntity.type(file.path, followLinks: false) !=
          FileSystemEntityType.file) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.corrupt,
          'Vault path is not a regular file.',
        );
      }
      reader = await file.open(mode: FileMode.read);
      final length = await reader.length();
      if (length <= 0 || length > maxBytes) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.corrupt,
          'Vault file size is outside the allowed range.',
        );
      }
      recoveryBudget?.reserve(length);
      output = Uint8List(length);
      chunk = Uint8List(math.min(vaultIoChunkBytes, length));
      var offset = 0;
      while (offset < length) {
        final requested = math.min(chunk.length, length - offset);
        final chunkLength = await reader.readInto(chunk, 0, requested);
        if (chunkLength <= 0 || chunkLength > requested) {
          throw const ToolboxPasswordVaultFileStoreException(
            ToolboxPasswordVaultFileStoreError.corrupt,
            'Vault file changed while it was being read.',
          );
        }
        ioChunkObserverForTesting?.call(chunkLength);
        try {
          output.setRange(offset, offset + chunkLength, chunk);
          offset += chunkLength;
        } finally {
          chunk.fillRange(0, chunkLength, 0);
        }
      }
      final handleLength = await reader.length();
      final pathLength = await file.length();
      final finalType = await FileSystemEntity.type(
        file.path,
        followLinks: false,
      );
      if (offset != length ||
          handleLength != length ||
          pathLength != length ||
          finalType != FileSystemEntityType.file) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.corrupt,
          'Vault file changed while it was being read.',
        );
      }
      final result = output;
      output = null;
      return result;
    } on PasswordVaultRecoveryScanBudgetExceeded {
      rethrow;
    } on ToolboxPasswordVaultFileStoreException {
      rethrow;
    } on CryptoNativeException {
      // Authentication, resource and platform failures are not proof of
      // corruption. Preserve their typed status for retry and user feedback.
      rethrow;
    } on Object {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.corrupt,
        'Vault file could not be read safely.',
      );
    } finally {
      vaultWipe(chunk);
      vaultWipe(output);
      try {
        await reader?.close();
      } on Object {
        // A read failure is already represented by the enclosing operation.
      }
    }
  }

  Future<String> vaultDigestFile(
    File file, {
    PasswordVaultRecoveryScanBudget? recoveryBudget,
  }) async {
    return (await vaultInspectVersionUnlocked(
      file,
      recoveryBudget: recoveryBudget,
    )).sha256Hex;
  }

  Future<ToolboxPasswordVaultFileVersion> vaultInspectVersionUnlocked(
    File file, {
    PasswordVaultRecoveryScanBudget? recoveryBudget,
  }) async {
    final initialType = await FileSystemEntity.type(
      file.path,
      followLinks: false,
    );
    if (initialType == FileSystemEntityType.notFound) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault target does not exist.',
      );
    }
    if (initialType != FileSystemEntityType.file) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.corrupt,
        'Vault path is not a regular file.',
      );
    }
    RandomAccessFile? reader;
    final digestSink = PasswordVaultDigestSink();
    final input = sha256.startChunkedConversion(digestSink);
    var inputClosed = false;
    var bytesRead = 0;
    try {
      reader = await file.open(mode: FileMode.read);
      final initialLength = await reader.length();
      if (initialLength < 0 || initialLength > maxBytes) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.corrupt,
          'Vault file size is outside the allowed range.',
        );
      }
      recoveryBudget?.reserve(initialLength);
      while (bytesRead < initialLength) {
        final chunk = await reader.read(
          math.min(vaultIoChunkBytes, initialLength - bytesRead),
        );
        if (chunk.isEmpty || chunk.length > vaultIoChunkBytes) {
          throw const ToolboxPasswordVaultFileStoreException(
            ToolboxPasswordVaultFileStoreError.corrupt,
            'Vault file changed while it was being read.',
          );
        }
        ioChunkObserverForTesting?.call(chunk.length);
        try {
          input.add(chunk);
          bytesRead += chunk.length;
        } finally {
          vaultWipe(chunk);
        }
      }
      input.close();
      inputClosed = true;
      final handleLength = await reader.length();
      final pathLength = await file.length();
      final finalType = await FileSystemEntity.type(
        file.path,
        followLinks: false,
      );
      if (bytesRead != initialLength ||
          handleLength != initialLength ||
          pathLength != initialLength ||
          finalType != FileSystemEntityType.file) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.corrupt,
          'Vault file changed while it was being read.',
        );
      }
      return ToolboxPasswordVaultFileVersion(
        length: initialLength,
        sha256Hex: digestSink.value.toString(),
      );
    } on PasswordVaultRecoveryScanBudgetExceeded {
      rethrow;
    } on ToolboxPasswordVaultFileStoreException {
      rethrow;
    } on Object {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.corrupt,
        'Vault file could not be inspected safely.',
      );
    } finally {
      if (!inputClosed) {
        try {
          input.close();
        } on Object {
          // Ignore a secondary digest finalization error.
        }
      }
      try {
        await reader?.close();
      } on Object {
        // A read failure is already represented by the enclosing operation.
      }
    }
  }

  Future<ToolboxPasswordVaultFileVersion> vaultValidateStableCandidateBytes(
    Uint8List bytes,
    ToolboxPasswordVaultBytesValidator validator,
  ) async {
    final before = ToolboxPasswordVaultFileVersion.fromBytes(bytes);
    await vaultValidateBytes(bytes, validator);
    final after = ToolboxPasswordVaultFileVersion.fromBytes(bytes);
    if (!after.matches(before)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault candidate changed during validation.',
      );
    }
    return after;
  }

  void vaultRequireCandidateVersion(
    Uint8List bytes,
    ToolboxPasswordVaultFileVersion expected,
  ) {
    if (!ToolboxPasswordVaultFileVersion.fromBytes(bytes).matches(expected)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault candidate changed during the save transaction.',
      );
    }
  }

  Future<void> vaultValidateFileAtVersion(
    File file,
    ToolboxPasswordVaultFileVersion expected,
    ToolboxPasswordVaultBytesValidator validator,
  ) async {
    final before = await vaultInspectVersionUnlocked(file);
    if (!before.matches(expected)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault file changed before authentication.',
      );
    }
    Uint8List? bytes;
    try {
      bytes = await vaultReadBounded(file);
      if (!ToolboxPasswordVaultFileVersion.fromBytes(bytes).matches(expected)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault file changed during authentication.',
        );
      }
      await vaultValidateBytes(bytes, validator);
    } finally {
      vaultWipe(bytes);
    }
    final after = await vaultInspectVersionUnlocked(file);
    if (!after.matches(expected)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault file changed during authentication.',
      );
    }
  }

  Future<void> vaultValidateBytes(
    Uint8List bytes,
    ToolboxPasswordVaultBytesValidator validator,
  ) async {
    try {
      await Future<void>.sync(() => validator(bytes));
    } on ToolboxPasswordVaultFileStoreException {
      rethrow;
    } on CryptoNativeException {
      rethrow;
    } on Object {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.corrupt,
        'Vault file validation failed.',
      );
    }
  }

  void vaultRequireNotCancelled(
    ToolboxPasswordVaultCancellationProbe? isCancelled,
  ) {
    if (isCancelled?.call() ?? false) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault save was cancelled before commit.',
      );
    }
  }

  String? vaultNormalizeExpectedDigest(String? digest) {
    if (digest == null) {
      return null;
    }
    final normalized = digest.trim().toLowerCase();
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(normalized)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Expected vault digest is invalid.',
      );
    }
    return normalized;
  }

  void vaultValidateCandidateSize(Uint8List bytes) {
    if (bytes.isEmpty || bytes.length > maxBytes) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault candidate size is outside the allowed range.',
      );
    }
  }

  void vaultValidateConfiguration() {
    if (maxBytes <= 0 ||
        maxRecoveryCandidates <= 0 ||
        maxRecoveryCandidates > 4096 ||
        maxRecoveryScanBytes <= 0 ||
        maxRecoveryScanBytes > 1024 * 1024 * 1024 ||
        maxRecoveryAuthenticationAttempts <= 0 ||
        maxRecoveryAuthenticationAttempts > 64 ||
        maxRecoveryDirectoryEntries <= 0 ||
        maxRecoveryDirectoryEntries > 65536) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault file store configuration is invalid.',
      );
    }
  }

  void vaultWipe(Uint8List? bytes) {
    wipeSensitiveListBestEffort(bytes);
  }
}

class PasswordVaultRecoveryScanBudget {
  PasswordVaultRecoveryScanBudget(this.limit);

  final int limit;
  int _used = 0;

  void reserve(int bytes) {
    if (bytes <= 0 || _used > limit - bytes) {
      throw const PasswordVaultRecoveryScanBudgetExceeded();
    }
    _used += bytes;
  }
}

class PasswordVaultRecoveryScanBudgetExceeded implements Exception {
  const PasswordVaultRecoveryScanBudgetExceeded();
}

class PasswordVaultDigestSink implements Sink<Digest> {
  Digest? _digest;

  Digest get value {
    final digest = _digest;
    if (digest == null) {
      throw StateError('Vault digest is not available.');
    }
    return digest;
  }

  @override
  void add(Digest data) {
    if (_digest != null) {
      throw StateError('Vault digest was emitted more than once.');
    }
    _digest = data;
  }

  @override
  void close() {
    if (_digest == null) {
      throw StateError('Vault digest was not emitted.');
    }
  }
}
