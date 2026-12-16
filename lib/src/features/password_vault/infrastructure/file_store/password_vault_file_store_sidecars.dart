import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:path/path.dart' as path;

import 'password_vault_file_store_contracts.dart';
import 'password_vault_file_store_locking.dart';

import 'package:meta/meta.dart';

@internal
mixin PasswordVaultFileStoreSidecars on PasswordVaultFileStoreLocking {
  ToolboxPasswordVaultRecoveryCandidateKind? vaultSidecarKind(
    File target,
    File candidate,
  ) {
    if (!path.equals(target.parent.path, candidate.parent.path)) {
      return null;
    }
    final targetName = path.basename(target.path);
    final candidateName = path.basename(candidate.path);
    final prefix = '$targetName.';
    if (!candidateName.startsWith(prefix)) {
      return null;
    }
    final tail = candidateName.substring(prefix.length);
    final parts = tail.split('.');
    if (parts.length != 2 || !vaultIsValidSidecarToken(parts.first)) {
      return null;
    }
    return vaultSidecarKindForSuffix(parts.last);
  }

  String? vaultTargetPathForSidecar(
    String candidatePath, {
    required String vaultExtension,
  }) {
    final name = path.basename(candidatePath);
    for (final suffix in const <String>['recovery', 'pending', 'failed']) {
      final suffixMarker = '.$suffix';
      if (!name.endsWith(suffixMarker)) {
        continue;
      }
      final stem = name.substring(0, name.length - suffixMarker.length);
      final tokenSeparator = stem.lastIndexOf('.');
      if (tokenSeparator <= 0) {
        return null;
      }
      final token = stem.substring(tokenSeparator + 1);
      final targetName = stem.substring(0, tokenSeparator);
      if (!vaultIsValidSidecarToken(token) ||
          !targetName.endsWith(vaultExtension)) {
        return null;
      }
      if (targetName.isEmpty || path.basename(targetName) != targetName) {
        return null;
      }
      return path.join(path.dirname(candidatePath), targetName);
    }
    return null;
  }

  ToolboxPasswordVaultRecoveryCandidateKind? vaultSidecarKindForSuffix(
    String suffix,
  ) {
    return switch (suffix) {
      'recovery' => ToolboxPasswordVaultRecoveryCandidateKind.recovery,
      'pending' => ToolboxPasswordVaultRecoveryCandidateKind.pending,
      'failed' => ToolboxPasswordVaultRecoveryCandidateKind.failedCommit,
      _ => null,
    };
  }

  bool vaultIsValidSidecarToken(String token) {
    return RegExp(r'^[0-9a-f]{32}$').hasMatch(token);
  }

  Future<List<File>> vaultSidecarFiles(File file) async {
    final output = <File>[];
    if (!await file.parent.exists()) {
      return output;
    }
    var directoryEntries = 0;
    await for (final entity in file.parent.list(followLinks: false)) {
      directoryEntries += 1;
      if (directoryEntries > maxRecoveryDirectoryEntries) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.resourceLimit,
          'Vault recovery directory entry count exceeds the safety limit.',
        );
      }
      if (entity is File && vaultSidecarKind(file, entity) != null) {
        output.add(entity);
        if (output.length > maxRecoveryCandidates) {
          throw const ToolboxPasswordVaultFileStoreException(
            ToolboxPasswordVaultFileStoreError.resourceLimit,
            'Vault recovery candidate count exceeds the safety limit.',
          );
        }
      }
    }
    return output;
  }

  Future<List<PasswordVaultDeletionSidecar>>
  vaultInspectCanonicalSidecarsForDeletion(File target) async {
    final files = await vaultSidecarFiles(target);
    files.sort(
      (left, right) =>
          path.basename(left.path).compareTo(path.basename(right.path)),
    );
    final output = <PasswordVaultDeletionSidecar>[];
    for (final file in files) {
      final initialType = await FileSystemEntity.type(
        file.path,
        followLinks: false,
      );
      if (initialType != FileSystemEntityType.file) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault recovery sidecar changed while deletion was pending.',
        );
      }
      final length = await file.length();
      final finalType = await FileSystemEntity.type(
        file.path,
        followLinks: false,
      );
      if (length < 0 || finalType != FileSystemEntityType.file) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault recovery sidecar changed while deletion was pending.',
        );
      }
      output.add(PasswordVaultDeletionSidecar(file: file, length: length));
    }
    return output;
  }

  ToolboxPasswordVaultDeleteScope vaultBuildDeleteScope({
    required File target,
    required ToolboxPasswordVaultFileVersion targetVersion,
    required List<PasswordVaultDeletionSidecar> sidecars,
  }) {
    final canonicalSidecarBytes = sidecars.fold<int>(
      0,
      (sum, sidecar) => sum + sidecar.length,
    );
    return ToolboxPasswordVaultDeleteScope(
      targetVersion: targetVersion,
      canonicalSidecarCount: sidecars.length,
      canonicalSidecarBytes: canonicalSidecarBytes,
      canonicalInventorySha256: vaultCanonicalSidecarInventorySha256(
        target: target,
        sidecars: sidecars,
      ),
    );
  }

  String vaultCanonicalSidecarInventorySha256({
    required File target,
    required List<PasswordVaultDeletionSidecar> sidecars,
  }) {
    final ordered = List<PasswordVaultDeletionSidecar>.of(sidecars)
      ..sort(
        (left, right) => path
            .basename(left.file.path)
            .compareTo(path.basename(right.file.path)),
      );
    final input = BytesBuilder(copy: false);

    void addUint32(int value) {
      if (value < 0 || value > 0xffffffff) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.resourceLimit,
          'Vault deletion scope metadata exceeds the safety limit.',
        );
      }
      final encoded = ByteData(4)..setUint32(0, value, Endian.big);
      input.add(encoded.buffer.asUint8List());
    }

    void addUint64(int value) {
      if (value < 0 || value > 0x7fffffffffffffff) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.resourceLimit,
          'Vault deletion scope metadata exceeds the safety limit.',
        );
      }
      final encoded = ByteData(8)..setUint64(0, value, Endian.big);
      input.add(encoded.buffer.asUint8List());
    }

    void addText(String value) {
      final encoded = utf8.encode(value);
      addUint32(encoded.length);
      input.add(encoded);
    }

    addText('CVT/Vault/canonical-sidecar-delete-scope/v1');
    // Bind the short-lived confirmation to the exact vault leaf while keeping
    // user-specific absolute directory components out of the scope digest.
    addText(path.basename(target.path));
    addUint32(ordered.length);
    for (final sidecar in ordered) {
      final kind = vaultSidecarKind(target, sidecar.file);
      if (kind == null) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault recovery sidecar is no longer canonical.',
        );
      }
      // Only leaves are committed. Absolute directories are intentionally
      // excluded from the short-lived UI confirmation identity.
      addText(path.basename(sidecar.file.path));
      addUint32(switch (kind) {
        ToolboxPasswordVaultRecoveryCandidateKind.recovery => 1,
        ToolboxPasswordVaultRecoveryCandidateKind.pending => 2,
        ToolboxPasswordVaultRecoveryCandidateKind.failedCommit => 3,
      });
      addUint64(sidecar.length);
    }
    return sha256.convert(input.takeBytes()).toString();
  }

  Future<int> vaultSidecarCount(File file) async {
    return (await vaultSidecarFiles(file)).length;
  }

  Future<void> vaultRequireTransactionSidecarCapacity({
    required File target,
    required List<int> reservedLengths,
  }) async {
    // Recovery scan bytes bound untrusted reads; it is not a storage quota.
    // Existing authenticated or abandoned sidecars are independent evidence
    // and must not consume the capacity required by a new atomic commit.
    var remainingTransactionBytes = maxBytes * 2;

    void reserve(int bytes) {
      if (bytes < 0 || bytes > maxBytes || bytes > remainingTransactionBytes) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.resourceLimit,
          'Vault transaction sidecar capacity is exhausted.',
        );
      }
      remainingTransactionBytes -= bytes;
    }

    if (reservedLengths.length > 2) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault transaction sidecar reservation is invalid.',
      );
    }
    for (final length in reservedLengths) {
      reserve(length);
    }

    final existingCandidates = await vaultSidecarCount(target);
    if (existingCandidates > maxRecoveryCandidates - reservedLengths.length) {
      throw const ToolboxPasswordVaultRecoveryLimitException();
    }
  }

  Future<File> vaultCreatePendingSidecarFile(
    File target, {
    bool capacityReserved = false,
  }) async {
    if (!capacityReserved &&
        await vaultSidecarCount(target) >= maxRecoveryCandidates) {
      throw const ToolboxPasswordVaultRecoveryLimitException();
    }
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final candidate = File('${target.path}.${vaultRandomToken()}.pending');
      if (await FileSystemEntity.type(candidate.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        continue;
      }
      try {
        await candidate.create(exclusive: true);
      } on FileSystemException {
        // A concurrent creator won this leaf. Never open or remove it.
        continue;
      }
      if (await FileSystemEntity.type(candidate.path, followLinks: false) !=
          FileSystemEntityType.file) {
        // Preserve the ambiguous leaf as recovery evidence. Deleting by path
        // could act on a different object after another hostile replacement.
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.unavailable,
          'Vault pending file could not be created safely.',
        );
      }
      return candidate;
    }
    throw const ToolboxPasswordVaultFileStoreException(
      ToolboxPasswordVaultFileStoreError.unavailable,
      'Vault transaction pending path is unavailable.',
    );
  }

  Future<File> vaultNewSidecarFile(
    File target,
    String suffix, {
    bool capacityReserved = false,
  }) async {
    if (vaultSidecarKindForSuffix(suffix) == null) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault sidecar suffix is invalid.',
      );
    }
    if (!capacityReserved &&
        await vaultSidecarCount(target) >= maxRecoveryCandidates) {
      throw const ToolboxPasswordVaultRecoveryLimitException();
    }
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final candidate = File('${target.path}.${vaultRandomToken()}.$suffix');
      // Recovery and failed sidecars are rename-only destinations. Do not
      // pre-create them, and never choose an occupied (including symlink)
      // leaf. Atomic no-replace rename is not exposed by pure Dart, so the
      // final rename still fails closed if a racing writer claims the path.
      if (await FileSystemEntity.type(candidate.path, followLinks: false) ==
          FileSystemEntityType.notFound) {
        return candidate;
      }
    }
    throw const ToolboxPasswordVaultFileStoreException(
      ToolboxPasswordVaultFileStoreError.unavailable,
      'Vault transaction sidecar name is unavailable.',
    );
  }

  String vaultRandomToken() {
    final generated = sidecarTokenGeneratorForTesting?.call();
    final token = generated ?? vaultSecureRandomHexToken();
    if (!vaultIsValidSidecarToken(token)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault sidecar token is invalid.',
      );
    }
    return token;
  }

  String vaultSecureRandomHexToken() {
    final bytes = Uint8List(16);
    try {
      for (var index = 0; index < bytes.length; index += 1) {
        bytes[index] = vaultSecureRandom.nextInt(256);
      }
      return bytes
          .map((value) => value.toRadixString(16).padLeft(2, '0'))
          .join();
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }
}

class PasswordVaultDeletionSidecar {
  const PasswordVaultDeletionSidecar({
    required this.file,
    required this.length,
  });

  final File file;
  final int length;
}

class PasswordVaultCanonicalSidecarPurgeSummary {
  const PasswordVaultCanonicalSidecarPurgeSummary({
    required this.deletedCount,
    required this.deletedBytes,
    required this.residualCount,
    required this.residualBytes,
  });

  final int deletedCount;
  final int deletedBytes;
  final int residualCount;
  final int residualBytes;
}
