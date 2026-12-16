import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../services/toolbox_secure_file_handle.dart';
import 'password_vault_file_store_contracts.dart';
import 'password_vault_file_store_sidecars.dart';

import 'package:meta/meta.dart';

@internal
mixin PasswordVaultFileStoreSecureHandles on PasswordVaultFileStoreSidecars {
  Future<bool> vaultUsesSecureFileHandle() async {
    final pending = vaultSecureFileHandleSupport ??=
        vaultSecureFileHandleProvider.support();
    try {
      return await pending == ToolboxSecureFileHandleSupport.supported;
    } on ToolboxSecureFileHandleException catch (error) {
      if (identical(vaultSecureFileHandleSupport, pending)) {
        vaultSecureFileHandleSupport = null;
      }
      throw ToolboxPasswordVaultFileStoreException(
        error.code == ToolboxSecureFileHandleError.invalidInput
            ? ToolboxPasswordVaultFileStoreError.invalidInput
            : ToolboxPasswordVaultFileStoreError.unavailable,
        'Vault secure file-handle support is unavailable.',
      );
    } on Object {
      if (identical(vaultSecureFileHandleSupport, pending)) {
        vaultSecureFileHandleSupport = null;
      }
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.unavailable,
        'Vault secure file-handle support is unavailable.',
      );
    }
  }

  Future<PasswordVaultSecurePendingHandle> vaultOpenSecurePendingHandle({
    required File target,
    required int maximumBytes,
    bool capacityReserved = false,
  }) async {
    if (!capacityReserved &&
        await vaultSidecarCount(target) >= maxRecoveryCandidates) {
      throw const ToolboxPasswordVaultRecoveryLimitException();
    }
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final candidate = File('${target.path}.${vaultRandomToken()}.pending');
      try {
        final writer = await vaultSecureFileHandleProvider.createExclusive(
          absolutePath: candidate.absolute.path,
          maximumBytes: maximumBytes,
        );
        return PasswordVaultSecurePendingHandle(
          file: candidate,
          writer: writer,
        );
      } on ToolboxSecureFileHandleException catch (error) {
        if (error.code == ToolboxSecureFileHandleError.conflict) {
          continue;
        }
        throw ToolboxPasswordVaultFileStoreException(switch (error.code) {
          ToolboxSecureFileHandleError.invalidInput =>
            ToolboxPasswordVaultFileStoreError.invalidInput,
          ToolboxSecureFileHandleError.writeFailed =>
            ToolboxPasswordVaultFileStoreError.writeFailed,
          ToolboxSecureFileHandleError.conflict =>
            ToolboxPasswordVaultFileStoreError.conflict,
          ToolboxSecureFileHandleError.unavailable ||
          ToolboxSecureFileHandleError.closed =>
            ToolboxPasswordVaultFileStoreError.unavailable,
        }, 'Vault pending file could not be opened by secure handle.');
      }
    }
    throw const ToolboxPasswordVaultFileStoreException(
      ToolboxPasswordVaultFileStoreError.unavailable,
      'Vault transaction pending path is unavailable.',
    );
  }

  Future<PasswordVaultSecurePendingHandle>
  vaultCreateAndWriteSecurePendingBytes(
    File target,
    Uint8List bytes, {
    bool capacityReserved = false,
  }) async {
    final pending = await vaultOpenSecurePendingHandle(
      target: target,
      maximumBytes: bytes.length,
      capacityReserved: capacityReserved,
    );
    var completed = false;
    try {
      var offset = 0;
      while (offset < bytes.length) {
        final chunkLength = math.min(vaultIoChunkBytes, bytes.length - offset);
        final chunk = Uint8List(chunkLength)
          ..setRange(0, chunkLength, bytes, offset);
        ioChunkObserverForTesting?.call(chunkLength);
        try {
          await pending.writer.write(chunk);
        } finally {
          vaultWipe(chunk);
        }
        offset += chunkLength;
      }
      await pending.writer.finalize(expectedLength: bytes.length);
      completed = true;
      return pending;
    } on ToolboxPasswordVaultFileStoreException {
      rethrow;
    } on ToolboxSecureFileHandleException catch (error) {
      throw ToolboxPasswordVaultFileStoreException(
        error.code == ToolboxSecureFileHandleError.invalidInput
            ? ToolboxPasswordVaultFileStoreError.invalidInput
            : ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault pending bytes could not be written by secure handle.',
      );
    } finally {
      if (!completed) {
        await vaultSettleIncompleteSecureHandle(pending.writer);
      }
    }
  }

  Future<void> vaultSettleIncompleteSecureHandle(
    ToolboxSecureFileHandleWriter writer,
  ) async {
    if (writer.isClosed) {
      return;
    }
    try {
      if (writer.offset > 0) {
        // Preserve partial ciphertext as canonical recovery evidence while
        // still closing and fsyncing the exact descriptor-owned inode.
        await writer.finalize(expectedLength: writer.offset);
        await vaultSecureFileHandleProvider.releaseFinalized(writer);
      } else {
        await writer.abort();
      }
    } on Object {
      try {
        await writer.abort();
      } on Object {
        // The platform owns the still-open handle and closes it on teardown.
      }
    }
  }

  Future<ToolboxSecureFileRenameOutcome> vaultRenameSecureFinalizedNoReplace({
    required ToolboxSecureFileHandleWriter writer,
    required File target,
  }) async {
    try {
      return await vaultSecureFileHandleProvider.renameFinalizedNoReplace(
        writer: writer,
        targetAbsolutePath: target.absolute.path,
      );
    } on ToolboxSecureFileHandleException catch (error) {
      throw ToolboxPasswordVaultFileStoreException(switch (error.code) {
        ToolboxSecureFileHandleError.invalidInput =>
          ToolboxPasswordVaultFileStoreError.invalidInput,
        ToolboxSecureFileHandleError.conflict =>
          ToolboxPasswordVaultFileStoreError.conflict,
        ToolboxSecureFileHandleError.writeFailed =>
          ToolboxPasswordVaultFileStoreError.writeFailed,
        ToolboxSecureFileHandleError.unavailable ||
        ToolboxSecureFileHandleError.closed =>
          ToolboxPasswordVaultFileStoreError.unavailable,
      }, 'Vault finalized pending file could not be renamed safely.');
    }
  }

  Future<ToolboxSecureFileCapture> vaultCaptureSecureExisting({
    required File source,
    required ToolboxPasswordVaultFileVersion expectedVersion,
  }) async {
    try {
      return await vaultSecureFileHandleProvider.captureExisting(
        absolutePath: source.absolute.path,
        expectedLength: expectedVersion.length,
        expectedSha256Hex: expectedVersion.sha256Hex,
      );
    } on ToolboxSecureFileHandleException catch (error) {
      throw ToolboxPasswordVaultFileStoreException(switch (error.code) {
        ToolboxSecureFileHandleError.invalidInput =>
          ToolboxPasswordVaultFileStoreError.invalidInput,
        ToolboxSecureFileHandleError.conflict =>
          ToolboxPasswordVaultFileStoreError.conflict,
        ToolboxSecureFileHandleError.writeFailed =>
          ToolboxPasswordVaultFileStoreError.writeFailed,
        ToolboxSecureFileHandleError.unavailable ||
        ToolboxSecureFileHandleError.closed =>
          ToolboxPasswordVaultFileStoreError.unavailable,
      }, 'Vault existing source could not be captured safely.');
    }
  }

  Future<ToolboxSecureFileCapture> vaultCaptureSecureExistingMetadata({
    required File source,
    required int expectedLength,
  }) async {
    try {
      return await vaultSecureFileHandleProvider.captureExistingMetadata(
        absolutePath: source.absolute.path,
        expectedLength: expectedLength,
      );
    } on ToolboxSecureFileHandleException catch (error) {
      throw ToolboxPasswordVaultFileStoreException(switch (error.code) {
        ToolboxSecureFileHandleError.invalidInput =>
          ToolboxPasswordVaultFileStoreError.invalidInput,
        ToolboxSecureFileHandleError.conflict =>
          ToolboxPasswordVaultFileStoreError.conflict,
        ToolboxSecureFileHandleError.writeFailed =>
          ToolboxPasswordVaultFileStoreError.writeFailed,
        ToolboxSecureFileHandleError.unavailable ||
        ToolboxSecureFileHandleError.closed =>
          ToolboxPasswordVaultFileStoreError.unavailable,
      }, 'Vault existing sidecar metadata could not be captured safely.');
    }
  }

  Future<ToolboxSecureFileRenameOutcome> vaultRenameSecureCapturedNoReplace({
    required ToolboxSecureFileCapture capture,
    required File target,
  }) async {
    try {
      return await vaultSecureFileHandleProvider.renameCapturedNoReplace(
        capture: capture,
        targetAbsolutePath: target.absolute.path,
      );
    } on ToolboxSecureFileHandleException catch (error) {
      throw ToolboxPasswordVaultFileStoreException(switch (error.code) {
        ToolboxSecureFileHandleError.invalidInput =>
          ToolboxPasswordVaultFileStoreError.invalidInput,
        ToolboxSecureFileHandleError.conflict =>
          ToolboxPasswordVaultFileStoreError.conflict,
        ToolboxSecureFileHandleError.writeFailed =>
          ToolboxPasswordVaultFileStoreError.writeFailed,
        ToolboxSecureFileHandleError.unavailable ||
        ToolboxSecureFileHandleError.closed =>
          ToolboxPasswordVaultFileStoreError.unavailable,
      }, 'Vault captured source could not be renamed safely.');
    }
  }

  Future<ToolboxSecureFileUnlinkOutcome> vaultUnlinkSecureCaptured({
    required ToolboxSecureFileCapture capture,
    required String description,
  }) async {
    try {
      return await vaultSecureFileHandleProvider.unlinkCaptured(
        capture: capture,
      );
    } on ToolboxSecureFileHandleException catch (error) {
      throw ToolboxPasswordVaultFileStoreException(switch (error.code) {
        ToolboxSecureFileHandleError.invalidInput =>
          ToolboxPasswordVaultFileStoreError.invalidInput,
        ToolboxSecureFileHandleError.conflict =>
          ToolboxPasswordVaultFileStoreError.conflict,
        ToolboxSecureFileHandleError.writeFailed =>
          ToolboxPasswordVaultFileStoreError.writeFailed,
        ToolboxSecureFileHandleError.unavailable ||
        ToolboxSecureFileHandleError.closed =>
          ToolboxPasswordVaultFileStoreError.unavailable,
      }, '$description could not be unlinked safely.');
    }
  }

  Future<ToolboxSecureFileRenameOutcome> vaultMoveSecureExistingNoReplace({
    required File source,
    required File target,
    required ToolboxPasswordVaultFileVersion expectedVersion,
  }) async {
    ToolboxSecureFileCapture? capture;
    try {
      final captured = await vaultCaptureSecureExisting(
        source: source,
        expectedVersion: expectedVersion,
      );
      capture = captured;
      return await vaultRenameSecureCapturedNoReplace(
        capture: captured,
        target: target,
      );
    } finally {
      await vaultReleaseSecureCapture(capture);
    }
  }

  Future<void> vaultReleaseSecureFinalized(
    ToolboxSecureFileHandleWriter? writer,
  ) async {
    if (writer == null) {
      return;
    }
    try {
      await vaultSecureFileHandleProvider.releaseFinalized(writer);
    } on Object {
      // The path remains canonical recovery evidence. Native bookkeeping is
      // bounded and is also released when the platform host is destroyed.
    }
  }

  Future<void> vaultReleaseSecureCapture(
    ToolboxSecureFileCapture? capture,
  ) async {
    if (capture == null) {
      return;
    }
    try {
      await vaultSecureFileHandleProvider.releaseCaptured(capture);
    } on Object {
      // The capture owns only a bounded read descriptor and native identity.
      // Platform teardown closes it if explicit release becomes unavailable.
    }
  }
}

final class PasswordVaultSecurePendingHandle {
  const PasswordVaultSecurePendingHandle({
    required this.file,
    required this.writer,
  });

  final File file;
  final ToolboxSecureFileHandleWriter writer;
}
