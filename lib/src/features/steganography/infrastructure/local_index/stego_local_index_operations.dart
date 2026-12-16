import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import 'stego_local_index_base.dart';
import 'stego_local_index_contracts.dart';
import 'stego_local_index_snapshot_transaction.dart';
import 'stego_local_index_utilities.dart';

@internal
mixin StegoLocalIndexOperations on StegoLocalIndexSnapshotTransaction {
  Future<bool> recognizesCarrier({
    required String sha256Hex,
    required int byteLength,
  }) {
    return stegoIndexSerialize(() async {
      final fingerprint = stegoIndexParseFingerprint(sha256Hex, byteLength);
      try {
        final directory = await stegoIndexResolveDirectory(create: false);
        if (directory == null ||
            !await stegoIndexHasIndexArtifacts(directory)) {
          return false;
        }
        stegoIndexRequireProtectedStoreSupport();
        return await stegoIndexWithFileLock(directory, () async {
          final masterKey = await stegoIndexLoadExistingKey();
          if (masterKey == null) {
            if (await stegoIndexHasSlot(directory)) {
              throw stegoIndexCorrupt();
            }
            return false;
          }
          final aesKey = stegoIndexDeriveKey(
            masterKey,
            'cipher-vault/stego-local-index/v1/aes-256-gcm-key',
          );
          final tokenKey = stegoIndexDeriveKey(
            masterKey,
            'cipher-vault/stego-local-index/v1/carrier-token-key',
          );
          StegoIndexSnapshot? snapshot;
          Uint8List? token;
          try {
            snapshot = await stegoIndexLoadCurrentSnapshot(directory, aesKey);
            if (snapshot == null) {
              return false;
            }
            token = stegoIndexCarrierToken(tokenKey, fingerprint);
            return snapshot.entries.any(
              (entry) => stegoIndexConstantTimeEquals(entry, token!),
            );
          } finally {
            snapshot?.wipe();
            stegoIndexWipe(token);
            stegoIndexWipe(tokenKey);
            stegoIndexWipe(aesKey);
            stegoIndexWipe(masterKey);
          }
        });
      } on ToolboxStegoLocalIndexException {
        rethrow;
      } on FileSystemException {
        throw stegoIndexUnavailable();
      } finally {
        stegoIndexWipe(fingerprint);
      }
    });
  }

  Future<void> recordCarrier({
    required String sha256Hex,
    required int byteLength,
  }) {
    return stegoIndexSerialize(() async {
      final fingerprint = stegoIndexParseFingerprint(sha256Hex, byteLength);
      try {
        stegoIndexRequireProtectedStoreSupport();
        // Preflight avoids creating a trace directory for an unavailable store.
        final preflightBudget = StegoIndexProtectedStoreCallBudget(
          stegoIndexProtectedStoreCallBudget,
        );
        final preflight = await stegoIndexReadProtectedMasterKey(
          preflightBudget,
        );
        preflight.wipe();
        final directory = await stegoIndexResolveDirectory(create: true);
        if (directory == null) {
          throw stegoIndexUnavailable();
        }
        await stegoIndexWithFileLock(directory, () async {
          await stegoIndexCleanupPending(directory);
          final masterKey = await stegoIndexLoadOrCreateKey(directory);
          final aesKey = stegoIndexDeriveKey(
            masterKey,
            'cipher-vault/stego-local-index/v1/aes-256-gcm-key',
          );
          final tokenKey = stegoIndexDeriveKey(
            masterKey,
            'cipher-vault/stego-local-index/v1/carrier-token-key',
          );
          StegoIndexSnapshot? current;
          Uint8List? token;
          final nextEntries = <Uint8List>[];
          try {
            current = await stegoIndexLoadCurrentSnapshot(directory, aesKey);
            token = stegoIndexCarrierToken(tokenKey, fingerprint);
            if (current?.entries.any(
                  (entry) => stegoIndexConstantTimeEquals(entry, token!),
                ) ??
                false) {
              return;
            }
            nextEntries.add(Uint8List.fromList(token));
            if (current != null) {
              for (final entry in current.entries) {
                if (nextEntries.length >= stegoIndexMaxEntries) break;
                nextEntries.add(Uint8List.fromList(entry));
              }
            }
            final generation = (current?.generation ?? 0) + 1;
            if (generation <= 0 || generation > stegoIndexMaxGeneration) {
              throw const ToolboxStegoLocalIndexException(
                ToolboxStegoLocalIndexError.resourceLimit,
                'Local recognition index generation limit was reached.',
              );
            }
            final slot = generation.isOdd ? 0 : 1;
            final encoded = stegoIndexEncodeSlot(
              slot: slot,
              generation: generation,
              entries: nextEntries,
              aesKey: aesKey,
            );
            try {
              await stegoIndexWriteSlotTransaction(
                directory: directory,
                target: stegoIndexSlotFile(directory, slot),
                encoded: encoded,
                aesKey: aesKey,
                expectedSlot: slot,
                expectedGeneration: generation,
                expectedEntries: nextEntries,
              );
            } finally {
              stegoIndexWipe(encoded);
            }
          } finally {
            for (final entry in nextEntries) {
              stegoIndexWipe(entry);
            }
            current?.wipe();
            stegoIndexWipe(token);
            stegoIndexWipe(tokenKey);
            stegoIndexWipe(aesKey);
            stegoIndexWipe(masterKey);
          }
        });
      } on ToolboxStegoLocalIndexException {
        rethrow;
      } on FileSystemException {
        throw stegoIndexUnavailable();
      } finally {
        stegoIndexWipe(fingerprint);
      }
    });
  }

  /// Tombstones the protected key before removing encrypted index artifacts.
  Future<bool> clear() {
    return stegoIndexSerialize(() async {
      try {
        stegoIndexRequireProtectedStoreSupport();
        final directory = await stegoIndexResolveDirectory(create: true);
        if (directory == null) {
          throw stegoIndexUnavailable();
        }
        var removed = false;
        Object? protectedStoreFailure;
        StackTrace? protectedStoreFailureStack;
        final lockPath = path.join(directory.path, stegoIndexLockFileName);
        final initialLockType = await FileSystemEntity.type(
          lockPath,
          followLinks: false,
        );
        if (initialLockType == FileSystemEntityType.link) {
          await Link(lockPath).delete();
        } else if (initialLockType != FileSystemEntityType.notFound &&
            initialLockType != FileSystemEntityType.file) {
          throw stegoIndexCorrupt();
        }
        await stegoIndexWithFileLock(directory, () async {
          try {
            if (await stegoIndexClearProtectedMasterKey()) removed = true;
          } on Object catch (error, stackTrace) {
            protectedStoreFailure = error;
            protectedStoreFailureStack = stackTrace;
          }
          final entities = await stegoIndexBoundedDirectoryEntries(directory);
          final deletions = <FileSystemEntity>[];
          for (final entity in entities) {
            final name = path.basename(entity.path);
            if (name == stegoIndexSlotAFileName ||
                name == stegoIndexSlotBFileName ||
                stegoIndexPendingNamePattern.hasMatch(name)) {
              deletions.add(entity);
            }
          }
          deletions.sort((left, right) => left.path.compareTo(right.path));
          for (final entity in deletions) {
            await stegoIndexDeleteCanonicalEntity(entity);
            removed = true;
          }
        });
        if (protectedStoreFailure != null) {
          Error.throwWithStackTrace(
            protectedStoreFailure!,
            protectedStoreFailureStack!,
          );
        }
        return removed;
      } on ToolboxStegoLocalIndexException {
        rethrow;
      } on FileSystemException {
        throw stegoIndexUnavailable();
      }
    });
  }

  Future<T> stegoIndexSerialize<T>(Future<T> Function() operation) async {
    final previous = stegoIndexProcessOperationTail;
    final done = Completer<void>();
    stegoIndexProcessOperationTail = done.future;
    try {
      await previous;
      return await operation();
    } finally {
      done.complete();
    }
  }
}
