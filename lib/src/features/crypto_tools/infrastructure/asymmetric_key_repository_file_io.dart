import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:path/path.dart' as path;

import '../../../core/io/publish_new_file.dart';
import '../../../core/security/sensitive_bytes.dart';
import '../domain/asymmetric_key_repository_models.dart';
import 'asymmetric_key_repository_lock.dart';

const int _repositoryWriteChunkBytes = 64 * 1024;

final class AsymmetricKeyRepositoryFileIo {
  AsymmetricKeyRepositoryFileIo({
    required this.directoryProvider,
    required this.repositoryDirectoryName,
    this.beforePendingOpenForTesting,
    this.afterBackupForTesting,
    this.afterReplaceCommitForTesting,
    this.afterExclusiveCommitForTesting,
  });

  final Future<Directory> Function() directoryProvider;
  final String repositoryDirectoryName;
  final FutureOr<void> Function(File pending)? beforePendingOpenForTesting;
  final Future<void> Function(File target)? afterBackupForTesting;
  final FutureOr<void> Function(File target)? afterReplaceCommitForTesting;
  final FutureOr<void> Function(File target)? afterExclusiveCommitForTesting;
  final math.Random _secureRandom = CryptoNativeRandom();
  late final AsymmetricKeyRepositoryLock _repositoryLock =
      AsymmetricKeyRepositoryLock(
        repositoryDirectoryProvider: () => repositoryDirectory(create: true),
      );

  Future<void> restoreBackupIfTargetMissing(File target) async {
    final targetType = await FileSystemEntity.type(
      target.path,
      followLinks: false,
    );
    final backup = File('${target.path}.previous');
    final backupType = await FileSystemEntity.type(
      backup.path,
      followLinks: false,
    );
    if (targetType == FileSystemEntityType.notFound &&
        backupType == FileSystemEntityType.file) {
      publishNewFile(backup, target);
      return;
    }
    if (targetType != FileSystemEntityType.notFound &&
        targetType != FileSystemEntityType.file) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key path is unsafe.',
      );
    }
    if (backupType != FileSystemEntityType.notFound &&
        backupType != FileSystemEntityType.file) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key backup path is unsafe.',
      );
    }
  }

  Future<bool> writePemIfAbsent(
    File file,
    Uint8List bytes, {
    required String expectedDigest,
    required int maximumBytes,
  }) async {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.file) {
      final existing = await readBounded(file, maximumBytes);
      try {
        if (crypto.sha256.convert(existing).toString() != expectedDigest) {
          throw const ToolboxAsymmetricKeyRepositoryException(
            'Managed public key conflicts with existing data.',
          );
        }
        return false;
      } finally {
        _wipe(existing);
      }
    }
    if (type != FileSystemEntityType.notFound) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key path is unsafe.',
      );
    }
    await _writeExclusive(file, bytes);
    return true;
  }

  Future<void> replaceFile(File file, Uint8List bytes) async {
    final pending = newPendingFile(file);
    final backup = File('${file.path}.previous');
    var replacementCommitted = false;
    var replacementVerified = false;
    try {
      await pending.create(exclusive: true);
      await _writePendingBytes(pending, bytes);
      await _verifyPersistedBytes(pending, bytes);
      await deleteRegularFile(backup, bestEffort: true);
      final targetType = await FileSystemEntity.type(
        file.path,
        followLinks: false,
      );
      if (targetType == FileSystemEntityType.file) {
        publishNewFile(file, backup);
        if (afterBackupForTesting != null) await afterBackupForTesting!(file);
      } else if (targetType != FileSystemEntityType.notFound) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key path is unsafe.',
        );
      }
      publishNewFile(pending, file);
      replacementCommitted = true;
      await Future<void>.sync(() => afterReplaceCommitForTesting?.call(file));
      await _verifyPersistedBytes(file, bytes);
      replacementVerified = true;
      await deleteRegularFile(backup, bestEffort: true);
    } catch (error, stackTrace) {
      if (replacementCommitted && !replacementVerified) {
        await deleteRegularFile(file, bestEffort: true);
      }
      await _restoreBackupBestEffort(file);
      Error.throwWithStackTrace(error, stackTrace);
    } finally {
      await deleteRegularFile(pending, bestEffort: true);
      await _restoreBackupBestEffort(file);
    }
  }

  File newPendingFile(File target) {
    final token = Uint8List(16);
    try {
      for (var index = 0; index < token.length; index += 1) {
        token[index] = _secureRandom.nextInt(256);
      }
      final suffix = token
          .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
          .join();
      return File('${target.path}.$suffix.tmp');
    } finally {
      _wipe(token);
    }
  }

  Future<void> requirePersistedDigest(
    File file,
    Uint8List expectedDigest, {
    required int maximumBytes,
  }) async {
    if (expectedDigest.length != 32) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed private key digest is invalid.',
      );
    }
    final bytes = await readBounded(file, maximumBytes);
    Uint8List? actualDigest;
    try {
      actualDigest = Uint8List.fromList(crypto.sha256.convert(bytes).bytes);
      if (!_constantTimeBytesEqual(actualDigest, expectedDigest)) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed private key persisted bytes changed.',
        );
      }
    } finally {
      _wipe(actualDigest);
      _wipe(bytes);
    }
  }

  Future<Uint8List> readBounded(File file, int maximumBytes) async {
    if (await FileSystemEntity.type(file.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key file was not found.',
      );
    }
    final length = await file.length();
    if (length <= 0 || length > maximumBytes) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key file is invalid.',
      );
    }
    final handle = await file.open(mode: FileMode.read);
    Uint8List? bytes;
    Uint8List? trailing;
    var failed = false;
    try {
      if (await handle.length() != length) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key file changed while opening.',
        );
      }
      bytes = Uint8List(length);
      var offset = 0;
      while (offset < bytes.length) {
        final read = await handle.readInto(bytes, offset, bytes.length);
        if (read <= 0) {
          throw const ToolboxAsymmetricKeyRepositoryException(
            'Managed key file ended unexpectedly.',
          );
        }
        offset += read;
      }
      trailing = await handle.read(1);
      final handleLength = await handle.length();
      final pathType = await FileSystemEntity.type(
        file.path,
        followLinks: false,
      );
      final pathLength = pathType == FileSystemEntityType.file
          ? await file.length()
          : -1;
      if (trailing.isNotEmpty ||
          handleLength != length ||
          pathLength != length) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key file changed while it was read.',
        );
      }
      final result = bytes;
      bytes = null;
      return result;
    } catch (_) {
      failed = true;
      rethrow;
    } finally {
      _wipe(trailing);
      _wipe(bytes);
      try {
        await handle.close();
      } on Object {
        if (!failed) rethrow;
      }
    }
  }

  Future<Directory> repositoryDirectory({required bool create}) async {
    final root = (await directoryProvider()).absolute;
    if (await FileSystemEntity.type(root.path, followLinks: false) !=
        FileSystemEntityType.directory) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Application support directory is unavailable.',
      );
    }
    var current = root;
    final segments = <String>['cipher_vault', repositoryDirectoryName];
    for (var index = 0; index < segments.length; index += 1) {
      final segment = segments[index];
      final childPath = path.normalize(path.join(current.path, segment));
      if (!path.isWithin(root.path, childPath)) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key directory is invalid.',
        );
      }
      var type = await FileSystemEntity.type(childPath, followLinks: false);
      if (type == FileSystemEntityType.notFound && create) {
        await Directory(childPath).create();
        type = await FileSystemEntity.type(childPath, followLinks: false);
      }
      if (type == FileSystemEntityType.notFound && !create) {
        return Directory(
          path.joinAll(<String>[childPath, ...segments.skip(index + 1)]),
        );
      }
      if (type != FileSystemEntityType.directory) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key directory is unsafe.',
        );
      }
      current = Directory(childPath);
    }
    return current;
  }

  Future<T> runWithRepositoryLock<T>(Future<T> Function() operation) =>
      _repositoryLock.run(operation);

  Future<File> publicFile(
    String fingerprint, {
    required bool createDirectory,
  }) => _keyFile(
    fingerprint,
    suffix: 'public.pem',
    createDirectory: createDirectory,
  );

  Future<File> privateFile(
    String fingerprint, {
    required bool createDirectory,
  }) => _keyFile(
    fingerprint,
    suffix: 'private.pem',
    createDirectory: createDirectory,
  );

  Future<void> deleteRegularFile(File file, {bool bestEffort = false}) async {
    try {
      final type = await FileSystemEntity.type(file.path, followLinks: false);
      if (type == FileSystemEntityType.file) {
        await file.delete();
      } else if (type != FileSystemEntityType.notFound) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key path is unsafe.',
        );
      }
    } on Object {
      if (!bestEffort) rethrow;
    }
  }

  Future<void> _writeExclusive(File file, Uint8List bytes) async {
    final pending = newPendingFile(file);
    var committed = false;
    var verified = false;
    try {
      await pending.create(exclusive: true);
      await _writePendingBytes(pending, bytes);
      await _verifyPersistedBytes(pending, bytes);
      publishNewFile(pending, file);
      committed = true;
      await Future<void>.sync(() => afterExclusiveCommitForTesting?.call(file));
      await _verifyPersistedBytes(file, bytes);
      verified = true;
    } finally {
      await deleteRegularFile(pending, bestEffort: true);
      if (committed && !verified) {
        await deleteRegularFile(file, bestEffort: true);
      }
    }
  }

  Future<void> _writePendingBytes(File pending, Uint8List bytes) async {
    await Future<void>.sync(() => beforePendingOpenForTesting?.call(pending));
    RandomAccessFile? output;
    try {
      // Append cannot truncate a leaf exchanged for a symlink before open.
      output = await pending.open(mode: FileMode.append);
      await _requireEmptyRegularPending(pending, output);
      var offset = 0;
      while (offset < bytes.length) {
        final end = math.min(offset + _repositoryWriteChunkBytes, bytes.length);
        await output.writeFrom(bytes, offset, end);
        offset = end;
      }
      await output.flush();
      final handleLength = await output.length();
      final pathType = await FileSystemEntity.type(
        pending.path,
        followLinks: false,
      );
      final pathLength = pathType == FileSystemEntityType.file
          ? await pending.length()
          : -1;
      if (handleLength != bytes.length || pathLength != bytes.length) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key pending write could not be verified.',
        );
      }
      await output.close();
      output = null;
    } finally {
      try {
        await output?.close();
      } on Object {
        // Preserve the primary repository write failure.
      }
    }
  }

  Future<void> _requireEmptyRegularPending(
    File pending,
    RandomAccessFile output,
  ) async {
    final handleLength = await output.length();
    final position = await output.position();
    final pathType = await FileSystemEntity.type(
      pending.path,
      followLinks: false,
    );
    final pathLength = pathType == FileSystemEntityType.file
        ? await pending.length()
        : -1;
    if (handleLength != 0 ||
        position != 0 ||
        pathType != FileSystemEntityType.file ||
        pathLength != 0) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key pending file changed before writing.',
      );
    }
  }

  Future<void> _verifyPersistedBytes(File file, Uint8List expected) async {
    final actual = await readBounded(file, expected.length);
    try {
      if (!_constantTimeBytesEqual(actual, expected)) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key persisted bytes changed.',
        );
      }
    } finally {
      _wipe(actual);
    }
  }

  Future<void> _restoreBackupBestEffort(File target) async {
    try {
      await restoreBackupIfTargetMissing(target);
    } on Object {
      // Preserve the primary persistence failure. A later catalog read retries
      // the same recovery after external filesystem failures have cleared.
    }
  }

  Future<File> _keyFile(
    String fingerprint, {
    required String suffix,
    required bool createDirectory,
  }) async {
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(fingerprint)) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key fingerprint is invalid.',
      );
    }
    final directory = await repositoryDirectory(create: createDirectory);
    return File(path.join(directory.path, '$fingerprint.$suffix'));
  }

  bool _constantTimeBytesEqual(Uint8List left, Uint8List right) {
    if (left.length != right.length) return false;
    var difference = 0;
    for (var index = 0; index < left.length; index += 1) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }

  void _wipe(Uint8List? bytes) {
    wipeSensitiveListBestEffort(bytes);
  }
}
