import 'dart:async';
import 'dart:io';

import 'package:crypto/crypto.dart';

import '../security/sensitive_bytes.dart';
import 'publish_new_file.dart';
import 'selected_file_recovery.dart';
import 'windows_selected_file.dart';

/// The version selected for replacement. An absent destination stays create-only.
final class SelectedFileCommit {
  SelectedFileCommit._(this.target, this._stat, this._reservation);

  final File target;
  final FileStat? _stat;
  WindowsSelectedFile? _reservation;
  Digest? _digest;
  bool _retainedBackup = false;
  bool get retainedBackup => _retainedBackup;

  static Future<SelectedFileCommit> capture(
    File target, {
    bool allowReplacement = true,
    int? requiredExistingMaxBytes,
    void Function()? checkpoint,
  }) async {
    final selection = await reserve(target, allowReplacement: allowReplacement);
    if (requiredExistingMaxBytes != null &&
        (selection._stat == null ||
            selection._stat.size > requiredExistingMaxBytes)) {
      selection.releaseReservation();
      throw PathExistsException(
        target.path,
        const OSError('Destination changed'),
      );
    }
    await selection.fingerprint(checkpoint);
    return selection;
  }

  /// No body reads before the scheduler grants a permit.
  static Future<SelectedFileCommit> reserve(
    File target, {
    required bool allowReplacement,
  }) async {
    final type = await FileSystemEntity.type(target.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      return SelectedFileCommit._(target, null, null);
    }
    if (!allowReplacement || type != FileSystemEntityType.file) {
      throw PathExistsException(
        target.path,
        const OSError('Destination changed'),
      );
    }
    final stat = await target.stat();
    return SelectedFileCommit._(
      target,
      stat,
      Platform.isWindows ? WindowsSelectedFile.open(target, stat.size) : null,
    );
  }

  Future<void> fingerprint(void Function()? checkpoint) async {
    if (_stat == null) return;
    try {
      await _checkVersion(target, moved: false);
      final digest =
          await (_reservation?.digest(checkpoint) ??
              _hash(target, _stat.size, checkpoint));
      await _checkVersion(target, moved: false);
      _digest = digest;
    } finally {
      releaseReservation();
    }
  }

  void releaseReservation() {
    _reservation?.close();
    _reservation = null;
  }

  static Future<Digest> _hash(
    File file,
    int size,
    void Function()? check,
  ) async {
    var remaining = size;
    Stream<List<int>> chunks() async* {
      await for (final chunk in file.openRead()) {
        try {
          check?.call();
          remaining -= chunk.length;
          if (remaining < 0) {
            throw PathExistsException(
              file.path,
              const OSError('Destination changed'),
            );
          }
          yield chunk;
        } finally {
          wipeSensitiveListBestEffort(chunk);
        }
      }
    }

    final digest = await sha256.bind(chunks()).single;
    if (remaining != 0) {
      throw PathExistsException(
        file.path,
        const OSError('Destination changed'),
      );
    }
    return digest;
  }

  Future<void> _checkVersion(File file, {required bool moved}) async {
    final current = await file.stat();
    // On Unix, linking/unlinking the backup itself changes ctime.
    if (current.type != FileSystemEntityType.file ||
        current.size != _stat!.size ||
        current.modified != _stat.modified ||
        (!moved && current.changed != _stat.changed) ||
        await FileSystemEntity.type(file.path, followLinks: false) !=
            FileSystemEntityType.file) {
      throw PathExistsException(
        target.path,
        const OSError('Destination changed'),
      );
    }
  }

  /// Retire the selected version only. A raced replacement is put back
  /// without overwriting another writer, or remains visible at [recovery].
  Future<void> deleteVersion(File recovery, void Function() checkpoint) async {
    final stat = _stat;
    if (stat == null || _digest == null) throw const FileSystemException();
    await _checkVersion(target, moved: false);
    checkpoint();
    publishNewFile(target, recovery);
    try {
      await _checkVersion(recovery, moved: true);
      if (await _hash(recovery, stat.size, checkpoint) != _digest) {
        throw const FileSystemException();
      }
      await _checkVersion(recovery, moved: true);
      checkpoint();
      await recovery.delete();
    } on Object {
      publishNewFile(recovery, target);
      rethrow;
    }
  }

  Future<void> publish(
    File pending,
    File backup, {
    void Function()? checkpoint,
    FutureOr<void> Function()? beforeCommit,
    Future<void> Function()? verifyPublished,
  }) async {
    WindowsSelectedFile? guard;
    SelectedFileRecovery? recovery;
    var displaced = false;
    var published = false;
    var verified = false;
    try {
      if (_stat != null) {
        if (_digest == null) throw StateError('Missing selected version.');
        await _checkVersion(target, moved: false);
        checkpoint?.call();
        if (Platform.isWindows) {
          guard = WindowsSelectedFile.open(target, _stat.size, backup: backup);
          if (await guard.digest(checkpoint) != _digest) {
            throw PathExistsException(
              target.path,
              const OSError('Destination changed'),
            );
          }
        }
        recovery = await SelectedFileRecovery.begin(target, backup);
        checkpoint?.call();
        if (guard != null) {
          guard.displace();
          displaced = true;
        } else {
          // Unix writers can keep a descriptor open across rename. Recheck
          // the actual sibling unless the platform can exclude such writes.
          publishNewFile(target, backup);
          displaced = true;
          await _checkVersion(backup, moved: true);
          if (await _hash(backup, _stat.size, checkpoint) != _digest) {
            throw PathExistsException(
              target.path,
              const OSError('Destination changed'),
            );
          }
        }
      }
      if (beforeCommit != null) await beforeCommit();
      checkpoint?.call();
      if (displaced && guard == null) await _checkVersion(backup, moved: true);
      publishNewFile(pending, target);
      published = true;
      if (verifyPublished != null) await verifyPublished();
      verified = true;
    } finally {
      var cleanupConfirmed = true;
      if (guard != null) {
        // On rollback the handle renames without replacement. If published
        // verification failed, the new occupant also prevents rollback.
        cleanupConfirmed = guard.close(committed: verified);
      } else if (displaced) {
        try {
          if (!published) {
            publishNewFile(backup, target);
          } else if (verified) {
            await _checkVersion(backup, moved: true);
            await backup.delete();
          } else {
            cleanupConfirmed = false;
          }
        } on FileSystemException {
          // A new occupant wins. Preserve both the sibling and its receipt.
          cleanupConfirmed = false;
        }
      }
      if (recovery != null) {
        if (displaced && (!cleanupConfirmed || await _mayRemain(backup))) {
          _retainedBackup = true;
          recovery.notifyRetained();
        } else {
          await recovery.forget();
        }
      }
    }
  }

  static Future<bool> _mayRemain(File backup) async {
    try {
      return await FileSystemEntity.type(backup.path, followLinks: false) !=
          FileSystemEntityType.notFound;
    } on FileSystemException {
      return true;
    }
  }
}
