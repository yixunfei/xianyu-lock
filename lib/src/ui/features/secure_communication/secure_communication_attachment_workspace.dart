import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:path/path.dart' as path;

import '../../../features/secure_communication/infrastructure/native/secure_communication_attachments.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_native_protected_message.dart';

final class AttachmentCapacityReached implements Exception {
  const AttachmentCapacityReached();
}

final class AttachmentStillActive implements Exception {
  const AttachmentStillActive();
}

/// Stores only opaque directory identifiers in Dart. Native encrypted records
/// own the manifest, key, cancellation and exact ciphertext recovery state.
final class SecureCommunicationAttachmentWorkspace {
  SecureCommunicationAttachmentWorkspace(String storageRoot, String sessionKey)
    : directory = Directory(path.join(storageRoot, 'attachments', sessionKey));

  final Directory directory;
  static const capacity = 64;
  static final _entryName = RegExp(r'^[ar]-[0-9a-f]{32}$');

  Future<bool> _active(Directory entry) async {
    if (await FileSystemEntity.type(
          path.join(entry.path, '.inactive'),
          followLinks: false,
        ) ==
        FileSystemEntityType.file) {
      return false;
    }
    return !await entry.list(followLinks: false).isEmpty;
  }

  Future<List<String>> entries() async {
    if (!await directory.exists()) {
      return const [];
    }
    final result = <String>[];
    await for (final entity in directory.list(followLinks: false)) {
      if (entity is Directory &&
          _entryName.hasMatch(path.basename(entity.path)) &&
          await _active(entity)) {
        result.add(entity.path);
        if (result.length == capacity) break;
      }
    }
    result.sort();
    return result;
  }

  Future<String> createDirectory() async {
    if ((await entries()).length >= capacity) {
      throw const AttachmentCapacityReached();
    }
    await directory.create(recursive: true);
    final random = Random.secure();
    final id = List.generate(
      16,
      (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join();
    final selected = Directory(path.join(directory.path, 'a-$id'));
    await selected.create();
    return selected.path;
  }

  /// Never recursively remove attachment directories. A failed source can
  /// leave encrypted chunks or even a successfully committed manifest behind.
  Future<bool> reclaimInactive(String selected) async {
    if (path.dirname(selected) != directory.path ||
        !_entryName.hasMatch(path.basename(selected)) ||
        await FileSystemEntity.type(selected, followLinks: false) !=
            FileSystemEntityType.directory) {
      throw const FormatException('Invalid attachment directory.');
    }
    final target = Directory(selected);
    if (await target.list(followLinks: false).isEmpty) {
      await target.delete();
      return true;
    }
    return SecureCommunicationAttachment.reclaimInactive(selected);
  }

  Future<void> cleanupAfterFailure(String selected) async {
    try {
      await reclaimInactive(selected);
    } on Object {
      // Preserve the original error. Locked or ambiguous records remain
      // available for explicit recovery and cleanup after revalidation.
    }
  }

  Future<void> receive(
    SecureCommunicationNativeProtectedMessage message,
    Uint8List objectId,
  ) async {
    if (objectId.length != 32 || objectId.every((byte) => byte == 0)) {
      throw const FormatException('Invalid attachment object.');
    }
    final id = SecureCommunicationAttachment.manifestIdentifier(message)
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join();
    final target = Directory(path.join(directory.path, 'r-$id'));
    final type = await FileSystemEntity.type(target.path, followLinks: false);
    if (type != FileSystemEntityType.notFound &&
        type != FileSystemEntityType.directory) {
      throw const FormatException('Invalid attachment directory.');
    }
    if ((type == FileSystemEntityType.notFound || !await _active(target)) &&
        (await entries()).length >= capacity) {
      throw const AttachmentCapacityReached();
    }
    await target.create(recursive: true);
    final selected = target.path;
    try {
      final attachment = SecureCommunicationAttachment.allocate();
      try {
        await attachment.receive(directory: selected, manifest: message);
      } finally {
        attachment.dispose();
      }
    } on Object {
      await cleanupAfterFailure(selected);
      rethrow;
    }
  }
}
