import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import 'toolbox_crypto_temp_session_store.dart';

/// file_picker 11 imports documents into a per-timestamp directory on Android
/// and directly into NSTemporaryDirectory on iOS. Only the real picker can
/// grant ownership. A path supplied by a caller is never deletion authority.
final _copies = Expando<PickerCacheCopy>();

PickerCacheCopy? takePickerCacheCopy(PlatformFile file) {
  final copy = _copies[file];
  if (copy != null) _copies[file] = null;
  return copy;
}

Future<void> releasePickerCacheCopies(Iterable<PlatformFile> files) async {
  for (final file in files) {
    final copy = takePickerCacheCopy(file);
    if (copy != null) await copy.dispose();
  }
}

final class PickerCacheCopy {
  PickerCacheCopy._(this._file, this._stat);

  final File _file;
  final FileStat _stat;
  bool _released = false;

  Future<bool> _unchanged() async {
    if (await FileSystemEntity.type(_file.path, followLinks: false) !=
            FileSystemEntityType.file ||
        await _file.resolveSymbolicLinks() != _file.path) {
      return false;
    }
    final current = await _file.stat();
    return current.size == _stat.size &&
        current.modified == _stat.modified &&
        current.changed == _stat.changed;
  }

  /// File encryption keeps its input until the user replaces it or closes
  /// the session. Transfer the verified copy to that session's own storage.
  Future<String> moveToSession(ToolboxCryptoTempSessionLease session) async {
    final target = await session.newOpaqueTarget();
    if (!await _unchanged() || _released) {
      throw StateError('The selected copy is no longer available.');
    }
    await _file.rename(target);
    _released = true;
    try {
      await _file.parent.delete();
    } on FileSystemException {
      // The session owns the renamed file even if the directory remains.
    }
    return target;
  }

  Future<void> dispose() async {
    if (_released) return;
    _released = true;
    try {
      // Fail closed on replacement. Never follow links or recursively delete.
      if (!await _unchanged()) return;
      await _file.delete();
      await _file.parent.delete();
    } on FileSystemException {
      // The OS can reclaim inaccessible cache entries. Never retry against
      // an unverified path or call the plugin's global clear operation.
    }
  }
}

Future<_PickerCacheScope?> _mobilePickerCache() async {
  if (kIsWeb || (!Platform.isAndroid && !Platform.isIOS)) return null;
  try {
    final directory = Platform.isAndroid
        ? await getTemporaryDirectory()
        : Directory.systemTemp;
    return await _PickerCacheScope.capture(
      directory,
      android: Platform.isAndroid,
    );
  } on Object {
    // Without a verified root, keep using the picker but never adopt a path
    // for deletion. In particular, do not substitute a shared temp directory.
    return null;
  }
}

Future<List<PlatformFile>?> pickScopedPlatformFiles({
  FileType type = FileType.any,
  List<String>? allowedExtensions,
  bool allowMultiple = false,
}) async {
  final scope = await _mobilePickerCache();
  final result = await FilePicker.pickFiles(
    lockParentWindow: true,
    allowMultiple: allowMultiple,
    type: type,
    allowedExtensions: allowedExtensions,
    withData: false,
    withReadStream: true,
  );
  if (scope == null || result == null) return result?.files;
  return scope.adopt(result.files);
}

Future<PlatformFile?> pickScopedPlatformFile({
  FileType type = FileType.any,
  List<String>? allowedExtensions,
}) async {
  final files = await pickScopedPlatformFiles(
    type: type,
    allowedExtensions: allowedExtensions,
  );
  if (files == null || files.isEmpty) return null;
  if (files.length == 1) return files.single;
  await releasePickerCacheCopies(files);
  throw const FormatException('Unexpected file selection count.');
}

final class _PickerCacheScope {
  _PickerCacheScope(this.root, this.android, this.existing);

  final Directory root;
  final bool android;
  final Set<String> existing;

  static Future<_PickerCacheScope?> capture(
    Directory temporary, {
    required bool android,
  }) async {
    try {
      final base = Directory(await temporary.resolveSymbolicLinks());
      final root = android ? Directory(p.join(base.path, 'file_picker')) : base;
      final existing = <String>{};
      final type = await FileSystemEntity.type(root.path, followLinks: false);
      if (type == FileSystemEntityType.directory) {
        await for (final child in root.list(followLinks: false)) {
          if (existing.length >= 4096) return null;
          existing.add(p.basename(child.path));
        }
      } else if (type != FileSystemEntityType.notFound) {
        return null;
      }
      return _PickerCacheScope(root, android, existing);
    } on FileSystemException {
      return null;
    }
  }

  Future<List<PlatformFile>> adopt(List<PlatformFile> files) async {
    final result = <PlatformFile>[];
    try {
      for (final file in files) {
        result.add(await _adopt(file));
      }
      return result;
    } catch (_) {
      await releasePickerCacheCopies(result);
      rethrow;
    }
  }

  Future<PlatformFile> _adopt(PlatformFile file) async {
    final raw = file.path;
    final identifier = file.identifier;
    if (identifier == null || identifier.length > 8192) return file;
    final uri = Uri.tryParse(identifier);
    if (raw == null ||
        raw.length > 4096 ||
        file.name.length > 255 ||
        !p.isAbsolute(raw) ||
        p.normalize(raw) != raw ||
        p.basename(raw) != file.name ||
        uri == null ||
        (android
            ? uri.scheme != 'content' || uri.host.isEmpty
            : uri.scheme != 'file' ||
                  uri.host.isNotEmpty ||
                  uri.toFilePath() != raw)) {
      return file;
    }
    final directory = p.dirname(raw);
    final entry = android ? p.basename(directory) : file.name;
    if (existing.contains(entry) ||
        (android && !RegExp(r'^\d{13}$').hasMatch(entry))) {
      return file;
    }
    final parent = Directory(android ? p.dirname(directory) : directory);
    if (await parent.resolveSymbolicLinks() != root.path ||
        await FileSystemEntity.type(raw, followLinks: false) !=
            FileSystemEntityType.file) {
      return file;
    }
    final expectedPath = android
        ? p.join(root.path, entry, file.name)
        : p.join(root.path, file.name);
    final source = File(raw);
    if (await source.resolveSymbolicLinks() != expectedPath ||
        await source.length() != file.size) {
      return file;
    }

    // Reserve a new directory before moving the plugin copy. A second iOS
    // selection with the same name must not replace the first session's file.
    final owned = await root.createTemp('.cvt-picked-');
    File? moved;
    try {
      moved = await source.rename(p.join(owned.path, file.name));
      final selected = PlatformFile(
        name: file.name,
        size: file.size,
        path: moved.path,
        identifier: file.identifier,
        bytes: file.bytes,
        readStream: moved.openRead(),
      );
      _copies[selected] = PickerCacheCopy._(moved, await moved.stat());
      if (android) {
        // A multi-file pick can share a millisecond directory. Only the last
        // move may remove it, and only if the directory is actually empty.
        try {
          await source.parent.delete();
        } on FileSystemException {
          // A sibling file is still in use or this directory is unavailable.
        }
      }
      return selected;
    } catch (_) {
      try {
        if (moved != null) await moved.delete();
        await owned.delete();
      } on FileSystemException {
        // Only this invocation's private directory is eligible for cleanup.
      }
      rethrow;
    }
  }
}

@visibleForTesting
Future<List<PlatformFile>> pickCacheCopiesForTesting({
  required Directory temporary,
  required bool android,
  required Future<List<PlatformFile>> Function() pick,
}) async {
  final scope = await _PickerCacheScope.capture(temporary, android: android);
  final files = await pick();
  return scope == null ? files : scope.adopt(files);
}
