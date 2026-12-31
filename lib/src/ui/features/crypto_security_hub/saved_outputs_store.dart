import 'dart:io';
import 'dart:math';

import '../../../core/io/selected_file_commit.dart';

import 'dart:typed_data';

import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import '../../../core/security/sensitive_bytes.dart';

enum SavedOutputFolder {
  files(['cipher_vault', 'files']),
  text(['cipher_vault', 'text_steganography']),
  downloads(['PublicSpaceDownloads']);

  const SavedOutputFolder(this.segments);
  final List<String> segments;
}

final class SavedOutput {
  const SavedOutput._(this.folder, this.name, this._stat);
  final SavedOutputFolder folder;
  final String name;
  final FileStat _stat;
  int get size => _stat.size;
  DateTime get modified => _stat.modified;
  bool get fitsBytePicker => size > 0 && size <= 16 * 1024 * 1024;
}

/// Only immediate, published leaves of the three output directories.
/// Nothing is indexed in preferences or retained after closing the page.
final class SavedOutputsStore {
  const SavedOutputsStore({this.documents = getApplicationDocumentsDirectory});
  final Future<Directory> Function() documents;

  static final _unsafe = RegExp(
    r'[/\\\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]',
  );
  static bool _published(String name) =>
      name.isNotEmpty &&
      name.length <= 255 &&
      !name.startsWith('.') &&
      !name.endsWith('.cvt-pending') &&
      !_unsafe.hasMatch(name);

  Future<Directory?> _directory(SavedOutputFolder folder) async {
    final root = (await documents()).absolute;
    if (await FileSystemEntity.type(root.path, followLinks: false) !=
        FileSystemEntityType.directory) {
      throw const FileSystemException();
    }
    var parent = Directory(await root.resolveSymbolicLinks());
    for (final segment in folder.segments) {
      final child = Directory(path.join(parent.path, segment));
      final type = await FileSystemEntity.type(child.path, followLinks: false);
      if (type == FileSystemEntityType.notFound) return null;
      if (type != FileSystemEntityType.directory ||
          !path.equals(await child.resolveSymbolicLinks(), child.path)) {
        throw const FileSystemException();
      }
      parent = child;
    }
    return parent;
  }

  Future<({List<SavedOutput> items, bool incomplete})> list(
    bool Function() current,
  ) async {
    final items = <SavedOutput>[];
    var incomplete = false;
    for (final folder in SavedOutputFolder.values) {
      if (!current()) throw const FileSystemException();
      try {
        final dir = await _directory(folder);
        if (dir == null) continue;
        await for (final entity in dir.list(followLinks: false)) {
          if (!current()) throw const FileSystemException();
          final name = path.basename(entity.path);
          if (entity is! File || !_published(name)) continue;
          final stat = await entity.stat();
          if (stat.type != FileSystemEntityType.file) continue;
          items.add(SavedOutput._(folder, name, stat));
        }
      } on FileSystemException {
        incomplete = true;
      }
    }
    if (!current()) throw const FileSystemException();
    items.sort((a, b) {
      final date = b.modified.compareTo(a.modified);
      return date == 0 ? a.name.compareTo(b.name) : date;
    });
    return (items: items, incomplete: incomplete);
  }

  Future<File> _validated(SavedOutput item, bool Function() current) async {
    if (!current() || !_published(item.name)) throw const FileSystemException();
    final directory = await _directory(item.folder);
    if (directory == null) throw const FileSystemException();
    final file = File(path.join(directory.path, item.name));
    if (await FileSystemEntity.type(file.path, followLinks: false) !=
            FileSystemEntityType.file ||
        !path.equals(await file.resolveSymbolicLinks(), file.path)) {
      throw const FileSystemException();
    }
    final stat = await file.stat();
    if (!current() ||
        stat.type != FileSystemEntityType.file ||
        stat.size != item.size ||
        stat.modified != item.modified ||
        stat.changed != item._stat.changed) {
      throw const FileSystemException();
    }
    return file;
  }

  Future<void> validate(SavedOutput item, bool Function() current) async {
    await _validated(item, current);
  }

  Future<void> delete(SavedOutput item, bool Function() current) async {
    final file = await _validated(item, current);
    void checkpoint() {
      if (!current()) throw const FileSystemException();
    }

    final selection = await SelectedFileCommit.capture(
      file,
      checkpoint: checkpoint,
    );
    await _validated(item, current);
    final random = Random.secure();
    final suffix = List.generate(
      16,
      (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join();
    await selection.deleteVersion(
      File(path.join(file.parent.path, 'Recovered-$suffix')),
      checkpoint,
    );
  }

  Future<Uint8List> readForBytePicker(
    SavedOutput item,
    bool Function() current,
  ) async {
    if (!item.fitsBytePicker) throw const FileSystemException();
    final file = await _validated(item, current);
    final buffer = Uint8List(item.size);
    try {
      final input = await file.open();
      try {
        await validate(item, current);
        var offset = 0;
        while (offset < buffer.length) {
          if (!current()) throw const FileSystemException();
          final count = await input.readInto(
            buffer,
            offset,
            (offset + 65536).clamp(0, buffer.length),
          );
          if (count <= 0) throw const FileSystemException();
          offset += count;
        }
        if (await input.length() != buffer.length) {
          throw const FileSystemException();
        }
      } finally {
        await input.close();
      }
      await validate(item, current);
      return buffer;
    } on Object {
      wipeSensitiveBytes(buffer);
      rethrow;
    }
  }
}
