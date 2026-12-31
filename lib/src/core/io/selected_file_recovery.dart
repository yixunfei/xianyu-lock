import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

/// A private receipt, never authority to modify a file in the user's folder.
/// Only leaf names are retained. No directory names, contents or fingerprints.
final class SelectedFileRecovery {
  SelectedFileRecovery._(this._receipt, this.original, this.backup);

  final File _receipt;
  final String original;
  final String backup;
  static final _retained = StreamController<SelectedFileRecovery>.broadcast();
  static Stream<SelectedFileRecovery> get retained => _retained.stream;
  static final _sibling = RegExp(
    r'^\.cvt\.(?:backup|replaced)\.([a-f0-9]{24}|[a-f0-9]{32})$',
  );
  static Future<Directory> Function() _support = getApplicationSupportDirectory;

  @visibleForTesting
  static set supportForTesting(Future<Directory> Function() provider) =>
      _support = provider;

  static Future<Directory?> _directory({required bool create}) async {
    final Directory root;
    try {
      root = await _support();
    } on Exception {
      throw const FileSystemException('Recovery storage unavailable.');
    }
    final directory = Directory(path.join(root.path, 'export-recovery-v1'));
    if (create) await directory.create(recursive: true);
    final type = await FileSystemEntity.type(
      directory.path,
      followLinks: false,
    );
    if (!create && type == FileSystemEntityType.notFound) return null;
    if (type != FileSystemEntityType.directory) {
      throw const FileSystemException('Unsafe recovery directory.');
    }
    return directory;
  }

  static Future<SelectedFileRecovery> begin(File target, File backup) async {
    final name = path.basename(backup.path);
    final token = _sibling.firstMatch(name)?.group(1);
    if (token == null || !path.equals(target.parent.path, backup.parent.path)) {
      throw const FileSystemException('Invalid recovery sibling.');
    }
    final directory = (await _directory(create: true))!;
    final receipt = File(path.join(directory.path, '$token.json'));
    final entry = SelectedFileRecovery._(
      receipt,
      path.basename(target.path),
      name,
    );
    await receipt.create(exclusive: true);
    try {
      await receipt.writeAsString(
        jsonEncode([entry.original, entry.backup]),
        flush: true,
      );
      return entry;
    } catch (_) {
      await entry.forget();
      rethrow;
    }
  }

  static Stream<SelectedFileRecovery> pending() async* {
    final directory = await _directory(create: false);
    if (directory == null) return;
    await for (final entity in directory.list(followLinks: false)) {
      if (entity is! File) continue;
      try {
        if (await entity.length() > 8192) continue;
        final decoded = jsonDecode(await entity.readAsString());
        if (decoded case [final String original, final String backup]) {
          final token = _sibling.firstMatch(backup)?.group(1);
          if (token != null &&
              path.basename(entity.path) == '$token.json' &&
              original.isNotEmpty &&
              path.basename(original) == original) {
            yield SelectedFileRecovery._(entity, original, backup);
          }
        }
      } on FormatException {
        // A write interrupted before flush never authorized displacement.
      } on FileSystemException {
        // Another instance may have completed its transaction.
      }
    }
  }

  void notifyRetained() => _retained.add(this);

  Future<void> forget() async {
    try {
      await _receipt.delete();
    } on FileSystemException {
      // An extra recovery notice is preferable to a false export failure.
    }
  }
}
