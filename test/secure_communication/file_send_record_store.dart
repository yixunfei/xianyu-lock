import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as path;
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_store_queue.dart';

/// Unauthenticated file-store oracle, retained for host tests and diagnostics.
/// Writers share a process queue and take a nonblocking cross-process lock.
/// Corrupt/oversized catalogs and uncertain attempts fail closed, never reset.
final class FileSecureCommunicationSendRecordStore
    implements SecureCommunicationSendRecordStore {
  FileSecureCommunicationSendRecordStore(String filePath)
    : _resolve = (() async => File(filePath).absolute);

  FileSecureCommunicationSendRecordStore.inSupportDirectory(
    Future<Directory> Function() supportDirectory,
  ) : _resolve = (() async {
        final root = await supportDirectory().timeout(
          const Duration(seconds: 5),
        );
        return File(path.join(root.path, 'secure-communication', 'sends.json'))
            .absolute;
      });

  static const maxRecords = SecureCommunicationSendCatalog.maxRecords;
  static const maxCatalogBytes = SecureCommunicationSendCatalog.maxBytes;
  final Future<File> Function() _resolve;

  @override
  Future<SecureCommunicationSendRecord?> read(String id) async => (await list())
      .where((value) => value.logicalOperationId == id)
      .firstOrNull;

  @override
  Future<List<SecureCommunicationSendRecord>> list() async {
    final file = await _resolve();
    return SecureCommunicationSendStoreQueue.run(file.path, () => _read(file));
  }

  @override
  Future<void> write(SecureCommunicationSendRecord record) async {
    final file = await _resolve();
    await SecureCommunicationSendStoreQueue.run(
      file.path,
      () => _writeLocked(file, record),
    );
  }

  static Future<List<SecureCommunicationSendRecord>> _read(File file) async {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) return const [];
    if (type != FileSystemEntityType.file) {
      throw const FormatException('Unsafe send catalog.');
    }
    final handle = await file.open();
    try {
      final length = await handle.length();
      if (length <= 0 || length > maxCatalogBytes) {
        throw const FormatException('Send catalog exceeds limit.');
      }
      final bytes = await handle.read(length + 1);
      if (bytes.length != length) {
        throw const FormatException('Send catalog changed.');
      }
      return SecureCommunicationSendCatalog.decode(utf8.decode(bytes));
    } finally {
      await handle.close();
    }
  }

  static Future<void> _writeLocked(
    File file,
    SecureCommunicationSendRecord record,
  ) async {
    await file.parent.create(recursive: true);
    final lockFile = File('${file.path}.lock');
    final lockType = await FileSystemEntity.type(
      lockFile.path,
      followLinks: false,
    );
    if (lockType != FileSystemEntityType.file &&
        lockType != FileSystemEntityType.notFound) {
      throw const FormatException('Unsafe catalog lock.');
    }
    final handle = await lockFile.open(mode: FileMode.append);
    try {
      await handle.lock(FileLock.exclusive);
      final records = updateCommunicationSendRecords(await _read(file), record);
      final text = SecureCommunicationSendCatalog.encode(records);
      await _replace(file, text);
    } finally {
      await handle.close();
    }
  }

  static Future<void> _replace(File file, String text) async {
    final staging = await file.parent.createTemp('.send-record-');
    final temporary = File(path.join(staging.path, 'catalog.json'));
    try {
      await temporary.writeAsString(text, flush: true);
      final readBack = await temporary.readAsString();
      if (readBack != text) {
        throw StateError('Send catalog verification failed.');
      }
      SecureCommunicationSendCatalog.decode(readBack);
      await temporary.rename(file.path);
    } finally {
      await staging.delete(recursive: true);
    }
  }
}
