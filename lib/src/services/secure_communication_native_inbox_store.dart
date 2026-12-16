import 'dart:io';

import 'package:path/path.dart' as path;

import '../features/secure_communication/application/inbox_catalog_port.dart';
import '../features/secure_communication/application/inbox_store.dart';
import '../features/secure_communication/application/send_catalog_port.dart';
import '../features/secure_communication/domain/inbox_record.dart';
import '../features/secure_communication/domain/inbox_catalog.dart';
import 'secure_communication_send_store_queue.dart';

final class NativeSecureCommunicationInboxStore
    implements SecureCommunicationInboxStore {
  NativeSecureCommunicationInboxStore(String directory, {required this.catalog})
    : _resolve = (() async => Directory(directory).absolute.path);
  NativeSecureCommunicationInboxStore.inSupportDirectory(
    Future<Directory> Function() supportDirectory, {
    required this.catalog,
  }) : _resolve = (() => _supportLocation(supportDirectory, 'inbox-records'));

  NativeSecureCommunicationInboxStore.publicReceptionInSupportDirectory(
    Future<Directory> Function() supportDirectory, {
    required this.catalog,
  }) : _resolve = (() =>
           _supportLocation(supportDirectory, 'public-reception-records'));

  static Future<String> _supportLocation(
    Future<Directory> Function() supportDirectory,
    String name,
  ) async {
    final root = await supportDirectory().timeout(const Duration(seconds: 5));
    return Directory(path.join(root.path, 'secure-communication', name))
        .absolute
        .path;
  }

  final Future<String> Function() _resolve;
  final SecureCommunicationInboxCatalogPort catalog;

  @override
  Future<List<SecureCommunicationInboxRecord>> list() async {
    final directory = await _resolve().timeout(const Duration(seconds: 5));
    return SecureCommunicationSendStoreQueue.run(
      directory,
      () async => _decode(await catalog.read(directory)).records,
    );
  }

  @override
  Future<void> write(SecureCommunicationInboxRecord record) =>
      _update((current) => current.write(record));

  @override
  Future<void> compact() => _update((current) => current.compact());

  Future<void> _update(
    SecureCommunicationInboxCatalog Function(SecureCommunicationInboxCatalog)
    change,
  ) async {
    final directory = await _resolve().timeout(const Duration(seconds: 5));
    await SecureCommunicationSendStoreQueue.run(directory, () async {
      final snapshot = await catalog.read(directory);
      final current = _decode(snapshot);
      final next = change(current);
      final bytes = next.encode();
      if (_equal(current.encode(), bytes)) return;
      final generation = await catalog.compareAndWrite(
        directory: directory,
        expectedGeneration: snapshot.generation,
        bytes: bytes,
      );
      if (generation <= snapshot.generation ||
          generation > 0x7fffffffffffffff) {
        throw StateError('Inbox publication requires recovery.');
      }
    });
  }

  static SecureCommunicationInboxCatalog _decode(
    SecureCommunicationStoredCatalog snapshot,
  ) {
    if (snapshot.generation == 0) return SecureCommunicationInboxCatalog();
    return SecureCommunicationInboxCatalog.decode(snapshot.bytes);
  }

  static bool _equal(List<int> a, List<int> b) =>
      a.length == b.length &&
      Iterable.generate(a.length).every((i) => a[i] == b[i]);
}
