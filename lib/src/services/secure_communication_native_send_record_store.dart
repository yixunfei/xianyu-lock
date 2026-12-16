// ignore_for_file: prefer_initializing_formals

import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as path;

import '../features/secure_communication/application/send_catalog_port.dart';
import 'secure_communication_send_catalog.dart';
import 'secure_communication_send_record.dart';
import 'secure_communication_send_store_queue.dart';

/// Product store: native AEAD records, platform anchor and generation CAS.
/// No fallback to the unauthenticated JSON store is allowed.
final class NativeSecureCommunicationSendRecordStore
    implements SecureCommunicationSendRecordStore {
  NativeSecureCommunicationSendRecordStore(
    String directory, {
    required SecureCommunicationSendCatalogPort catalog,
  }) : _resolve = (() async => Directory(directory).absolute.path),
       _catalog = catalog;

  NativeSecureCommunicationSendRecordStore.inSupportDirectory(
    Future<Directory> Function() supportDirectory, {
    required SecureCommunicationSendCatalogPort catalog,
  }) : _resolve = (() async {
         final root = await supportDirectory().timeout(
           const Duration(seconds: 5),
         );
         return Directory(
           path.join(root.path, 'secure-communication', 'send-records'),
         ).absolute.path;
       }),
       _catalog = catalog;

  final Future<String> Function() _resolve;
  final SecureCommunicationSendCatalogPort _catalog;

  @override
  Future<SecureCommunicationSendRecord?> read(String id) async => (await list())
      .where((record) => record.logicalOperationId == id)
      .firstOrNull;

  @override
  Future<List<SecureCommunicationSendRecord>> list() async {
    final directory = await _resolve();
    return SecureCommunicationSendStoreQueue.run(
      directory,
      () async => _decode(await _catalog.read(directory)),
    );
  }

  @override
  Future<void> write(SecureCommunicationSendRecord record) async {
    final directory = await _resolve();
    await SecureCommunicationSendStoreQueue.run(directory, () async {
      final snapshot = await _catalog.read(directory);
      final records = updateCommunicationSendRecords(_decode(snapshot), record);
      final bytes = utf8.encode(SecureCommunicationSendCatalog.encode(records));
      final generation = await _catalog.compareAndWrite(
        directory: directory,
        expectedGeneration: snapshot.generation,
        bytes: bytes,
      );
      if (generation <= snapshot.generation ||
          generation > 0x7fffffffffffffff) {
        throw StateError('Catalog publication requires recovery.');
      }
    });
  }

  static List<SecureCommunicationSendRecord> _decode(
    SecureCommunicationStoredCatalog snapshot,
  ) => snapshot.generation == 0
      ? const []
      : SecureCommunicationSendCatalog.decode(utf8.decode(snapshot.bytes));
}
