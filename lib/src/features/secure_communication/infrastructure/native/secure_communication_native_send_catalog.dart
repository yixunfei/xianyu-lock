import 'dart:typed_data';

import '../../application/send_catalog_port.dart';
import 'secure_communication_native_catalog_io.dart';

final class SecureCommunicationNativeSendCatalog
    implements SecureCommunicationSendCatalogPort {
  const SecureCommunicationNativeSendCatalog();
  static const _io = SecureCommunicationNativeCatalogIo(
    SecureCommunicationCatalogKind.send,
  );

  @override
  Future<SecureCommunicationStoredCatalog> read(String directory) =>
      _io.read(directory);

  @override
  Future<int> compareAndWrite({
    required String directory,
    required int expectedGeneration,
    required Uint8List bytes,
  }) => _io.compareAndWrite(
    directory: directory,
    expectedGeneration: expectedGeneration,
    bytes: bytes,
  );
}
