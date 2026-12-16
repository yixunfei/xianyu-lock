import 'dart:typed_data';

import '../../application/inbox_catalog_port.dart';
import '../../application/send_catalog_port.dart';
import 'secure_communication_native_catalog_io.dart';

final class SecureCommunicationNativeInboxCatalog
    implements SecureCommunicationInboxCatalogPort {
  const SecureCommunicationNativeInboxCatalog()
    : _io = const SecureCommunicationNativeCatalogIo(
        SecureCommunicationCatalogKind.inbox,
      );

  /// Same receive policy, independent native root, scope and anchor keys.
  const SecureCommunicationNativeInboxCatalog.publicReception()
    : _io = const SecureCommunicationNativeCatalogIo(
        SecureCommunicationCatalogKind.publicReception,
      );

  final SecureCommunicationNativeCatalogIo _io;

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
