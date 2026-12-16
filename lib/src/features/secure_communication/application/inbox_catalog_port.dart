import 'dart:typed_data';

import 'send_catalog_port.dart';

/// Independent inbox authority; only the authenticated snapshot shape is shared.
abstract interface class SecureCommunicationInboxCatalogPort {
  Future<SecureCommunicationStoredCatalog> read(String directory);
  Future<int> compareAndWrite({
    required String directory,
    required int expectedGeneration,
    required Uint8List bytes,
  });
}
