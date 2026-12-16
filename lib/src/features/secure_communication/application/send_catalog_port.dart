import 'dart:typed_data';

/// Authenticated native storage returns exported ciphertext metadata only.
final class SecureCommunicationStoredCatalog {
  SecureCommunicationStoredCatalog({
    required this.generation,
    required Uint8List bytes,
  }) : bytes = Uint8List.fromList(bytes).asUnmodifiableView() {
    if (generation < 0 ||
        generation > 0x7fffffffffffffff ||
        bytes.length > maximumBytes ||
        (generation == 0) != bytes.isEmpty) {
      throw const FormatException('Invalid native send catalog snapshot.');
    }
  }
  static const maximumBytes = 16 * 1024 * 1024;
  final int generation;
  final Uint8List bytes;
}

abstract interface class SecureCommunicationSendCatalogPort {
  Future<SecureCommunicationStoredCatalog> read(String directory);

  /// Exact generation CAS under the native store lock and platform anchor.
  Future<int> compareAndWrite({
    required String directory,
    required int expectedGeneration,
    required Uint8List bytes,
  });
}
