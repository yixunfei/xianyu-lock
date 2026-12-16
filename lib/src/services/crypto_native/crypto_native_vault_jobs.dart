import 'dart:typed_data';

import 'crypto_native_models.dart';

/// Optional native capabilities keep test doubles and non-FFI implementations
/// independent of the job transport.
abstract interface class CryptoNativeVaultAsyncSession {
  Future<Uint8List> serializeAsync();
  Future<CryptoNativeVaultV1ImportResult> applyImportAsync(
    CryptoNativeVaultV1ImportPlan plan,
    CryptoNativeVaultV1ImportMapping mapping,
  );
  Future<CryptoNativeMemoryProtection> rewrapAsync(
    CryptoNativeCredentialHandle credential,
  );
}

abstract interface class CryptoNativeVaultAsyncImportPlan {
  Future<Uint8List> previewAsync(CryptoNativeVaultV1ImportMapping mapping);
}

Uint8List encodeVaultImportMapping(CryptoNativeVaultV1ImportMapping mapping) {
  final data = ByteData(24);
  final values = [
    mapping.titleColumn,
    mapping.usernameColumn,
    mapping.urlColumn,
    mapping.hintColumn,
    mapping.notesColumn,
    mapping.passwordColumn,
  ];
  for (var i = 0; i < values.length; i++) {
    data.setInt32(i * 4, values[i], Endian.little);
  }
  return data.buffer.asUint8List();
}
