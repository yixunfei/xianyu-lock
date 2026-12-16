import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

void main() {
  test('carrier fingerprint crosses the native update boundary without a giant FFI input', () {
    final bytes = Uint8List(16 * 1024 * 1024 + 1)
      ..fillRange(0, 16 * 1024 * 1024 + 1, 0x61);
    // Independent SHA-256 known answer, generated with Python hashlib.
    expect(
      sha256.convert(bytes).toString(),
      '422a9e5e816110dadfa124eb2cf93a83fba87ab1cf10596fd9c4037aa6891503',
    );
    expect(bytes.first, 0x61);
    expect(bytes.last, 0x61);
  });
}
