import 'dart:ffi';

import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_bindings.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('shipped identity inspection symbol resolves and rejects null output', () {
    // Calling the actual asset catches missing DLL exports that Rust unit tests
    // and injected Dart gateways cannot detect. No identity is opened or created.
    expect(cvtSecureCommunicationDurableIdentityInspect(nullptr, nullptr), 1);
  });
}
