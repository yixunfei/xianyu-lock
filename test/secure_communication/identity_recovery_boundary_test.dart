import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_recovery_ports.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('recovery artifact copies bytes and enforces the native budget', () {
    final source = Uint8List.fromList(<int>[1, 2, 3]);
    final artifact = IdentityRecoveryArtifact(source);
    source[0] = 9;

    expect(artifact.bytes, orderedEquals(<int>[1, 2, 3]));
    expect(
      () => IdentityRecoveryArtifact(Uint8List(4097)),
      throwsArgumentError,
    );
  });
}
