import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_recovery_codec.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_recovery_ports.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('recovery file codec detects corruption and bounds encrypted blob', () {
    final artifact = IdentityRecoveryArtifact(
      Uint8List.fromList(<int>[1, 2, 3]),
    );
    final encoded = IdentityRecoveryFileCodec.encode(artifact);
    expect(
      IdentityRecoveryFileCodec.decode(encoded).bytes,
      orderedEquals(<int>[1, 2, 3]),
    );
    encoded[encoded.length - 1] ^= 1;
    expect(
      () => IdentityRecoveryFileCodec.decode(encoded),
      throwsFormatException,
    );
  });

  test('recovery file codec rejects malformed header, version and length', () {
    expect(
      () => IdentityRecoveryFileCodec.decode(Uint8List(41)),
      throwsFormatException,
    );
    final artifact = IdentityRecoveryArtifact(Uint8List.fromList(<int>[9]));
    final encoded = IdentityRecoveryFileCodec.encode(artifact);
    encoded[4] = 2;
    expect(
      () => IdentityRecoveryFileCodec.decode(encoded),
      throwsFormatException,
    );
  });
}
