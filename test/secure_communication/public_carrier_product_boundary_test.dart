import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_public_carrier_composition.dart';

import 'public_carrier_test_support.dart';

void main() {
  test(
    'product composition cannot admit public carriers with host test evidence',
    () async {
      final adapter = SecureCommunicationPublicCarrierComposition.create(
        provider: ToolboxPublicShareProviderId.filebin,
        carrierSource: Uint8List.fromList([1, 2, 3]),
        locatorHandle: publicLocator(),
        fileName: 'carrier.png',
        mediaType: 'image/png',
        carrierOverwriteConfirmed: true,
      );
      addTearDown(adapter.close);
      expect(
        (await adapter.capability()).state,
        SecureCapabilityState.unverified,
      );
      await expectLater(sendPublic(adapter), throwsStateError);
    },
  );

  test('test-only public provider and transport injection have no product call sites', () {
    for (final token in [
      'SecurePublicCarrierTransportAdapter.forTesting',
      'SecureCommunicationPublicSpace.withServices',
    ]) {
      final declarations = <String>[];
      for (final entry in Directory('lib/src').listSync(recursive: true)) {
        if (entry is File &&
            entry.path.endsWith('.dart') &&
            entry.readAsStringSync().contains(token)) {
          declarations.add(entry.path);
        }
      }
      expect(
        declarations,
        hasLength(1),
        reason: '$token may only appear in its declaration.',
      );
    }
  });
}
