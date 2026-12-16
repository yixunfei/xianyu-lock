import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_public_card_codec.dart';

import 'loopback_tls.dart';

void main() {
  test(
    'Rust URL_SAFE_NO_PAD publication survives the product JSON boundary',
    () {
      String encoded(int length) =>
          base64Url.encode(List.filled(length, 255)).replaceAll('=', '');
      final card = decodeNativePublicCard(
        Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'version': 1,
              'present': true,
              'id': encoded(16),
              'card': encoded(101),
              'created': 10,
              'expires': 20,
              'generation': 2,
              'entries': [
                {
                  'id': encoded(16),
                  'route': encoded(16),
                  'reference': encoded(32),
                  'reason': 0,
                },
              ],
              'service': {
                'endpoint': 'https://localhost:10443/public-card/v1',
                'certificate': File(
                  '$loopbackTlsRoot/localhost_certificate.pem',
                ).readAsStringSync(),
              },
              'receiverToken': encoded(32),
            }),
          ),
        ),
        7,
      )!;
      expect(card.cardId, List.filled(16, 255));
      expect(card.signedBytes.length, 101);
      expect(card.entries.single.binding.keyPackageReference.length, 32);
      expect(card.checkpointGeneration, 7);
    },
  );
  test(
    'native card codec rejects alternate alphabets, padding and spare bits',
    () {
      for (final value in ['', '/w', '+w', '_w==', '_x', '%5Fw', 'A', null]) {
        expect(() => decodeNativeCardBase64(value), throwsFormatException);
      }
      expect(decodeNativeCardBase64('_w'), [255]);
    },
  );
}
