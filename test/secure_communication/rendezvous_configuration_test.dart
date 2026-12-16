import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_rendezvous_configuration.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('configuration accepts a pinned HTTPS v1 endpoint', () {
    final configuration = CommunicationRendezvousConfiguration.parse(
      endpoint: 'https://rendezvous.example/v1',
      certificatePem: _certificate,
    );
    expect(configuration.endpoint.toString(), 'https://rendezvous.example/v1');
    final copy = configuration.certificatePem;
    copy[0] = 0;
    expect(configuration.certificatePem.first, isNot(0));
  });

  test(
    'configuration rejects endpoint ambiguity and multiple certificates',
    () {
      for (final endpoint in [
        'http://rendezvous.example/v1',
        'https://rendezvous.example:443/v1',
        'HTTPS://rendezvous.example:443/v1',
        'https://rendezvous.example/v2',
        'https://rendezvous.example/v1?x=1',
      ]) {
        expect(
          () => CommunicationRendezvousConfiguration.parse(
            endpoint: endpoint,
            certificatePem: _certificate,
          ),
          throwsFormatException,
          reason: endpoint,
        );
      }
      expect(
        () => CommunicationRendezvousConfiguration.parse(
          endpoint: 'https://rendezvous.example/v1',
          certificatePem: '$_certificate\n$_certificate',
        ),
        throwsFormatException,
      );
    },
  );

  test('configuration rejects oversized or malformed trust anchors', () {
    expect(
      () => CommunicationRendezvousConfiguration(
        endpoint: Uri.parse('https://rendezvous.example/v1'),
        certificatePem: Uint8List.fromList(
          List.filled(
            CommunicationRendezvousConfiguration.maxCertificatePemBytes + 1,
            1,
          ),
        ),
      ),
      throwsFormatException,
    );
    expect(
      () => CommunicationRendezvousConfiguration.parse(
        endpoint: 'https://rendezvous.example/v1',
        certificatePem: 'not a certificate',
      ),
      throwsFormatException,
    );
  });
}

const _certificate = '''-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----''';
