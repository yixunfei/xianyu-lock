import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/online_card_service.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/pending_pairing_setup.dart';

const certificate =
    '-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n';

void main() {
  test('signed service permits explicit TLS ports and rejects aliases and extra trust anchors', () {
    final value = OnlineCardService(
      endpoint: 'https://localhost:10443/public-card/v1',
      certificate: certificate,
    );
    expect(OnlineCardService.fromJson(value.toJson()).endpoint, value.endpoint);
    for (final endpoint in [
      'http://localhost/public-card/v1',
      'https://u@localhost/public-card/v1',
      'https://localhost:443/public-card/v1',
      'https://localhost:0/public-card/v1',
      'https://localhost:65536/public-card/v1',
      'https://localhost:010443/public-card/v1',
      'https://localhost/public-card/v1?x',
      'https://localhost//public-card/v1',
      'https://local..host/public-card/v1',
    ]) {
      expect(
        () => OnlineCardService(endpoint: endpoint, certificate: certificate),
        throwsFormatException,
        reason: endpoint,
      );
    }
    expect(
      () => OnlineCardService(
        endpoint: value.endpoint.toString(),
        certificate: certificate + certificate,
      ),
      throwsFormatException,
    );
  });
  test('online sender recovery requires the persisted public peer entry', () {
    final id = Uint8List.fromList(List.filled(16, 1));
    expect(
      () => SecureCommunicationPendingPairingSetup(
        revision: 1,
        generation: id,
        role: 1,
        publicCardSender: true,
      ),
      throwsFormatException,
    );
    final setup = SecureCommunicationPendingPairingSetup(
      revision: 1,
      generation: id,
      role: 1,
      publicCardSender: true,
      peerInvitation: id,
    );
    expect(setup.publicCardSender, isTrue);
    expect(
      () => SecureCommunicationPendingPairingSetup(
        revision: 1,
        generation: id,
        role: 2,
        publicCardSender: true,
        peerInvitation: id,
      ),
      throwsFormatException,
    );
  });
}
