import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/stego/secure_communication_stego_adapter.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_public_carrier_transport.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_public_carrier_codec.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_public_download.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';

import '../support/native_credential_test_support.dart';
import '../toolbox_steganography_service/support.dart';
import 'channel_session_support.dart';
import 'public_carrier_test_support.dart';
import 'public_carrier_tls_support.dart';

void main() {
  test('product PNG codec publishes then receives with independently entered native credential', () async {
    final fixture = await PublicCarrierTlsFixture.start();
    addTearDown(fixture.close);
    final codec = SecureCommunicationPublicCarrierCodec();
    final credential = createNativeTestCredential('public-product-locator');
    addTearDown(credential.dispose);
    final locator = codec.prepareWrite(credential);
    addTearDown(locator.dispose);
    final adapter = SecurePublicCarrierTransportAdapter.forTesting(
      carrierPort: SecureCommunicationStegoAdapter(allowCarrierOverwrite: true),
      locatorHandle: locator.handle,
      carrierSource: steganographyTestMakePngCarrier(width: 256, height: 256),
      openSession: fixture.services().openSession,
    );
    addTearDown(adapter.close);
    final records = InMemorySecureCommunicationSendRecordStore();
    final sender = channelSession(sendRecordStore: records);
    addTearDown(sender.dispose);
    final artifact = channelArtifact();
    await sender.send(
      artifact: artifact,
      selection: publicSelection,
      publicCarrier: adapter,
    );
    final reference = (await records.list()).single.publicCarrier!;
    final received = <SecureCommunicationArtifact>[];
    final receiver = channelSession(
      receive: (value) async {
        received.add(value);
      },
    );
    addTearDown(receiver.dispose);
    final wrong = createNativeTestCredential('different-locator');
    addTearDown(wrong.dispose);
    await expectLater(
      receiver.receivePublicCarrier(
        uri: reference.uri,
        download: SecureCommunicationPublicDownload(
          service: fixture.services().downloads,
        ),
        reveal: (bytes) => codec.reveal(bytes, wrong),
      ),
      throwsA(isA<Exception>()),
    );
    expect(received, isEmpty);
    final independent = createNativeTestCredential('public-product-locator');
    addTearDown(independent.dispose);
    await receiver.receivePublicCarrier(
      uri: reference.uri,
      expectedSha256: reference.fingerprint
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join(),
      download: SecureCommunicationPublicDownload(
        service: fixture.services().downloads,
      ),
      reveal: (bytes) => codec.reveal(bytes, independent),
    );
    expect(received.single.encode(), artifact.encode());
    expect(await fixture.root.list().toList(), isEmpty);
  }, timeout: const Timeout(Duration(seconds: 60)));
}
