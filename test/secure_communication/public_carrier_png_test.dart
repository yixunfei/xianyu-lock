import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/stego/secure_communication_stego_adapter.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_public_carrier_transport.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';

import '../support/native_credential_test_support.dart';
import '../toolbox_steganography_service/support.dart';
import 'public_carrier_test_support.dart';
import 'public_carrier_tls_support.dart';

void main() {
  test('real PNG carrier publishes over TLS and reveals with independent receive locator', () async {
    final fixture = await PublicCarrierTlsFixture.start();
    addTearDown(fixture.close);
    final service = ToolboxSteganographyService();
    final credential = createNativeTestCredential(
      'public-carrier-png-roundtrip',
    );
    addTearDown(credential.dispose);
    final writeLocator = service.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: credential,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
    );
    final capability =
        SecureCommunicationStegoLocatorCapability.fromPreparedLocator(
          locator: writeLocator,
        );
    addTearDown(capability.dispose);
    final capsule = OpaqueDeliveryCapsule(
      Uint8List.fromList(List.generate(180, (i) => i ^ 0x5a)),
    );
    final source = steganographyTestMakePngCarrier(width: 128, height: 128);
    final stego = SecureCommunicationStegoAdapter(
      steganographyService: service,
      capacityModeConfirmed: true,
      allowCarrierOverwrite: true,
      operationTimeout: const Duration(seconds: 10),
    );
    final adapter = SecurePublicCarrierTransportAdapter.forTesting(
      carrierPort: stego,
      locatorHandle: capability.handle,
      carrierSource: source,
      openSession: fixture.services().openSession,
    );
    addTearDown(adapter.close);
    final receipt = await adapter.sendExact(
      capsule: capsule,
      selection: publicSelection,
      totalTimeout: const Duration(seconds: 20),
      idleTimeout: const Duration(seconds: 15),
    );
    expect(receipt.capsuleDigest, capsule.sha256Digest);
    final published = fixture.objects.values.single;
    expect(published, isNot(orderedEquals(source)));
    expect(adapter.publicationFor(receipt.operationId), isNotNull);
    expect(await fixture.root.list().toList(), isEmpty);

    final plan = service.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: published,
    );
    addTearDown(plan.wipe);
    final readLocator = service.deriveRevealLocator(
      plan: plan,
      credential: credential,
      hiddenLayer: false,
    );
    final readCapability =
        SecureCommunicationStegoLocatorCapability.fromPreparedLocator(
          locator: readLocator,
        );
    addTearDown(readCapability.dispose);
    final revealed = await stego.reveal(
      carrierSource: published,
      locatorHandle: readCapability.handle,
      maximumAttempts: 1,
      timeout: const Duration(seconds: 10),
    );
    expect(revealed.bytes, capsule.bytes);
  }, timeout: const Timeout(Duration(seconds: 45)));
}
