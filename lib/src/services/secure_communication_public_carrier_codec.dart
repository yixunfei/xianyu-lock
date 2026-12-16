import 'dart:typed_data';

import '../features/secure_communication/application/transport_ports.dart';
import '../features/secure_communication/infrastructure/stego/secure_communication_stego_adapter.dart';
import 'crypto_native/crypto_native.dart';
import 'toolbox_steganography_service.dart';

/// Uses the existing PNG locator format and native credential handles. No
/// password or derived locator key is materialized in Dart.
final class SecureCommunicationPublicCarrierCodec {
  final _service = ToolboxSteganographyService();

  SecureCommunicationStegoLocatorCapability prepareWrite(
    CryptoNativeCredentialHandle credential,
  ) => SecureCommunicationStegoLocatorCapability.fromPreparedLocator(
    locator: _service.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: credential,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
    ),
  );

  Future<OpaqueDeliveryCapsule> reveal(
    Uint8List carrier,
    CryptoNativeCredentialHandle credential,
  ) => SecureCommunicationStegoAdapter().revealWithCredential(
    carrier,
    credential,
  );
}
