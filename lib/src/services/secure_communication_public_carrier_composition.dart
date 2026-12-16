import 'dart:typed_data';

import '../features/public_space/public_space.dart';
import '../features/secure_communication/application/secure_artifact_models.dart';
import '../features/secure_communication/domain/transport_capability_models.dart';
import '../features/secure_communication/infrastructure/stego/secure_communication_stego_adapter.dart';
import '../features/secure_communication/infrastructure/transport/secure_public_carrier_transport.dart';
import 'secure_communication_public_space.dart';

/// Assembles real carrier and provider implementations without elevating their
/// capability evidence. Construction performs no network or identity work.
abstract final class SecureCommunicationPublicCarrierComposition {
  static const publicationCapability = SecureTransportCapability(
    kind: SecureTransportKind.publicCarrier,
    state: SecureCapabilityState.unverified,
    reasonCode: 'public_carrier_evidence_required',
    maxBytes: 0,
  );

  static SecurePublicCarrierTransportAdapter create({
    required ToolboxPublicShareProviderId provider,
    required Uint8List carrierSource,
    required P2pStegoLocatorHandle locatorHandle,
    required String fileName,
    required String mediaType,
    required bool carrierOverwriteConfirmed,
  }) {
    final publicSpace = SecureCommunicationPublicSpace(
      provider: provider,
      fileName: fileName,
      mediaType: mediaType,
    );
    return SecurePublicCarrierTransportAdapter(
      carrierPort: SecureCommunicationStegoAdapter(
        allowCarrierOverwrite: carrierOverwriteConfirmed,
      ),
      locatorHandle: locatorHandle,
      carrierSource: carrierSource,
      openSession: publicSpace.openSession,
    );
  }
}
