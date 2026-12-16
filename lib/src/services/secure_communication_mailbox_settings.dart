import 'dart:convert';
import 'dart:typed_data';

import '../features/secure_communication/infrastructure/transport/secure_mailbox_models.dart';
import '../features/secure_communication/domain/communication_artifact.dart';

/// Explicit configuration for one exact mailbox object, never a contact identity.
final class SecureCommunicationMailboxSettings {
  SecureCommunicationMailboxSettings({
    required this.capability,
    required Uint8List certificatePem,
  }) : _certificate = Uint8List.fromList(certificatePem) {
    if (_certificate.isEmpty ||
        _certificate.length > SecureMailboxLimits.maxTrustAnchorPemBytes ||
        capability.bucketBytes > SecureCommunicationArtifact.maximumFileBytes) {
      throw const FormatException('Invalid mailbox configuration size.');
    }
  }

  factory SecureCommunicationMailboxSettings.parse({
    required String endpoint,
    required String routeTag,
    required String objectBytes,
    required String certificatePem,
  }) {
    try {
      final route = routeTag.trim();
      if (route.length != 22 && route.length != 24) {
        throw const FormatException('Invalid mailbox route.');
      }
      final decoded = base64Url.decode(base64Url.normalize(route));
      final canonical = base64Url.encode(decoded);
      if (route != canonical && route != canonical.replaceAll('=', '')) {
        throw const FormatException('Invalid mailbox route.');
      }
      final pem = '${certificatePem.trim().replaceAll('\r\n', '\n')}\n';
      if (!pem.startsWith('-----BEGIN CERTIFICATE-----\n') ||
          !pem.endsWith('-----END CERTIFICATE-----\n') ||
          pem.indexOf('-----BEGIN CERTIFICATE-----', 1) >= 0) {
        throw const FormatException('Invalid mailbox certificate.');
      }
      return SecureCommunicationMailboxSettings(
        capability: BlindMailboxCapability(
          endpoint: Uri.parse(endpoint.trim()),
          routeTag: decoded,
          bucketBytes: int.parse(objectBytes.trim()),
        ),
        certificatePem: Uint8List.fromList(utf8.encode(pem)),
      );
    } on Object {
      throw const FormatException('Invalid mailbox configuration.');
    }
  }

  final BlindMailboxCapability capability;
  final Uint8List _certificate;
  Uint8List get certificatePem => Uint8List.fromList(_certificate);

  @override
  String toString() => 'SecureCommunicationMailboxSettings(<configured>)';
}
