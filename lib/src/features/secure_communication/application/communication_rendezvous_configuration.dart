import 'dart:convert';
import 'dart:typed_data';

/// Explicit pinned configuration for the self-hosted rendezvous service.
///
/// This value contains only the service endpoint and its public trust anchor;
/// room tokens and signed offers remain owned by the rendezvous controller.
final class CommunicationRendezvousConfiguration {
  CommunicationRendezvousConfiguration({
    required this.endpoint,
    required Uint8List certificatePem,
  }) : _certificatePem = Uint8List.fromList(certificatePem) {
    _validateEndpoint(endpoint);
    _validateCertificate(_certificatePem);
  }

  factory CommunicationRendezvousConfiguration.parse({
    required String endpoint,
    required String certificatePem,
  }) {
    try {
      final endpointText = endpoint.trim();
      if (RegExp(
        r'^https://[^/?#]+:\d+(?:/|$)',
        caseSensitive: false,
      ).hasMatch(endpointText)) {
        throw const FormatException(
          'Explicit rendezvous ports are not allowed.',
        );
      }
      final pem = _normalizeCertificate(certificatePem);
      return CommunicationRendezvousConfiguration(
        endpoint: Uri.parse(endpointText),
        certificatePem: Uint8List.fromList(utf8.encode(pem)),
      );
    } on FormatException {
      rethrow;
    } on Object {
      throw const FormatException('Invalid rendezvous configuration.');
    }
  }

  static const maxCertificatePemBytes = 16384;
  final Uri endpoint;
  final Uint8List _certificatePem;

  Uint8List get certificatePem => Uint8List.fromList(_certificatePem);

  static void _validateEndpoint(Uri value) {
    if (value.scheme.toLowerCase() != 'https' ||
        value.host.isEmpty ||
        value.userInfo.isNotEmpty ||
        hasExplicitPort(value) ||
        value.query.isNotEmpty ||
        value.fragment.isNotEmpty ||
        value.pathSegments.any(
          (segment) => segment.isEmpty || segment == '..',
        ) ||
        value.pathSegments.isEmpty ||
        value.pathSegments.last != 'v1') {
      throw const FormatException('Invalid rendezvous endpoint.');
    }
  }

  static String _normalizeCertificate(String value) {
    final pem = '${value.trim().replaceAll('\r\n', '\n')}\n';
    if (!pem.startsWith('-----BEGIN CERTIFICATE-----\n') ||
        !pem.endsWith('-----END CERTIFICATE-----\n') ||
        pem.indexOf('-----BEGIN CERTIFICATE-----', 1) >= 0) {
      throw const FormatException('Invalid rendezvous certificate.');
    }
    return pem;
  }

  static bool hasExplicitPort(Uri value) {
    final authority = value.authority;
    if (authority.startsWith('[')) {
      final closing = authority.indexOf(']');
      return closing >= 0 && authority.length > closing + 1;
    }
    return authority.contains(':');
  }

  static void _validateCertificate(Uint8List value) {
    if (value.isEmpty || value.length > maxCertificatePemBytes) {
      throw const FormatException('Invalid rendezvous certificate size.');
    }
    _normalizeCertificate(utf8.decode(value));
  }
}
