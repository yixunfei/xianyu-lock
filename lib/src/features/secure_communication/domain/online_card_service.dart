import 'dart:convert';
import 'dart:typed_data';

/// Signed service location. It authorizes contact only after explicit choice.
final class OnlineCardService {
  OnlineCardService({required String endpoint, required String certificate})
    : endpoint = Uri.parse(endpoint),
      certificate = '${certificate.trim().replaceAll('\r\n', '\n')}\n' {
    final uri = this.endpoint;
    if (uri.scheme != 'https' ||
        (uri.hasPort && (uri.port < 1 || uri.port > 65535)) ||
        uri.userInfo.isNotEmpty ||
        uri.hasQuery ||
        uri.hasFragment ||
        uri.path != '/public-card/v1' ||
        uri.toString() != endpoint ||
        uri.host.isEmpty ||
        uri.host.length > 253 ||
        !RegExp(r'^[a-zA-Z0-9.-]+$').hasMatch(uri.host) ||
        uri.host
            .split('.')
            .any(
              (s) =>
                  s.isEmpty ||
                  s.length > 63 ||
                  s.startsWith('-') ||
                  s.endsWith('-'),
            ) ||
        this.certificate.length > 16384 ||
        !this.certificate.startsWith('-----BEGIN CERTIFICATE-----\n') ||
        !this.certificate.endsWith('-----END CERTIFICATE-----\n') ||
        this.certificate.indexOf('-----BEGIN CERTIFICATE-----', 1) >= 0) {
      throw const FormatException('Invalid signed card service.');
    }
  }

  factory OnlineCardService.fromJson(Map<String, dynamic> value) =>
      OnlineCardService(
        endpoint: value['endpoint'] as String,
        certificate: value['certificate'] as String,
      );

  final Uri endpoint;
  final String certificate;
  Uint8List get certificatePem => Uint8List.fromList(utf8.encode(certificate));
  Map<String, String> toJson() => {
    'endpoint': endpoint.toString(),
    'certificate': certificate,
  };
  @override
  String toString() => 'OnlineCardService(<signed>)';
}
