import 'dart:convert';
import 'dart:typed_data';

/// Public location and exact carrier fingerprint, never a locator credential.
///
/// [verified] distinguishes the two admissible meanings of a stored location:
/// the carrier at that URL was downloaded, fingerprinted and reveal-verified,
/// or the upload reported success while read-back failed. An unverified
/// reference is a recovery hint for the operator, never evidence that a peer
/// can read the envelope.
final class SecurePublicCarrierReference {
  SecurePublicCarrierReference({
    required this.uri,
    required Uint8List fingerprint,
    this.verified = true,
  }) : fingerprint = Uint8List.fromList(fingerprint).asUnmodifiableView() {
    final text = uri.toString();
    if (uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.fragment.isNotEmpty ||
        text.length > 4096 ||
        text.codeUnits.any((c) => c < 0x21 || c > 0x7e) ||
        fingerprint.length != 32 ||
        fingerprint.every((byte) => byte == 0)) {
      throw const FormatException('Invalid public carrier reference.');
    }
  }

  final Uri uri;
  final Uint8List fingerprint;
  final bool verified;

  SecurePublicCarrierReference asUnverified() => SecurePublicCarrierReference(
    uri: uri,
    fingerprint: fingerprint,
    verified: false,
  );

  Map<String, Object> toJson() => {
    'uri': uri.toString(),
    'fingerprint': base64Url.encode(fingerprint),
    'verified': verified,
  };

  static SecurePublicCarrierReference fromJson(Object? value) {
    if (value is! Map ||
        value.length != 3 ||
        value['verified'] is! bool ||
        value['uri'] is! String ||
        value['fingerprint'] is! String) {
      throw const FormatException('Invalid public carrier reference.');
    }
    final encoded = value['fingerprint'] as String;
    if (encoded.length != 44) {
      throw const FormatException('Invalid carrier fingerprint.');
    }
    final fingerprint = base64Url.decode(encoded);
    if (base64Url.encode(fingerprint) != encoded) {
      throw const FormatException('Invalid carrier fingerprint.');
    }
    return SecurePublicCarrierReference(
      uri: Uri.parse(value['uri'] as String),
      fingerprint: fingerprint,
      verified: value['verified'] as bool,
    );
  }

  @override
  String toString() =>
      'SecurePublicCarrierReference(<public location, '
      '${verified ? 'verified' : 'unverified'}>)';
}
