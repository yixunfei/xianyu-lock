import 'dart:typed_data';

import '../../domain/secure_communication_limits.dart';

abstract final class SecureMailboxLimits {
  static const int routeTagBytes = 16;
  static const int maxEndpointCharacters = 512;
  static const int maxPinnedTrustAnchors = 4;
  static const int maxTrustAnchorPemBytes = 16 * 1024;
  static const int maxResponseBytes = SecureCommunicationLimits.maxCapsuleBytes;
  static const int maxStatusBodyBytes = 4096;
  static const int maxHeaderCharacters = 256;
  static const Duration defaultIdleTimeout = Duration(seconds: 15);
  static const Duration maximumOperationTimeout = Duration(minutes: 30);
}

final class BlindMailboxCapability {
  BlindMailboxCapability({
    required Uri endpoint,
    required Uint8List routeTag,
    required this.bucketBytes,
  }) : endpoint = _validateEndpoint(endpoint),
       _routeTag = Uint8List.fromList(routeTag) {
    if (_routeTag.length != SecureMailboxLimits.routeTagBytes ||
        _routeTag.every((byte) => byte == 0) ||
        bucketBytes <= 0 ||
        bucketBytes > SecureMailboxLimits.maxResponseBytes) {
      throw ArgumentError('Blind mailbox capability is invalid.');
    }
  }

  final Uri endpoint;
  final Uint8List _routeTag;
  final int bucketBytes;

  int get maxObjectBytes => bucketBytes;

  Uint8List get routeTag => Uint8List.fromList(_routeTag);

  Uri objectUri() {
    final encoded = _base64Url(_routeTag);
    final base = endpoint.path.endsWith('/')
        ? endpoint.path.substring(0, endpoint.path.length - 1)
        : endpoint.path;
    return endpoint.replace(path: '$base/$encoded');
  }

  Uri statusUri() {
    final segments = List<String>.of(endpoint.pathSegments);
    segments[segments.length - 1] = 'status';
    return endpoint.replace(pathSegments: segments);
  }

  @override
  String toString() => 'BlindMailboxCapability(<configured endpoint>)';

  static Uri _validateEndpoint(Uri value) {
    final rendered = value.toString();
    if (rendered.length > SecureMailboxLimits.maxEndpointCharacters ||
        value.scheme.toLowerCase() != 'https' ||
        value.host.isEmpty ||
        value.userInfo.isNotEmpty ||
        value.hasPort ||
        value.query.isNotEmpty ||
        value.fragment.isNotEmpty ||
        value.path.isEmpty ||
        value.pathSegments.any(
          (segment) => segment.isEmpty || segment == '..',
        ) ||
        value.pathSegments.length < 2 ||
        value.pathSegments[value.pathSegments.length - 1] != 'objects' ||
        value.pathSegments[value.pathSegments.length - 2] != 'v1') {
      throw ArgumentError.value(value, 'endpoint');
    }
    return value;
  }

  static String _base64Url(List<int> bytes) =>
      Uri.encodeComponent(_rawBase64Url(bytes));

  static String _rawBase64Url(List<int> bytes) {
    const alphabet =
        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    final output = StringBuffer();
    var accumulator = 0;
    var bits = 0;
    for (final byte in bytes) {
      accumulator = (accumulator << 8) | byte;
      bits += 8;
      while (bits >= 6) {
        bits -= 6;
        output.write(alphabet[(accumulator >> bits) & 0x3f]);
      }
    }
    if (bits > 0) {
      output.write(alphabet[(accumulator << (6 - bits)) & 0x3f]);
    }
    return output.toString();
  }
}

enum SecureMailboxFailureCode {
  unavailable,
  invalidCapability,
  invalidResponse,
  rejected,
  notFound,
  oversized,
  compressed,
  timeout,
  cancelled,
  transport,
  // The pinned trust anchors did not accept the presented certificate chain.
  // Distinct from [transport] so pin rotation drills can tell "certificate
  // rejected" apart from "network failed".
  certificateRejected,
}

final class SecureMailboxException implements Exception {
  const SecureMailboxException(
    this.code, {
    this.statusCode,
    this.message = 'Secure mailbox operation failed.',
  });

  final SecureMailboxFailureCode code;
  final int? statusCode;
  final String message;

  @override
  String toString() => message;
}
