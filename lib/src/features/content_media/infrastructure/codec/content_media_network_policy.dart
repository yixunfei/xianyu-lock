import 'dart:io';
import 'dart:typed_data';

import 'content_media_codec_contracts.dart';
import 'content_media_codec_policy.dart';
import 'content_media_codec_utilities.dart';

Uri contentMediaNormalizeNetworkImageUri(String input) {
  final trimmed = input.trim();
  if (trimmed.isEmpty) {
    throw const ToolboxContentMediaException('Network image URL is empty.');
  }
  final uri = Uri.tryParse(trimmed);
  if (uri == null || !uri.hasScheme || uri.host.trim().isEmpty) {
    throw const ToolboxContentMediaException('Network image URL is invalid.');
  }
  if (uri.scheme.toLowerCase() != 'https') {
    throw const ToolboxContentMediaException(
      'Only HTTPS image URLs are supported.',
    );
  }
  if (contentMediaIsBlockedNetworkImageHost(uri.host)) {
    throw const ToolboxContentMediaException(
      'Network image host is local or private.',
    );
  }
  return uri;
}

bool contentMediaIsBlockedNetworkImageHost(String host) {
  var normalized = host.trim().toLowerCase();
  if (normalized.startsWith('[') && normalized.endsWith(']')) {
    normalized = normalized.substring(1, normalized.length - 1);
  }
  if (normalized.isEmpty ||
      normalized == 'localhost' ||
      normalized.endsWith('.localhost')) {
    return true;
  }
  final parsed = InternetAddress.tryParse(normalized);
  if (parsed != null) {
    return !contentMediaIsGloballyRoutableNetworkImageAddress(parsed);
  }
  return contentMediaLooksLikeNumericHost(normalized);
}

bool contentMediaIsGloballyRoutableNetworkImageAddress(
  InternetAddress address,
) {
  final raw = address.rawAddress;
  if (raw.length == 4) {
    return contentMediaIsGloballyRoutableIpv4(raw[0], raw[1], raw[2], raw[3]);
  }
  if (raw.length != 16 || (raw[0] & 0xe0) != 0x20) {
    return false;
  }
  if (raw[0] == 0x20 && raw[1] == 0x01 && raw[2] <= 0x01) {
    return false;
  }
  if (raw[0] == 0x20 && raw[1] == 0x01 && raw[2] == 0x0d && raw[3] == 0xb8) {
    return false;
  }
  if (raw[0] == 0x3f && raw[1] == 0xff && (raw[2] & 0xf0) == 0x00) {
    return false;
  }
  if (raw[0] == 0x20 && raw[1] == 0x02) {
    return false;
  }
  return true;
}

bool contentMediaIsGloballyRoutableIpv4(int a, int b, int c, int d) {
  if (a == 0 ||
      a == 10 ||
      a == 127 ||
      (a == 100 && b >= 64 && b <= 127) ||
      (a == 168 && b == 63 && c == 129 && d == 16) ||
      (a == 169 && b == 254) ||
      (a == 172 && b >= 16 && b <= 31) ||
      (a == 192 && b == 0 && c == 0) ||
      (a == 192 && b == 0 && c == 2) ||
      (a == 192 && b == 31 && c == 196) ||
      (a == 192 && b == 52 && c == 193) ||
      (a == 192 && b == 88 && c == 99) ||
      (a == 192 && b == 168) ||
      (a == 192 && b == 175 && c == 48) ||
      (a == 198 && (b == 18 || b == 19)) ||
      (a == 198 && b == 51 && c == 100) ||
      (a == 203 && b == 0 && c == 113) ||
      a >= 224) {
    return false;
  }
  return true;
}

bool contentMediaLooksLikeNumericHost(String host) {
  final numericLabel = RegExp(r'^(0x[0-9a-f]+|\d+)$');
  if (numericLabel.hasMatch(host)) {
    return true;
  }
  final parts = host.split('.');
  return parts.length >= 2 &&
      parts.every((part) => part.isNotEmpty && numericLabel.hasMatch(part));
}

bool contentMediaAllowsNetworkImageContentType(String? mimeType) {
  final normalized = mimeType?.toLowerCase().split(';').first.trim() ?? '';
  if (normalized.isEmpty) {
    return false;
  }
  return normalized == 'image/png' ||
      normalized == 'image/x-png' ||
      normalized == 'application/octet-stream' ||
      normalized == 'binary/octet-stream';
}

Future<List<InternetAddress>> contentMediaResolveNetworkImageAddresses(
  String host, {
  ToolboxNetworkImageHostLookup? lookup,
  Duration timeout = const Duration(seconds: 6),
}) async {
  if (contentMediaIsBlockedNetworkImageHost(host)) {
    throw const ToolboxContentMediaException(
      'Network image host is local or private.',
    );
  }
  final resolver = lookup ?? ((String value) => InternetAddress.lookup(value));
  final List<InternetAddress> addresses;
  try {
    addresses = await resolver(host).timeout(timeout);
  } on ToolboxContentMediaException {
    rethrow;
  } catch (_) {
    throw const ToolboxContentMediaException(
      'Network image host is local or private.',
    );
  }
  contentMediaValidateNetworkImageAddresses(
    addresses.map((address) => address.address),
  );
  return List<InternetAddress>.unmodifiable(addresses);
}

bool contentMediaNetworkImageAddressMatches(
  InternetAddress address,
  Iterable<InternetAddress> allowedAddresses,
) {
  if (!contentMediaIsGloballyRoutableNetworkImageAddress(address)) {
    return false;
  }
  final actual = address.rawAddress;
  return allowedAddresses.any((allowedAddress) {
    return contentMediaIsGloballyRoutableNetworkImageAddress(allowedAddress) &&
        contentMediaBytesEqual(actual, allowedAddress.rawAddress);
  });
}

void contentMediaValidateNetworkImageAddresses(Iterable<String> addresses) {
  final checkedAddresses = addresses.toList(growable: false);
  final invalid =
      checkedAddresses.isEmpty ||
      checkedAddresses.length > contentMediaNetworkImageMaxResolvedAddresses ||
      checkedAddresses.any((value) {
        final parsed = InternetAddress.tryParse(value.trim());
        return parsed == null ||
            !contentMediaIsGloballyRoutableNetworkImageAddress(parsed);
      });
  if (invalid) {
    throw const ToolboxContentMediaException(
      'Network image host is local or private.',
    );
  }
}

String contentMediaNetworkImageFileName(Uri uri) {
  final rawName = uri.pathSegments.isEmpty ? '' : uri.pathSegments.last.trim();
  final safeName = contentMediaSafeFileName(
    rawName,
    fallback: 'network_encrypted_media.png',
  );
  return safeName.toLowerCase().endsWith('.png') ? safeName : '$safeName.png';
}

bool contentMediaHasPngResponseSignature(Uint8List bytes) {
  return contentMediaHasPngSignature(bytes);
}
