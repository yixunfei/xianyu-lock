import 'dart:convert';

import '../domain/public_space_error_details.dart';
import '../domain/public_space_models.dart';

final class ToolboxPublicShareResponseParser {
  const ToolboxPublicShareResponseParser._();

  static Map<String, Object?> jsonMap(String body, String providerName) {
    final Object? decoded;
    try {
      decoded = jsonDecode(body);
    } on FormatException {
      throw ToolboxPublicShareException(
        '$providerName returned malformed JSON metadata.',
        kind: ToolboxPublicShareFailureKind.invalidResponse,
        technicalDetails: ToolboxPublicSpaceErrorDetails.sanitize(
          'responseBody=$body',
        ),
      );
    }
    if (decoded is! Map) {
      throw ToolboxPublicShareException(
        '$providerName returned a non-object response.',
        kind: ToolboxPublicShareFailureKind.invalidResponse,
        technicalDetails: ToolboxPublicSpaceErrorDetails.sanitize(
          'responseBody=$body',
        ),
      );
    }
    return decoded.map<String, Object?>(
      (key, value) => MapEntry(key.toString(), value),
    );
  }

  static Map<String, Object?>? mapValue(Object? value) {
    if (value is! Map) {
      return null;
    }
    return value.map<String, Object?>(
      (key, value) => MapEntry(key.toString(), value),
    );
  }

  static Uri publicUrl(
    Object? rawValue, {
    required String providerName,
    required Iterable<String> allowedHosts,
  }) {
    final raw = rawValue?.toString().trim() ?? '';
    final uri = Uri.tryParse(raw);
    if (uri == null || uri.scheme != 'https' || uri.host.isEmpty) {
      throw ToolboxPublicShareException(
        '$providerName returned an invalid HTTPS URL.',
        kind: ToolboxPublicShareFailureKind.invalidResponse,
      );
    }
    final host = uri.host.toLowerCase();
    final allowed = allowedHosts.any(
      (candidate) => host == candidate || host.endsWith('.$candidate'),
    );
    if (!allowed ||
        uri.userInfo.isNotEmpty ||
        uri.fragment.isNotEmpty ||
        uri.hasPort ||
        uri.path.isEmpty ||
        uri.path == '/' ||
        uri.pathSegments.any((segment) => segment == '..')) {
      throw ToolboxPublicShareException(
        '$providerName returned a URL outside its public host.',
        kind: ToolboxPublicShareFailureKind.invalidResponse,
      );
    }
    return uri;
  }

  static int? integer(Object? value) {
    if (value is int) {
      return value;
    }
    if (value is num) {
      if (!value.isFinite || value != value.truncateToDouble()) {
        return null;
      }
      return value.toInt();
    }
    if (value is String) {
      return int.tryParse(value.trim());
    }
    return null;
  }

  static bool positiveSuccess(Object? value) {
    return value == true ||
        value?.toString().trim().toLowerCase() == 'true' ||
        value?.toString().trim().toLowerCase() == 'success' ||
        value?.toString().trim().toLowerCase() == 'ok';
  }

  static String firstNonEmpty(
    Iterable<Object?> values, {
    String fallback = '',
  }) {
    for (final value in values) {
      final normalized = value?.toString().trim() ?? '';
      if (normalized.isNotEmpty) {
        return normalized;
      }
    }
    return fallback;
  }
}
