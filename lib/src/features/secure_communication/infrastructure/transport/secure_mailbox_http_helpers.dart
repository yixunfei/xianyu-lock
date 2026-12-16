import 'package:http/http.dart' as http;

import 'secure_mailbox_models.dart';

int? parseSecureMailboxContentLength(String value) {
  if (value.isEmpty ||
      value.length > SecureMailboxLimits.maxHeaderCharacters ||
      !RegExp(r'^[0-9]+$').hasMatch(value)) {
    return null;
  }
  return int.tryParse(value);
}

void validateSecureMailboxTimeout(Duration timeout) {
  if (timeout <= Duration.zero ||
      timeout > SecureMailboxLimits.maximumOperationTimeout) {
    throw ArgumentError.value(timeout, 'timeout');
  }
}

void validateSecureMailboxIdleTimeout(
  Duration idleTimeout,
  Duration totalTimeout,
) {
  if (idleTimeout <= Duration.zero || idleTimeout > totalTimeout) {
    throw ArgumentError.value(idleTimeout, 'idleTimeout');
  }
}

Duration boundedSecureMailboxIdleTimeout(Duration timeout) {
  validateSecureMailboxTimeout(timeout);
  return timeout < SecureMailboxLimits.defaultIdleTimeout
      ? timeout
      : SecureMailboxLimits.defaultIdleTimeout;
}

void validateSecureMailboxEncoding(http.StreamedResponse response) {
  final encoding = response.headers['content-encoding']?.trim().toLowerCase();
  if (encoding != null && encoding.isNotEmpty && encoding != 'identity') {
    throw const SecureMailboxException(SecureMailboxFailureCode.compressed);
  }
}

void validateSecureMailboxObjectContentType(http.StreamedResponse response) {
  final raw = response.headers['content-type'];
  final separator = raw?.indexOf(';') ?? -1;
  final contentType = raw == null
      ? null
      : (separator < 0 ? raw : raw.substring(0, separator))
            .trim()
            .toLowerCase();
  if (contentType != 'application/octet-stream') {
    throw const SecureMailboxException(
      SecureMailboxFailureCode.invalidResponse,
    );
  }
}
