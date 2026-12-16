import 'dart:typed_data';

import '../domain/secure_communication_limits.dart';

/// Encrypted identity material intended for a reviewed platform storage
/// adapter. The recovery key is never embedded in this value.
final class IdentityRecoveryArtifact {
  IdentityRecoveryArtifact(Uint8List bytes) : _bytes = _copyBounded(bytes) {
    if (_bytes.isEmpty ||
        _bytes.length > SecureCommunicationLimits.maxIdentityRecoveryBytes) {
      throw ArgumentError.value(_bytes.length, 'bytes');
    }
  }

  final Uint8List _bytes;

  Uint8List get bytes => Uint8List.fromList(_bytes);
}

Uint8List _copyBounded(Uint8List value) {
  if (value.isEmpty ||
      value.length > SecureCommunicationLimits.maxIdentityRecoveryBytes) {
    throw ArgumentError.value(value.length, 'bytes');
  }
  return Uint8List.fromList(value);
}
