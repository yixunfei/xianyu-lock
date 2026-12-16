import 'dart:convert';
import 'dart:typed_data';

import '../domain/secure_communication_limits.dart';
import 'identity_use_cases.dart';

/// Public facts returned by the device-bound durable identity ABI.
///
/// The native handle owns all signing and vault material. This value contains
/// only bounded public metadata needed to bind a session or display recovery
/// state; it is never accepted as a replacement for the opaque handle.
final class SecureCommunicationDurableIdentityFacts {
  factory SecureCommunicationDurableIdentityFacts.fromNative({
    required int recoveryGeneration,
    required int certificateSerial,
    required Uint8List rootPublicKey,
    required Uint8List mlsLeafSignaturePublicKey,
    required Uint8List certificateHash,
  }) {
    SecureCommunicationLimits.requireUint64(
      recoveryGeneration,
      'recoveryGeneration',
    );
    SecureCommunicationLimits.requireUint64(
      certificateSerial,
      'certificateSerial',
    );
    if (recoveryGeneration == 0 || certificateSerial == 0) {
      throw ArgumentError('Durable identity counters must be non-zero.');
    }
    _requireFixedNonzero(rootPublicKey, 'rootPublicKey');
    _requireFixedNonzero(
      mlsLeafSignaturePublicKey,
      'mlsLeafSignaturePublicKey',
    );
    _requireFixedNonzero(certificateHash, 'certificateHash');
    return SecureCommunicationDurableIdentityFacts._(
      recoveryGeneration: recoveryGeneration,
      certificateSerial: certificateSerial,
      rootPublicKey: rootPublicKey,
      mlsLeafSignaturePublicKey: mlsLeafSignaturePublicKey,
      certificateHash: certificateHash,
    );
  }

  SecureCommunicationDurableIdentityFacts._({
    required this.recoveryGeneration,
    required this.certificateSerial,
    required Uint8List rootPublicKey,
    required Uint8List mlsLeafSignaturePublicKey,
    required Uint8List certificateHash,
  }) : _rootPublicKey = Uint8List.fromList(rootPublicKey),
       _mlsLeafSignaturePublicKey = Uint8List.fromList(
         mlsLeafSignaturePublicKey,
       ),
       _certificateHash = Uint8List.fromList(certificateHash);

  final int recoveryGeneration;
  final int certificateSerial;
  final Uint8List _rootPublicKey;
  final Uint8List _mlsLeafSignaturePublicKey;
  final Uint8List _certificateHash;

  Uint8List get rootPublicKey => Uint8List.fromList(_rootPublicKey);

  Uint8List get mlsLeafSignaturePublicKey =>
      Uint8List.fromList(_mlsLeafSignaturePublicKey);

  Uint8List get certificateHash => Uint8List.fromList(_certificateHash);
}

/// Opaque process handle for one opened device-bound identity.
///
/// Calling [dispose] performs the durable ABI close. The integer handle is
/// available only to native adapters and is never a portable identity id.
abstract interface class SecureCommunicationDurableIdentityHandle
    implements NativeCommunicationIdentityHandle {
  SecureCommunicationDurableIdentityFacts get facts;
}

abstract interface class SecureCommunicationDurableIdentityGateway {
  bool get durableIdentitySupported;

  SecureCommunicationDurableIdentityHandle createDurableIdentity({
    required String directoryPath,
    required int notBeforeSlot,
    required int notAfterSlot,
  });

  SecureCommunicationDurableIdentityHandle recoverDurableIdentity({
    required String directoryPath,
  });

  SecureCommunicationDurableIdentityFacts inspectDurableIdentity({
    required SecureCommunicationDurableIdentityHandle identity,
  });

  SecureCommunicationDurableIdentityFacts rotateDurableIdentity({
    required SecureCommunicationDurableIdentityHandle identity,
    required int notBeforeSlot,
    required int notAfterSlot,
  });
}

final class SecureCommunicationDurableIdentityUseCases {
  const SecureCommunicationDurableIdentityUseCases(this.gateway);

  final SecureCommunicationDurableIdentityGateway gateway;

  SecureCommunicationDurableIdentityHandle create({
    required String directoryPath,
    required int notBeforeSlot,
    required int notAfterSlot,
  }) {
    _requireSupported();
    final path = _validateDirectoryPath(directoryPath);
    _validateWindow(notBeforeSlot, notAfterSlot);
    return gateway.createDurableIdentity(
      directoryPath: path,
      notBeforeSlot: notBeforeSlot,
      notAfterSlot: notAfterSlot,
    );
  }

  SecureCommunicationDurableIdentityHandle recover({
    required String directoryPath,
  }) {
    _requireSupported();
    return gateway.recoverDurableIdentity(
      directoryPath: _validateDirectoryPath(directoryPath),
    );
  }

  SecureCommunicationDurableIdentityFacts inspect({
    required SecureCommunicationDurableIdentityHandle identity,
  }) {
    _requireSupported();
    return gateway.inspectDurableIdentity(identity: identity);
  }

  SecureCommunicationDurableIdentityFacts rotate({
    required SecureCommunicationDurableIdentityHandle identity,
    required int notBeforeSlot,
    required int notAfterSlot,
  }) {
    _requireSupported();
    _validateWindow(notBeforeSlot, notAfterSlot);
    return gateway.rotateDurableIdentity(
      identity: identity,
      notBeforeSlot: notBeforeSlot,
      notAfterSlot: notAfterSlot,
    );
  }

  void _requireSupported() {
    if (!gateway.durableIdentitySupported) {
      throw StateError('Secure communication durable identity is unavailable.');
    }
  }

  static void _validateWindow(int notBeforeSlot, int notAfterSlot) {
    SecureCommunicationLimits.requireUint64(notBeforeSlot, 'notBeforeSlot');
    SecureCommunicationLimits.requireUint64(notAfterSlot, 'notAfterSlot');
    if (notAfterSlot <= notBeforeSlot) {
      throw ArgumentError('Identity validity window is invalid.');
    }
  }

  static String _validateDirectoryPath(String value) {
    final encodedLength = _utf8Length(value);
    if (value.isEmpty ||
        value.contains('\u0000') ||
        encodedLength > 4096 ||
        !_isAbsolutePath(value) ||
        _hasControlCharacter(value)) {
      throw ArgumentError.value(value, 'directoryPath');
    }
    return value;
  }

  static int _utf8Length(String value) {
    try {
      return utf8.encode(value).length;
    } on FormatException {
      throw ArgumentError.value(value, 'directoryPath');
    }
  }

  static bool _isAbsolutePath(String value) {
    final isWindowsAbsolute =
        value.length >= 3 &&
        value.codeUnitAt(1) == 0x3a &&
        (value.codeUnitAt(2) == 0x5c || value.codeUnitAt(2) == 0x2f);
    return isWindowsAbsolute || value.startsWith('/') || value.startsWith('\\');
  }

  static bool _hasControlCharacter(String value) {
    for (var index = 0; index < value.length; index += 1) {
      final codeUnit = value.codeUnitAt(index);
      if (codeUnit <= 0x1f || (codeUnit >= 0x7f && codeUnit <= 0x9f)) {
        return true;
      }
    }
    return false;
  }
}

void _requireFixedNonzero(Uint8List value, String name) {
  if (value.length != 32 || value.every((byte) => byte == 0)) {
    throw ArgumentError.value(value.length, name);
  }
}
