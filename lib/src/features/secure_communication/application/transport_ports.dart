import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:crypto/crypto.dart' as crypto;

import '../domain/communication_artifact.dart';
import '../domain/secure_communication_limits.dart';
import '../domain/transport_capability_models.dart';

final class OpaqueDeliveryCapsule {
  factory OpaqueDeliveryCapsule(Uint8List bytes) {
    if (bytes.isEmpty ||
        bytes.length > SecureCommunicationLimits.maxCapsuleBytes) {
      throw ArgumentError.value(bytes.length, 'bytes.length');
    }
    return OpaqueDeliveryCapsule._(Uint8List.fromList(bytes));
  }

  /// Encodes an artifact once and clears the intermediate buffer. Callers that
  /// need the capsule twice (durable barrier plus dispatch) reuse this value
  /// instead of re-encoding, so both sides bind the same exact bytes.
  factory OpaqueDeliveryCapsule.ofEncodedArtifact(
    SecureCommunicationArtifact artifact,
  ) {
    final encoded = artifact.encode();
    try {
      return OpaqueDeliveryCapsule(encoded);
    } finally {
      wipeSensitiveListBestEffort(encoded);
    }
  }

  OpaqueDeliveryCapsule._(this._bytes);

  final Uint8List _bytes;

  int get byteLength => _bytes.length;

  /// Caller-owned bytes may be cleared after the transport consumes them.
  Uint8List get bytes => Uint8List.fromList(_bytes);

  /// Digest of the exact immutable bytes handed to a transport.  It is used
  /// solely to bind an adapter receipt; the capsule remains opaque to Dart.
  late final Uint8List _digest = Uint8List.fromList(
    crypto.sha256.convert(_bytes).bytes,
  ).asUnmodifiableView();
  Uint8List get sha256Digest => Uint8List.fromList(_digest);
}

final class TransportDispatchReceipt {
  factory TransportDispatchReceipt({
    required String operationId,
    required SecureTransportKind transport,
    required bool accepted,
    required Uint8List capsuleDigest,
    required int capsuleLength,
    SecureTransportReceiptStatus status =
        SecureTransportReceiptStatus.transportAccepted,
  }) {
    // Validate the untrusted lengths before copying any caller-owned bytes.
    if (!SecureCommunicationLimits.isSafeOperationId(operationId) ||
        capsuleDigest.length != 32 ||
        capsuleLength <= 0 ||
        capsuleLength > SecureCommunicationLimits.maxCapsuleBytes) {
      throw ArgumentError('Transport receipt binding is invalid.');
    }
    return TransportDispatchReceipt._(
      operationId: operationId,
      transport: transport,
      accepted: accepted,
      status: status,
      capsuleDigest: Uint8List.fromList(capsuleDigest),
      capsuleLength: capsuleLength,
    );
  }

  const TransportDispatchReceipt._({
    required this.operationId,
    required this.transport,
    required this.accepted,
    required this.status,
    required this._capsuleDigest,
    required this.capsuleLength,
  });

  final String operationId;
  final SecureTransportKind transport;
  final bool accepted;
  final SecureTransportReceiptStatus status;
  final Uint8List _capsuleDigest;
  final int capsuleLength;

  Uint8List get capsuleDigest => Uint8List.fromList(_capsuleDigest);
}

abstract interface class SecureTransportPort {
  Future<List<SecureTransportCapability>> capabilities();

  /// Sends exactly the supplied capsule bytes. Implementations must never
  /// regenerate or mutate them during retry.
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  });

  Future<void> cancel(String operationId);

  Stream<SecureTransportProgress> watchProgress(String operationId);
}

abstract interface class BlindMailboxPort {
  Future<void> putExact({
    required Object mailboxCapability,
    required OpaqueDeliveryCapsule capsule,
    required Duration timeout,
  });

  Future<OpaqueDeliveryCapsule?> take({
    required Object mailboxCapability,
    required int maximumBytes,
    required Duration timeout,
  });
}

/// A local object-size mismatch, before reserving a transport operation.
final class SecureTransportLengthMismatch implements Exception {
  const SecureTransportLengthMismatch(this.kind);

  final SecureTransportKind kind;
}

final class SecureTransportCancelledException implements Exception {
  const SecureTransportCancelledException();
}

/// The local abort could not be confirmed. Reopen/recover the endpoint before
/// any explicit exact-byte retry; remote delivery may already have occurred.
final class SecureTransportIndeterminateException implements Exception {
  const SecureTransportIndeterminateException();
}
