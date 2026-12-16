// Public named parameters intentionally map to private implementation fields.
// ignore_for_file: prefer_initializing_formals

import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../domain/secure_communication_limits.dart';
import 'secure_artifact_models.dart';
import 'secure_artifact_operation_budget.dart';
import 'transport_ports.dart';
import 'transfer_use_cases.dart';

enum SecureArtifactCompositionFailure {
  invalidRequest,
  carrierWriteUnverified,
  carrierFingerprintUnavailable,
  carrierFingerprintMismatch,
  carrierRevealMismatch,
  publicUploadNotConfirmed,
  publicReadbackUnverified,
  publicReadbackFingerprintMismatch,
  publicRevealMismatch,
  cleanupFailed,
}

/// A composition failure. [publicUri] and [carrierFingerprint] are populated
/// only when a provider-confirmed upload was followed by a read-back or
/// cleanup failure; together they let the caller retain a bounded recovery
/// hint without treating the publication as verified.
final class SecureArtifactCompositionException implements Exception {
  SecureArtifactCompositionException(
    this.failure, {
    this.publicUri,
    Uint8List? carrierFingerprint,
  }) : carrierFingerprint = carrierFingerprint == null
           ? null
           : Uint8List.fromList(carrierFingerprint);

  final SecureArtifactCompositionFailure failure;
  final Uri? publicUri;
  final Uint8List? carrierFingerprint;

  @override
  String toString() => 'Secure artifact composition failed: ${failure.name}.';
}

final class SecureArtifactCompositionReceipt {
  SecureArtifactCompositionReceipt({
    required Uint8List capsuleDigest,
    required this.capsuleLength,
    required this.carrier,
    this.publicUri,
    this.readbackCarrier,
    Uint8List? carrierFingerprint,
    Uint8List? readbackFingerprint,
  }) : _capsuleDigest = Uint8List.fromList(capsuleDigest) {
    if (_capsuleDigest.length != 32 ||
        _capsuleDigest.every((byte) => byte == 0) ||
        capsuleLength <= 0 ||
        capsuleLength > SecureCommunicationLimits.maxCapsuleBytes) {
      throw ArgumentError('Artifact composition receipt is invalid.');
    }
    _carrierFingerprint = _copyOptionalFingerprint(carrierFingerprint);
    _readbackFingerprint = _copyOptionalFingerprint(readbackFingerprint);
  }

  final Uint8List _capsuleDigest;
  final int capsuleLength;

  /// The locally embedded carrier. This remains owned by the caller and is
  /// never invalidated by the optional readback cleanup callback.
  final Object carrier;
  final Uri? publicUri;

  /// A verified download retained for the caller when no cleanup callback was
  /// supplied. It is null when the callback has taken ownership and disposed
  /// the download. The value is never populated on a failed operation.
  final Object? readbackCarrier;

  late final Uint8List? _carrierFingerprint;
  late final Uint8List? _readbackFingerprint;

  /// SHA-256 (or an equivalently reviewed digest) of the exact encoded local
  /// carrier. It is optional for reference adapters and mandatory for the
  /// strict production constructor.
  Uint8List? get carrierFingerprint {
    final fingerprint = _carrierFingerprint;
    return fingerprint == null ? null : Uint8List.fromList(fingerprint);
  }

  /// Fingerprint of the provider download that was actually reveal-verified.
  Uint8List? get readbackFingerprint {
    final fingerprint = _readbackFingerprint;
    return fingerprint == null ? null : Uint8List.fromList(fingerprint);
  }

  Uint8List get capsuleDigest => Uint8List.fromList(_capsuleDigest);
}

/// Computes a bounded fingerprint for an encoded carrier. The secure
/// communication layer does not assume that every carrier is a byte list, so
/// platform/media adapters must supply this operation explicitly. Returning a
/// digest is not a cryptographic authenticity claim by itself; it is evidence
/// that the provider returned the exact bytes that were locally verified.
abstract interface class SecureArtifactCarrierFingerprintPort {
  Future<Uint8List> fingerprint(Object carrier);
}

final class _PublicArtifactVerification {
  const _PublicArtifactVerification({
    required this.uri,
    required this.readbackCarrier,
    required this.readbackFingerprint,
  });

  final Uri uri;
  final Object? readbackCarrier;
  final Uint8List? readbackFingerprint;
}

/// Coordinates existing steganography/public-space ports without coupling
/// those features to the communication protocol implementation.
final class SecureArtifactCompositionService {
  const SecureArtifactCompositionService({
    required CovertCarrierPort carrierPort,
    this.publicBlobPort,
    this.fingerprintPort,
    this.requireCarrierFingerprint = false,
  }) : _carrierPort = carrierPort;

  /// Strict production composition. Public upload/readback and exact carrier
  /// fingerprints are all required before a receipt can be returned.
  factory SecureArtifactCompositionService.production({
    required CovertCarrierPort carrierPort,
    required PublicBlobTransportPort publicBlobPort,
    required SecureArtifactCarrierFingerprintPort fingerprintPort,
  }) => SecureArtifactCompositionService(
    carrierPort: carrierPort,
    publicBlobPort: publicBlobPort,
    fingerprintPort: fingerprintPort,
    requireCarrierFingerprint: true,
  );

  final CovertCarrierPort _carrierPort;
  final PublicBlobTransportPort? publicBlobPort;
  final SecureArtifactCarrierFingerprintPort? fingerprintPort;
  final bool requireCarrierFingerprint;

  Future<SecureArtifactCompositionReceipt> embedAndVerify({
    required OpaqueDeliveryCapsule capsule,
    required P2pStegoLocatorHandle locatorHandle,
    required Object carrierSource,
    int maximumAttempts = 3,
    Duration timeout = const Duration(seconds: 30),
    void Function(Object carrier)? disposeEmbeddedCarrier,
    SecureArtifactOperationBudget? operationBudget,
  }) async {
    _validateRequest(locatorHandle, maximumAttempts, timeout);
    final budget = operationBudget ?? SecureArtifactOperationBudget(timeout);
    budget.check();
    final embedded = await _carrierPort.embed(
      capsule: capsule,
      locatorHandle: locatorHandle,
      carrierSource: carrierSource,
    );
    Uint8List? carrierFingerprint;
    try {
      await _verifyCarrier(
        carrier: embedded,
        locatorHandle: locatorHandle,
        expected: capsule,
        maximumAttempts: maximumAttempts,
        budget: budget,
        mismatch: SecureArtifactCompositionFailure.carrierRevealMismatch,
      );
      carrierFingerprint = await _fingerprint(
        embedded,
        unavailable:
            SecureArtifactCompositionFailure.carrierFingerprintUnavailable,
      );
      budget.check();
    } catch (_) {
      await _disposeBestEffort(embedded, disposeEmbeddedCarrier);
      rethrow;
    }
    return SecureArtifactCompositionReceipt(
      capsuleDigest: capsule.sha256Digest,
      capsuleLength: capsule.byteLength,
      carrier: embedded,
      carrierFingerprint: carrierFingerprint,
    );
  }

  Future<SecureArtifactCompositionReceipt> embedUploadAndVerify({
    required OpaqueDeliveryCapsule capsule,
    required P2pStegoLocatorHandle locatorHandle,
    required Object carrierSource,
    required bool currentOperationConfirmed,
    int maximumAttempts = 3,
    Duration timeout = const Duration(seconds: 30),
    int maximumDownloadBytes = 1024 * 1024 * 1024,
    void Function(Object downloadedCarrier)? disposeDownloadedCarrier,
    void Function(Object carrier)? disposeEmbeddedCarrier,
    SecureArtifactOperationBudget? operationBudget,
  }) async {
    if (!currentOperationConfirmed) {
      throw SecureArtifactCompositionException(
        SecureArtifactCompositionFailure.publicUploadNotConfirmed,
      );
    }
    _validateRequest(locatorHandle, maximumAttempts, timeout);
    final publicPort = publicBlobPort;
    if (publicPort == null ||
        maximumDownloadBytes <= 0 ||
        maximumDownloadBytes > SecureCommunicationLimits.maxAttachmentBytes) {
      throw SecureArtifactCompositionException(
        SecureArtifactCompositionFailure.invalidRequest,
      );
    }
    final budget = operationBudget ?? SecureArtifactOperationBudget(timeout);
    final local = await embedAndVerify(
      capsule: capsule,
      locatorHandle: locatorHandle,
      carrierSource: carrierSource,
      maximumAttempts: maximumAttempts,
      timeout: timeout,
      disposeEmbeddedCarrier: disposeEmbeddedCarrier,
      operationBudget: budget,
    );
    try {
      final verification = await _uploadAndVerifyPublic(
        publicPort: publicPort,
        carrier: local.carrier,
        maximumDownloadBytes: maximumDownloadBytes,
        locatorHandle: locatorHandle,
        capsule: capsule,
        maximumAttempts: maximumAttempts,
        budget: budget,
        disposeDownloadedCarrier: disposeDownloadedCarrier,
        expectedFingerprint: local.carrierFingerprint,
      );
      return SecureArtifactCompositionReceipt(
        capsuleDigest: local.capsuleDigest,
        capsuleLength: local.capsuleLength,
        carrier: local.carrier,
        publicUri: verification.uri,
        readbackCarrier: verification.readbackCarrier,
        carrierFingerprint: local.carrierFingerprint,
        readbackFingerprint: verification.readbackFingerprint,
      );
    } on SecureArtifactCompositionException catch (error) {
      // Pair the confirmed upload location with the locally computed carrier
      // fingerprint so a caller can retain both as one recovery hint.
      await _disposeBestEffort(local.carrier, disposeEmbeddedCarrier);
      throw SecureArtifactCompositionException(
        error.failure,
        publicUri: error.publicUri,
        carrierFingerprint: local.carrierFingerprint,
      );
    } catch (_) {
      await _disposeBestEffort(local.carrier, disposeEmbeddedCarrier);
      rethrow;
    }
  }

  Future<_PublicArtifactVerification> _uploadAndVerifyPublic({
    required PublicBlobTransportPort publicPort,
    required Object carrier,
    required int maximumDownloadBytes,
    required P2pStegoLocatorHandle locatorHandle,
    required OpaqueDeliveryCapsule capsule,
    required int maximumAttempts,
    required SecureArtifactOperationBudget budget,
    required void Function(Object downloadedCarrier)? disposeDownloadedCarrier,
    required Uint8List? expectedFingerprint,
  }) async {
    Object? downloaded;
    Uri? uploaded;
    Uri? uri;
    Object? retainedReadback;
    Uint8List? readbackFingerprint;
    var verified = false;
    var cleanupFailed = false;
    try {
      budget.check();
      uri = uploaded = _validatePublicUri(
        await publicPort.upload(
          carrier: carrier,
          currentOperationConfirmed: true,
        ),
      );
      budget.check();
      downloaded = await publicPort.download(
        uri: uri,
        maximumBytes: maximumDownloadBytes,
        timeout: budget.remaining,
      );
      budget.check();
      readbackFingerprint = await _fingerprint(
        downloaded,
        unavailable: SecureArtifactCompositionFailure.publicReadbackUnverified,
      );
      if (expectedFingerprint != null &&
          (readbackFingerprint == null ||
              !_sameBytes(expectedFingerprint, readbackFingerprint))) {
        throw SecureArtifactCompositionException(
          SecureArtifactCompositionFailure.publicReadbackFingerprintMismatch,
        );
      }
      await _verifyCarrier(
        carrier: downloaded,
        locatorHandle: locatorHandle,
        expected: capsule,
        maximumAttempts: maximumAttempts,
        budget: budget,
        mismatch: SecureArtifactCompositionFailure.publicRevealMismatch,
      );
      verified = true;
    } on SecureArtifactCompositionException catch (error) {
      // The upload location is the only recoverable fact once a confirmed
      // upload fails read-back. Keep its URI on the exception; the caller adds
      // the locally computed fingerprint after this method returns.
      throw SecureArtifactCompositionException(
        error.failure,
        publicUri: uploaded,
      );
    } finally {
      if (downloaded != null) {
        try {
          if (disposeDownloadedCarrier != null) {
            disposeDownloadedCarrier(downloaded);
          } else if (downloaded is SecureArtifactSource) {
            downloaded.dispose();
          } else {
            retainedReadback = downloaded;
          }
        } on Object {
          cleanupFailed = true;
        }
      }
    }
    if (verified && cleanupFailed) {
      throw SecureArtifactCompositionException(
        SecureArtifactCompositionFailure.cleanupFailed,
        publicUri: uploaded,
      );
    }
    return _PublicArtifactVerification(
      uri: uri,
      readbackCarrier: retainedReadback,
      readbackFingerprint: readbackFingerprint,
    );
  }

  Future<Uint8List?> _fingerprint(
    Object carrier, {
    required SecureArtifactCompositionFailure unavailable,
  }) async {
    final port = fingerprintPort;
    if (port == null) {
      if (requireCarrierFingerprint) {
        throw SecureArtifactCompositionException(unavailable);
      }
      return null;
    }
    Uint8List? digest;
    try {
      digest = await port.fingerprint(carrier);
      if (digest.length != 32 || digest.every((byte) => byte == 0)) {
        throw SecureArtifactCompositionException(unavailable);
      }
      return Uint8List.fromList(digest);
    } on SecureArtifactCompositionException {
      rethrow;
    } on Object {
      throw SecureArtifactCompositionException(unavailable);
    } finally {
      if (digest != null) {
        // The returned copy above is owned by the receipt/verification path;
        // wipe only the adapter-owned temporary when the port returned a
        // mutable buffer.
        wipeSensitiveBytes(digest);
      }
    }
  }

  Future<void> _verifyCarrier({
    required Object carrier,
    required P2pStegoLocatorHandle locatorHandle,
    required OpaqueDeliveryCapsule expected,
    required int maximumAttempts,
    required SecureArtifactOperationBudget budget,
    required SecureArtifactCompositionFailure mismatch,
  }) async {
    budget.check();
    if (!await _carrierPort.verifyWrittenCarrier(carrier)) {
      throw SecureArtifactCompositionException(
        SecureArtifactCompositionFailure.carrierWriteUnverified,
      );
    }
    final revealed = await _carrierPort.reveal(
      carrierSource: carrier,
      locatorHandle: locatorHandle,
      maximumAttempts: maximumAttempts,
      timeout: budget.remaining,
    );
    budget.check();
    if (revealed.byteLength != expected.byteLength ||
        !_sameBytes(revealed.sha256Digest, expected.sha256Digest)) {
      throw SecureArtifactCompositionException(mismatch);
    }
  }

  static void _validateRequest(
    P2pStegoLocatorHandle locatorHandle,
    int maximumAttempts,
    Duration timeout,
  ) {
    if (maximumAttempts <= 0 ||
        maximumAttempts > 8 ||
        timeout <= Duration.zero ||
        timeout > const Duration(minutes: 30)) {
      throw SecureArtifactCompositionException(
        SecureArtifactCompositionFailure.invalidRequest,
      );
    }
  }

  static Uri _validatePublicUri(Uri uri) {
    if (uri.toString().length > 2048 ||
        uri.scheme.toLowerCase() != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.hasPort ||
        uri.fragment.isNotEmpty) {
      throw SecureArtifactCompositionException(
        SecureArtifactCompositionFailure.invalidRequest,
      );
    }
    return uri;
  }

  static Future<void> _disposeBestEffort(
    Object carrier,
    void Function(Object carrier)? disposer,
  ) async {
    try {
      if (disposer != null) {
        disposer(carrier);
      } else if (carrier is SecureArtifactSource) {
        carrier.dispose();
      }
    } on Object {
      // The original verification failure remains the primary result.
    }
  }

  static bool _sameBytes(List<int> left, List<int> right) {
    if (left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index++) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }
}

Uint8List? _copyOptionalFingerprint(Uint8List? value) {
  if (value == null) {
    return null;
  }
  if (value.length != 32 || value.every((byte) => byte == 0)) {
    throw ArgumentError(
      'Carrier fingerprint must be a non-zero SHA-256 digest.',
    );
  }
  return Uint8List.fromList(value);
}
