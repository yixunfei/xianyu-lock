// Public injection parameters intentionally map to private fields.
// ignore_for_file: prefer_initializing_formals

import 'dart:async';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../application/secure_artifact_composition.dart';
import '../../application/secure_artifact_models.dart';
import '../../application/secure_artifact_operation_budget.dart';
import '../../application/transfer_use_cases.dart';
import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';
import 'secure_public_carrier_bytes.dart';
import 'secure_transport_registry.dart';
import 'secure_transport_send_operation.dart';

/// Explicit public publication followed by exact carrier and capsule readback.
/// The default product instance remains unverified pending provider/device
/// evidence. Its injectable host admission is deliberately test-only.
final class SecurePublicCarrierTransportAdapter
    implements SecureTransportAdapter, SecureTransportOperationIdProvider {
  SecurePublicCarrierTransportAdapter({
    required CovertCarrierPort carrierPort,
    required P2pStegoLocatorHandle locatorHandle,
    required Uint8List carrierSource,
    required SecurePublicBlobSession Function() openSession,
  }) : this._(carrierPort, locatorHandle, carrierSource, openSession, false);

  @visibleForTesting
  SecurePublicCarrierTransportAdapter.forTesting({
    required CovertCarrierPort carrierPort,
    required P2pStegoLocatorHandle locatorHandle,
    required Uint8List carrierSource,
    required SecurePublicBlobSession Function() openSession,
  }) : this._(carrierPort, locatorHandle, carrierSource, openSession, true);

  SecurePublicCarrierTransportAdapter._(
    this._carrierPort,
    this._locator,
    Uint8List source,
    this._openSession,
    this._admitted,
  ) : _source = Uint8List.fromList(SecurePublicCarrierBytes.require(source));

  final CovertCarrierPort _carrierPort;
  final P2pStegoLocatorHandle _locator;
  final Uint8List _source;
  final SecurePublicBlobSession Function() _openSession;
  final bool _admitted;
  final SecureTransportOperationSlot _slot = SecureTransportOperationSlot(
    SecureTransportKind.publicCarrier,
  );
  SecurePublicCarrierPublication? _publication;
  SecurePublicCarrierPublication? _unverifiedPublication;
  bool _closed = false;
  Future<void>? _closing;

  @override
  SecureTransportKind get kind => SecureTransportKind.publicCarrier;

  @override
  Future<SecureTransportCapability> capability() async =>
      SecureTransportCapability(
        kind: kind,
        state: _closed || _slot.unavailable
            ? SecureCapabilityState.unavailable
            : _admitted
            ? SecureCapabilityState.supported
            : SecureCapabilityState.unverified,
        reasonCode: _closed
            ? 'adapter_closed'
            : _slot.unavailable
            ? 'carrier_cleanup_unconfirmed'
            : _admitted
            ? 'host_carrier_test_admitted'
            : 'public_carrier_evidence_required',
        maxBytes: _closed || _slot.unavailable || !_admitted
            ? 0
            : SecureCommunicationLimits.maxCapsuleBytes,
      );

  /// The publication that passed exact carrier and capsule read-back.
  SecurePublicCarrierPublication? publicationFor(String operationId) =>
      _publication?.operationId == operationId ? _publication : null;

  /// The upload location confirmed by the provider on an operation whose
  /// read-back then failed. It is a recovery hint only and never settles a
  /// send; the matching record stays pending or indeterminate.
  SecurePublicCarrierPublication? unverifiedPublicationFor(
    String operationId,
  ) => _unverifiedPublication?.operationId == operationId
      ? _unverifiedPublication
      : null;

  /// Latest confirmed-but-unverified upload location of this adapter, used
  /// when a retry fails before a new transport operation id is bound.
  SecurePublicCarrierPublication? get latestUnverifiedPublication =>
      _unverifiedPublication;

  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) {
    _ensureAvailable();
    return _slot.reserve(capsule);
  }

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    _ensureAvailable();
    if (selection.kind != kind || !selection.explicitUserChoice) {
      throw StateError('Public carrier requires an explicit current choice.');
    }
    SecureTransportSendOperation.validateTimeouts(totalTimeout, idleTimeout);
    _unverifiedPublication = null;
    final budget = SecureArtifactOperationBudget(totalTimeout);
    final settled = Completer<void>();
    SecurePublicBlobSession? session;
    bool cleanupFailed = false;
    final operation = _slot.begin(
      capsule: capsule,
      totalTimeout: totalTimeout,
      idleTimeout: idleTimeout,
      monitorIdle: false,
      abort: () async {
        budget.cancel();
        session?.cancel();
        await settled.future;
        if (cleanupFailed) throw const SecureTransportIndeterminateException();
      },
    );
    SecurePublicCarrierPublication? publication;
    try {
      final receipt = await operation.run((_) async {
        final source = Uint8List.fromList(_source);
        try {
          final provider = session = _openSession();
          try {
            publication = await _publish(
              capsule,
              source,
              provider,
              budget,
              operation.operationId,
            );
          } on SecureArtifactCompositionException catch (error) {
            _unverifiedPublication = _recoveryHint(
              error,
              operation.operationId,
            );
            rethrow;
          }
        } finally {
          try {
            await session?.close();
          } on Object {
            cleanupFailed = true;
            rethrow;
          } finally {
            SecurePublicCarrierBytes.dispose(source);
            settled.complete();
          }
        }
      });
      _publication = publication;
      return receipt;
    } finally {
      _slot.release(operation);
    }
  }

  /// Converts a post-upload composition failure into a bounded, non-secret
  /// recovery hint. Returns null when the failure predates the upload or the
  /// reported location cannot be referenced safely.
  static SecurePublicCarrierPublication? _recoveryHint(
    SecureArtifactCompositionException error,
    String operationId,
  ) {
    final uri = error.publicUri;
    final fingerprint = error.carrierFingerprint;
    if (uri == null || fingerprint == null) return null;
    try {
      return SecurePublicCarrierPublication(
        operationId: operationId,
        uri: uri,
        carrierFingerprint: fingerprint,
        verified: false,
      );
    } on Object {
      return null;
    }
  }

  Future<SecurePublicCarrierPublication> _publish(
    OpaqueDeliveryCapsule capsule,
    Uint8List source,
    SecurePublicBlobSession session,
    SecureArtifactOperationBudget budget,
    String id,
  ) async {
    final result =
        await SecureArtifactCompositionService.production(
          carrierPort: _carrierPort,
          publicBlobPort: session,
          fingerprintPort: const SecurePublicCarrierFingerprint(),
        ).embedUploadAndVerify(
          capsule: capsule,
          locatorHandle: _locator,
          carrierSource: source,
          currentOperationConfirmed: true,
          maximumAttempts: 1,
          timeout: budget.remaining,
          operationBudget: budget,
          maximumDownloadBytes: SecurePublicCarrierBytes.maximumBytes,
          disposeEmbeddedCarrier: SecurePublicCarrierBytes.dispose,
          disposeDownloadedCarrier: SecurePublicCarrierBytes.dispose,
        );
    try {
      budget.check();
      return SecurePublicCarrierPublication(
        operationId: id,
        uri: result.publicUri!,
        carrierFingerprint: result.carrierFingerprint!,
      );
    } finally {
      SecurePublicCarrierBytes.dispose(result.carrier);
    }
  }

  @override
  Future<void> cancel(String operationId) async {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId)) {
      throw ArgumentError.value(operationId, 'operationId');
    }
    final active = _slot.active;
    if (active?.operationId == operationId) await active!.cancel();
    _slot.cancelReservation(operationId);
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      _slot.active?.operationId == operationId
      ? _slot.active!.progress
      : const Stream<SecureTransportProgress>.empty();

  Future<void> close() => _closing ??= _close();

  Future<void> _close() async {
    _closed = true;
    await _slot.active?.cancel();
    SecurePublicCarrierBytes.dispose(_source);
    _publication = null;
    _unverifiedPublication = null;
  }

  void _ensureAvailable() {
    if (_closed || !_admitted || _slot.unavailable) {
      throw StateError('Public carrier is not admitted or requires reopening.');
    }
  }
}

final class SecurePublicCarrierPublication {
  SecurePublicCarrierPublication({
    required this.operationId,
    required this.uri,
    required Uint8List carrierFingerprint,
    this.verified = true,
  }) : _fingerprint = Uint8List.fromList(carrierFingerprint);
  final String operationId;
  final Uri uri;

  /// False only for a recovery hint produced by a confirmed upload whose
  /// read-back failed. Such a publication never settles a send.
  final bool verified;
  final Uint8List _fingerprint;
  Uint8List get carrierFingerprint => Uint8List.fromList(_fingerprint);

  @override
  String toString() =>
      'SecurePublicCarrierPublication'
      '(<${verified ? 'verified readback' : 'unverified upload'}>)';
}
