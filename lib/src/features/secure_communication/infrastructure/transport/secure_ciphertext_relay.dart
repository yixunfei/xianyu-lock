import '../../application/transport_ports.dart';
import '../../domain/transport_capability_models.dart';
import '../../domain/relay_authorization.dart';
import 'secure_transport_mailbox.dart';
import 'secure_transport_registry.dart';

/// A store-and-forward relay using the exact-object mailbox protocol.
///
/// The delegate owns the pinned TLS client, deployment evidence, operation
/// reservation and cancellation. This adapter only assigns the relay route;
/// it cannot mint deployment evidence or authenticate an MLS peer.
final class SecureCiphertextRelayAdapter
    implements
        SecureTransportAdapter,
        SecureTransportOperationIdProvider,
        SecureTransportClosable {
  SecureCiphertextRelayAdapter.fromVerifiedMailbox(this._delegate)
    : _authorization = null,
      _isCurrent = null;

  SecureCiphertextRelayAdapter.authorized(
    this._delegate,
    RelayAuthorization authorization,
    bool Function() isCurrent,
  ) : _authorization = authorization,
      _isCurrent = isCurrent;

  final BlindMailboxHttpAdapter _delegate;
  final RelayAuthorization? _authorization;
  final bool Function()? _isCurrent;
  bool _closed = false;
  String? _operationId;
  DateTime? get expiresAt => _authorization?.expiresAt;
  bool get authorized => _authorization != null;
  bool get _bound =>
      !_closed &&
      (_authorization?.current ?? true) &&
      (_isCurrent?.call() ?? true);
  bool get canReceive => _bound && (_authorization?.canReceive ?? true);
  bool get _canSend => _bound && (_authorization?.canSend ?? true);

  @override
  SecureTransportKind get kind => SecureTransportKind.relay;

  int get objectBytes => _delegate.capabilityConfig.bucketBytes;

  @override
  Future<SecureTransportCapability> capability() async {
    if (!_canSend) return _unavailableCapability();
    final value = await _delegate.capability();
    if (!_canSend) return _unavailableCapability();
    return SecureTransportCapability(
      kind: kind,
      state: value.state,
      reasonCode: value.reasonCode,
      maxBytes: value.maxBytes,
      requiresExactBytes: true,
    );
  }

  SecureTransportCapability _unavailableCapability() =>
      SecureTransportCapability(
        kind: kind,
        state: SecureCapabilityState.unavailable,
        maxBytes: 0,
        reasonCode: canReceive
            ? 'relay_receive_only'
            : 'relay_authorization_unavailable',
      );

  Future<OpaqueDeliveryCapsule?> receive({required Duration timeout}) async {
    if (!canReceive) {
      throw StateError('Relay receive authorization unavailable.');
    }
    final result = await _delegate.take(
      mailboxCapability: _delegate.capabilityConfig,
      maximumBytes: objectBytes,
      timeout: timeout,
    );
    if (!canReceive) throw StateError('Relay receive authorization changed.');
    return result;
  }

  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) {
    if (!_canSend) throw StateError('Relay send authorization unavailable.');
    return _operationId = _delegate.operationIdFor(capsule);
  }

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    if (!_canSend) throw StateError('Relay send authorization unavailable.');
    if (selection.kind != kind &&
        selection.kind != SecureTransportKind.automatic) {
      throw StateError('Relay received a different transport choice.');
    }
    _operationId = _delegate.operationIdFor(capsule);
    final receipt = await _delegate.sendExact(
      capsule: capsule,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.mailbox,
        explicitUserChoice: true,
      ),
      totalTimeout: totalTimeout,
      idleTimeout: idleTimeout,
    );
    return TransportDispatchReceipt(
      operationId: receipt.operationId,
      transport: kind,
      accepted: receipt.accepted,
      capsuleDigest: receipt.capsuleDigest,
      capsuleLength: receipt.capsuleLength,
    );
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) => _delegate
      .watchProgress(operationId)
      .map(
        (value) => SecureTransportProgress(
          operationId: value.operationId,
          kind: kind,
          status: value.status,
          bytesTransferred: value.bytesTransferred,
          bytesTotal: value.bytesTotal,
          errorCode: value.errorCode,
        ),
      );

  @override
  Future<void> cancel(String operationId) async {
    try {
      await _delegate.cancel(operationId);
    } finally {
      if (authorized && operationId == _operationId) {
        await revokeAuthorization();
      }
    }
  }

  Future<void> revokeAuthorization() async {
    _closed = true;
    try {
      await _delegate.revokeRelayAuthorization();
    } finally {
      await close();
    }
  }

  @override
  Future<void> close() {
    _closed = true;
    return _delegate.close();
  }
}
