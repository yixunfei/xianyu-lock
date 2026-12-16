import 'communication_operation_result.dart';
import '../domain/conversation_models.dart';
import '../domain/message_models.dart';
import '../domain/persistence_capability_models.dart';
import '../domain/secure_communication_limits.dart';
import '../domain/transport_capability_models.dart';
import 'protected_message_ports.dart';
import 'transport_ports.dart';

final class PreparedSecureSend {
  const PreparedSecureSend({
    required this.localMessageId,
    required this.capsule,
  });

  final String localMessageId;
  final OpaqueDeliveryCapsule capsule;

  bool get structurallyValid =>
      SecureCommunicationLimits.isSafeOperationId(localMessageId);
}

abstract interface class SecureConversationCorePort {
  bool get mlsProviderAvailable;

  /// Current atomic persistence admission facts. Encrypted storage, durable
  /// transactions, and rollback protection must all remain available. A
  /// UI-level flag is not sufficient because these facts may change in flight.
  SecurePersistenceCapabilities get persistenceCapabilities;

  /// True only while the core can keep secret-bearing application bytes on a
  /// protected/native surface for profiles that prohibit Dart projection.
  bool get protectedSurfaceAvailable;

  /// Consumes the draft synchronously and must not retain its plaintext source
  /// after this method returns. The use case disposes the draft in all paths.
  /// Implementations must repeat profile admission immediately before
  /// creating any encrypted state.
  PreparedSecureSend prepareSend(
    SecureMessageDraft draft,
    SecureCommunicationProfile profile,
  );

  /// Rolls back a prepared outbox entry when admission fails before a valid
  /// transport receipt is accepted. Implementations must make this operation
  /// idempotent. Transport errors without a receipt remain retryable and are
  /// intentionally not discarded by the send use case.
  void discardPrepared(String localMessageId);

  void markTransportAccepted(String localMessageId);

  void acknowledge(String localMessageId);
}

final class SendConversationMessageUseCase {
  const SendConversationMessageUseCase({
    required this.core,
    required this.transport,
  });

  final SecureConversationCorePort core;
  final SecureTransportPort transport;

  Future<TransportDispatchReceipt> call({
    required SecureMessageDraft draft,
    required SecureCommunicationProfile profile,
    required SecureTransportSelection selection,
  }) async {
    var draftOwned = true;
    try {
      _validateBeforePreparation(draft, profile, selection);
      _ensureProfileAdmissible(profile);
      final capabilities = await transport.capabilities();
      final capability = _admitCapability(capabilities, selection);
      // Capability probes are asynchronous and may race a platform storage
      // or protected-surface transition. Re-check immediately before handing
      // plaintext ownership to the core.
      _ensureProfileAdmissible(profile);
      // `_prepare` consumes and disposes the draft on every path. Transfer
      // ownership before entering it so a disposal exception cannot trigger a
      // second disposal from the outer finally block.
      draftOwned = false;
      final prepared = _prepare(draft: draft, profile: profile);
      if (!prepared.structurallyValid) {
        _discardPreparedBestEffort(prepared);
        throw StateError('Prepared secure send has an invalid local id.');
      }
      final capsuleBytes = prepared.capsule.bytes;
      if (capsuleBytes.length > capability.maxBytes) {
        _discardPreparedBestEffort(prepared);
        throw StateError('Selected transport cannot carry this capsule.');
      }
      final receipt = await transport.sendExact(
        capsule: prepared.capsule,
        selection: selection,
        totalTimeout: const Duration(seconds: 30),
        idleTimeout: const Duration(seconds: 15),
      );
      try {
        _validateReceipt(receipt, selection, capability, prepared.capsule);
      } catch (_) {
        // A returned receipt that is not bound to the exact capsule is an
        // adapter protocol violation. Do not leave a prepared entry that
        // could later be mistaken for an accepted dispatch. A transport
        // exception before a receipt is returned is deliberately handled by
        // the caller as an indeterminate, retryable send.
        await _cancelReceiptBestEffort(receipt);
        _discardPreparedBestEffort(prepared);
        rethrow;
      }
      if (receipt.accepted) {
        core.markTransportAccepted(prepared.localMessageId);
      }
      return receipt;
    } finally {
      if (draftOwned) {
        draft.dispose();
      }
    }
  }

  PreparedSecureSend _prepare({
    required SecureMessageDraft draft,
    required SecureCommunicationProfile profile,
  }) {
    late PreparedSecureSend prepared;
    try {
      prepared = core.prepareSend(draft, profile);
    } catch (_) {
      // The core did not transfer a prepared outbox object to us, but the
      // plaintext source still belongs to this use case.
      draft.dispose();
      rethrow;
    }
    try {
      draft.dispose();
    } catch (_) {
      // A core result exists even when source cleanup reports an error. Make a
      // best-effort rollback before propagating the cleanup failure.
      _discardPreparedBestEffort(prepared);
      rethrow;
    }
    return prepared;
  }

  void _discardPreparedBestEffort(PreparedSecureSend prepared) {
    try {
      core.discardPrepared(prepared.localMessageId);
    } on Object {
      // Cleanup must not replace the admission/ownership failure that caused
      // this best-effort rollback.
    }
  }

  Future<void> _cancelReceiptBestEffort(
    TransportDispatchReceipt receipt,
  ) async {
    try {
      // A provider may have accepted bytes before returning a malformed
      // receipt. Ask it to stop that operation before discarding local state.
      await transport
          .cancel(receipt.operationId)
          .timeout(const Duration(milliseconds: 250));
    } on Object {
      // The receipt/admission error remains primary; cleanup is best effort.
    }
  }

  SecureTransportCapability _admitCapability(
    List<SecureTransportCapability> capabilities,
    SecureTransportSelection selection,
  ) {
    if (capabilities.length >
        SecureCommunicationLimits.maxTransportCapabilityCount) {
      throw StateError('Secure transport capability response is too large.');
    }
    final seenKinds = <SecureTransportKind>{};
    for (final capability in capabilities) {
      if (!capability.structurallyValid ||
          capability.kind == SecureTransportKind.automatic ||
          !seenKinds.add(capability.kind)) {
        throw CommunicationOperationIssue.transportAmbiguous;
      }
    }
    final usable = capabilities
        .where((capability) => capability.usable && capability.maxBytes > 0)
        .toList(growable: false);
    if (usable.isEmpty) {
      throw CommunicationOperationIssue.transportUnavailable;
    }
    if (selection.kind == SecureTransportKind.automatic) {
      // Adapter ordering is not an authority. Choose from a protocol-owned,
      // stable priority list and skip ambiguous duplicate entries so a
      // malformed capability response cannot influence the route by order.
      for (final kind in secureAutomaticTransportPriority) {
        final matches = usable
            .where((capability) => capability.kind == kind)
            .toList(growable: false);
        if (matches.length == 1) {
          return matches.single;
        }
      }
      throw CommunicationOperationIssue.automaticTransportUnavailable;
    }
    final matches = usable
        .where((capability) => capability.kind == selection.kind)
        .toList(growable: false);
    if (matches.length == 1) {
      return matches.single;
    }
    if (matches.length > 1) {
      throw CommunicationOperationIssue.transportAmbiguous;
    }
    throw CommunicationOperationIssue.transportUnavailable;
  }

  void _validateReceipt(
    TransportDispatchReceipt receipt,
    SecureTransportSelection selection,
    SecureTransportCapability capability,
    OpaqueDeliveryCapsule capsule,
  ) {
    if (receipt.status != SecureTransportReceiptStatus.transportAccepted ||
        receipt.operationId.isEmpty ||
        receipt.capsuleLength != capsule.byteLength ||
        !_sameBytes(receipt.capsuleDigest, capsule.sha256Digest)) {
      throw StateError('Transport receipt is not bound to the sent capsule.');
    }
    if (selection.kind != SecureTransportKind.automatic &&
        receipt.transport != selection.kind) {
      throw StateError('Transport receipt names a different transport.');
    }
    if (selection.kind == SecureTransportKind.automatic &&
        receipt.transport != capability.kind) {
      throw StateError('Automatic transport receipt is not capability-bound.');
    }
  }

  bool _sameBytes(List<int> left, List<int> right) {
    if (left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index += 1) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }

  void _validateBeforePreparation(
    SecureMessageDraft draft,
    SecureCommunicationProfile profile,
    SecureTransportSelection selection,
  ) {
    if (selection.kind == SecureTransportKind.automatic &&
        selection.explicitUserChoice) {
      throw StateError(
        'Automatic transport cannot carry an explicit route confirmation.',
      );
    }
    // This durable outbox use case cannot own software ephemeral handles.
    if (profile.isSoftwareEphemeral) {
      throw StateError('Use SoftwareEphemeralPeer for temporary sessions.');
    }
    if (!core.mlsProviderAvailable) {
      throw StateError('MLS provider is unavailable.');
    }
    if (!profile.allowsDartProjection && draft.retainsDartPlaintext) {
      throw StateError(
        'Protected profiles require a native plaintext source handle.',
      );
    }
    if (profile.requiresProtectedSurface &&
        selection.kind == SecureTransportKind.automatic) {
      throw StateError(
        'Protected profiles require an explicit transport selection.',
      );
    }
    if (profile.requiresProtectedSurface &&
        selection.kind == SecureTransportKind.direct &&
        !selection.explicitUserChoice) {
      throw StateError(
        'Protected profiles require explicit confirmation before direct delivery.',
      );
    }
    if (selection.kind == SecureTransportKind.publicCarrier &&
        !selection.explicitUserChoice) {
      throw StateError(
        'Public carrier delivery requires an explicit current-operation choice.',
      );
    }
    if (selection.kind == SecureTransportKind.airGap &&
        !selection.explicitUserChoice) {
      throw StateError(
        'Air-gap delivery requires an explicit current-operation choice.',
      );
    }
  }

  void _ensureProfileAdmissible(SecureCommunicationProfile profile) {
    if (!isProfileAdmissible(
      profile: profile,
      protectedSurfaceAvailable: core.protectedSurfaceAvailable,
      persistence: core.persistenceCapabilities,
    )) {
      throw StateError('Selected secure communication profile is unavailable.');
    }
  }
}

final class ShowProtectedMessageUseCase {
  const ShowProtectedMessageUseCase(this.surface);

  final ProtectedMessageSurfacePort surface;

  Future<void> call({
    required SecureCommunicationProfile profile,
    required ProtectedMessageHandle message,
  }) async {
    try {
      if (!profile.requiresProtectedSurface || !surface.supports(profile)) {
        throw StateError('Protected message surface is unavailable.');
      }
      await surface.show(
        message: message,
        maximumDuration: const Duration(minutes: 2),
      );
    } finally {
      message.dispose();
    }
  }
}
