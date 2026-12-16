import 'dart:typed_data';

import '../domain/secure_communication_limits.dart';
import 'identity_use_cases.dart';

/// The two roles supported by the first product session profile. The role is
/// part of the authenticated session state and is never inferred from UI
/// ordering.
enum MlsSessionRole { initiator, recipient }

/// Values are frozen in the native ABI. Unknown values are rejected instead
/// of being represented as a permissive fallback.
enum MlsCommitDisposition { applied, duplicate }

final class MlsSessionSnapshot {
  MlsSessionSnapshot({required Uint8List bytes, required Uint8List receipt})
    : _bytes = _copyBounded(
        bytes,
        SecureCommunicationLimits.maxSessionSnapshotBytes,
        'snapshot',
      ),
      _receipt = _copyBounded(
        receipt,
        SecureCommunicationLimits.maxControlBytes,
        'trustedReceipt',
      );

  final Uint8List _bytes;
  final Uint8List _receipt;

  Uint8List get bytes => Uint8List.fromList(_bytes);

  Uint8List get receipt => Uint8List.fromList(_receipt);
}

/// Complete encrypted provider state for the opt-in OpenMLS candidate. This
/// artifact is deliberately separate from [MlsSessionSnapshot], which only
/// contains metadata and cannot restore a ratchet tree or provider rows.
final class MlsProviderSnapshot {
  MlsProviderSnapshot({
    required Uint8List bytes,
    required Uint8List digest,
    required Uint8List trustedReceipt,
    required this.epoch,
    required this.phase,
  }) : _bytes = _copyBounded(
         bytes,
         SecureCommunicationLimits.maxProviderSnapshotBytes,
         'providerSnapshot',
       ),
       _digest = _copyFixedNonzero(digest, 32, 'providerSnapshotDigest'),
       _trustedReceipt = _copyBounded(
         trustedReceipt,
         SecureCommunicationLimits.maxControlBytes,
         'trustedReceipt',
       ) {
    SecureCommunicationLimits.requireUint64(epoch, 'epoch');
    if (phase < 1 || phase > 6) {
      throw ArgumentError.value(phase, 'phase');
    }
  }

  final Uint8List _bytes;
  final Uint8List _digest;
  final Uint8List _trustedReceipt;
  final int epoch;
  final int phase;

  Uint8List get bytes => Uint8List.fromList(_bytes);

  Uint8List get digest => Uint8List.fromList(_digest);

  Uint8List get trustedReceipt => Uint8List.fromList(_trustedReceipt);
}

/// Public KeyPackage material that may be placed in an invitation or a
/// contact-card entry.  The package is public, while its private companion
/// remains provider-owned and never crosses this boundary.
final class MlsKeyPackageArtifact {
  MlsKeyPackageArtifact({
    required Uint8List bytes,
    required Uint8List reference,
  }) : _bytes = _copyBounded(
         bytes,
         SecureCommunicationLimits.maxKeyPackageBytes,
         'keyPackage',
       ),
       _reference = _copyFixedNonzero(
         reference,
         SecureCommunicationLimits.keyPackageReferenceBytes,
         'keyPackageReference',
       );

  final Uint8List _bytes;
  final Uint8List _reference;

  Uint8List get bytes => Uint8List.fromList(_bytes);

  Uint8List get reference => Uint8List.fromList(_reference);
}

final class MlsBootstrapPreparation {
  MlsBootstrapPreparation({
    required Uint8List bundle,
    required Uint8List digest,
    required this.epoch,
  }) : _bundle = _copyBounded(
         bundle,
         SecureCommunicationLimits.maxBootstrapBundleBytes,
         'bundle',
       ),
       _digest = _copyFixedExact(digest, 32, 'bundleDigest') {
    SecureCommunicationLimits.requireUint64(epoch, 'epoch');
  }

  final Uint8List _bundle;
  final Uint8List _digest;
  final int epoch;

  /// Returns a copy so callers cannot mutate the provider-owned preparation.
  Uint8List get bundle => Uint8List.fromList(_bundle);

  /// Returns a copy so callers cannot mutate the provider-owned digest.
  Uint8List get digest => Uint8List.fromList(_digest);
}

final class MlsCommitPreparation {
  MlsCommitPreparation({
    required Uint8List commit,
    required Uint8List digest,
    required this.epoch,
  }) : _commit = _copyBounded(
         commit,
         SecureCommunicationLimits.maxMlsWireBytes,
         'commit',
       ),
       _digest = _copyFixedExact(digest, 32, 'commitDigest') {
    SecureCommunicationLimits.requireUint64(epoch, 'epoch');
  }

  final Uint8List _commit;
  final Uint8List _digest;
  final int epoch;

  /// Returns a copy so callers cannot mutate the provider-owned commit.
  Uint8List get commit => Uint8List.fromList(_commit);

  /// Returns a copy so callers cannot mutate the provider-owned digest.
  Uint8List get digest => Uint8List.fromList(_digest);
}

/// Exact encrypted CommitAck bytes and the digest used to confirm their
/// durable outbox admission. The receiver must remain blocked until the
/// matching confirmation succeeds.
final class MlsCommitAckPreparation {
  MlsCommitAckPreparation({
    required Uint8List wire,
    required Uint8List digest,
    required this.epoch,
  }) : _wire = _copyBounded(
         wire,
         SecureCommunicationLimits.maxMlsWireBytes,
         'commitAckWire',
       ),
       _digest = _copyFixedNonzero(digest, 32, 'commitAckDigest') {
    SecureCommunicationLimits.requireUint64(epoch, 'epoch');
  }

  final Uint8List _wire;
  final Uint8List _digest;
  final int epoch;

  Uint8List get wire => Uint8List.fromList(_wire);

  Uint8List get digest => Uint8List.fromList(_digest);
}

/// Exact encrypted BootstrapAck bytes and their provider-computed digest.
/// The digest is used by the durable enqueue confirmation and is never
/// recomputed from a caller-mutated buffer after construction.
final class MlsBootstrapAckPreparation {
  MlsBootstrapAckPreparation({
    required Uint8List wire,
    required Uint8List digest,
    required this.epoch,
  }) : _wire = _copyBounded(
         wire,
         SecureCommunicationLimits.maxMlsWireBytes,
         'bootstrapAckWire',
       ),
       _digest = _copyFixedNonzero(digest, 32, 'bootstrapAckDigest') {
    SecureCommunicationLimits.requireUint64(epoch, 'epoch');
  }

  final Uint8List _wire;
  final Uint8List _digest;
  final int epoch;

  Uint8List get wire => Uint8List.fromList(_wire);

  Uint8List get digest => Uint8List.fromList(_digest);
}

/// An opaque Rust-owned MLS session. Implementations must not expose key
/// material or provider objects through this interface.
abstract interface class MlsSessionHandle {
  int get epoch;

  int get phase;

  void dispose();
}

/// A point-in-time view of the Rust-owned session metadata.  Epoch and phase
/// are read under the same native session lock as mutations; callers must not
/// infer a transition from the operation they just requested.
final class MlsSessionStatus {
  MlsSessionStatus({required this.epoch, required this.phase}) {
    SecureCommunicationLimits.requireUint64(epoch, 'epoch');
    if (phase < 1 || phase > 6) {
      throw ArgumentError.value(phase, 'phase');
    }
  }

  final int epoch;
  final int phase;
}

/// Optional refinement for gateways that can read live native session
/// metadata.  It is separate from [MlsSessionGateway] so existing test
/// doubles and non-native previews remain source-compatible.
abstract interface class MlsSessionStatusGateway {
  MlsSessionStatus readSessionStatus({required MlsSessionHandle session});
}

/// Capability refinement for gateways that can expose an MLS provider without
/// widening the identity use-case port.
abstract interface class MlsSessionCapabilityPort {
  bool get mlsSessionSupported;
}

/// Optional candidate-only extension for complete provider snapshot export
/// and restore. Keeping it separate means metadata-only test doubles cannot
/// accidentally claim they can recover an OpenMLS ratchet.
abstract interface class MlsProviderSnapshotGateway {
  MlsProviderSnapshot exportProviderSnapshot({
    required MlsSessionHandle session,
    required Uint8List trustedReceipt,
  });

  MlsSessionHandle restoreProviderSnapshot({
    required CommunicationIdentityHandle localIdentity,
    required Uint8List peerCertificate,
    required Uint8List peerLeafSignaturePublicKey,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required int currentSlot,
    required MlsSessionRole role,
    required MlsSessionSnapshot expectedMetadata,
    required MlsProviderSnapshot snapshot,
  });
}

/// Optional refinement for the three-step BootstrapAck lifecycle. Keeping it
/// separate preserves source compatibility for existing session test doubles
/// while making the ACK barrier explicit for provider-backed gateways.
abstract interface class MlsBootstrapAckGateway {
  MlsBootstrapAckPreparation prepareBootstrapAck({
    required MlsSessionHandle session,
  });

  void confirmBootstrapAckEnqueued({
    required MlsSessionHandle session,
    required Uint8List wireDigest,
    required int updateSlot,
  });

  void receiveBootstrapAck({
    required MlsSessionHandle session,
    required Uint8List wire,
  });
}

/// Optional refinement for the two-phase Commit/CommitAck outbox barriers.
/// Keeping it separate lets older test doubles remain source-compatible while
/// making provider-backed gateways unable to hide an implicit state advance.
abstract interface class MlsCommitLifecycleGateway {
  void confirmCommitEnqueued({
    required MlsSessionHandle session,
    required Uint8List commitDigest,
    required int updateSlot,
  });

  MlsCommitAckPreparation prepareCommitAck({required MlsSessionHandle session});

  void confirmCommitAckEnqueued({
    required MlsSessionHandle session,
    required Uint8List wireDigest,
    required int updateSlot,
  });
}

/// Synchronous boundary for the native MLS provider. Every method is expected
/// to perform its own capability and bound checks immediately before crossing
/// FFI; callers must treat a returned handle as invalid after [dispose].
abstract interface class MlsSessionGateway {
  bool get mlsSessionSupported;

  MlsSessionHandle createSession({
    required CommunicationIdentityHandle localIdentity,
    required Uint8List peerCertificate,
    required Uint8List peerLeafSignaturePublicKey,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required Uint8List conversationGeneration,
    required int currentSlot,
    required int initialEpoch,
    required MlsSessionRole role,
  });

  /// Exports a recipient-owned one-time KeyPackage. The returned reference is
  /// the provider's exact 32-byte hash reference for [bytes].
  MlsKeyPackageArtifact exportKeyPackage({required MlsSessionHandle session});

  MlsBootstrapPreparation prepareBootstrap({
    required MlsSessionHandle session,
    required Uint8List peerKeyPackage,
    required Uint8List invitationId,
    required Uint8List keyPackageReference,
  });

  void joinBootstrap({
    required MlsSessionHandle session,
    required Uint8List bundle,
  });

  Uint8List send({
    required MlsSessionHandle session,
    required Uint8List plaintext,
  });

  Uint8List receive({
    required MlsSessionHandle session,
    required Uint8List wire,
  });

  MlsCommitPreparation prepareCommit({required MlsSessionHandle session});

  MlsCommitDisposition receiveCommit({
    required MlsSessionHandle session,
    required Uint8List commit,
  });

  void acknowledgeCommit({
    required MlsSessionHandle session,
    required Uint8List wire,
  });

  Uint8List exportSnapshot({required MlsSessionHandle session});

  MlsSessionHandle restoreSession({
    required CommunicationIdentityHandle localIdentity,
    required MlsSessionSnapshot snapshot,
  });
}

/// Application façade that keeps capability and input admission in one place
/// for callers that do not want to depend on a concrete native gateway.
final class MlsSessionUseCases {
  const MlsSessionUseCases(this.gateway);

  final MlsSessionGateway gateway;

  MlsSessionHandle createSession({
    required CommunicationIdentityHandle localIdentity,
    required Uint8List peerCertificate,
    required Uint8List peerLeafSignaturePublicKey,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required Uint8List conversationGeneration,
    required int currentSlot,
    required int initialEpoch,
    required MlsSessionRole role,
  }) {
    _requireProvider();
    _validateCertificate(peerCertificate, 'peerCertificate');
    _validateFixedKey(peerLeafSignaturePublicKey, 'peerLeafSignaturePublicKey');
    _validateFixedKey(trustedRootPublicKey, 'trustedRootPublicKey');
    if (predecessorCertificate != null) {
      _validateCertificate(predecessorCertificate, 'predecessorCertificate');
    }
    _validateFixedNonzero(conversationGeneration, 16, 'conversationGeneration');
    _validateUint64(currentSlot, 'currentSlot');
    _validateUint64(initialEpoch, 'initialEpoch');
    return gateway.createSession(
      localIdentity: localIdentity,
      peerCertificate: Uint8List.fromList(peerCertificate),
      peerLeafSignaturePublicKey: Uint8List.fromList(
        peerLeafSignaturePublicKey,
      ),
      trustedRootPublicKey: Uint8List.fromList(trustedRootPublicKey),
      predecessorCertificate: predecessorCertificate == null
          ? null
          : Uint8List.fromList(predecessorCertificate),
      conversationGeneration: Uint8List.fromList(conversationGeneration),
      currentSlot: currentSlot,
      initialEpoch: initialEpoch,
      role: role,
    );
  }

  MlsKeyPackageArtifact exportKeyPackage({required MlsSessionHandle session}) {
    _requireProvider();
    final artifact = gateway.exportKeyPackage(session: session);
    return MlsKeyPackageArtifact(
      bytes: artifact.bytes,
      reference: artifact.reference,
    );
  }

  MlsBootstrapPreparation prepareBootstrap({
    required MlsSessionHandle session,
    required Uint8List peerKeyPackage,
    required Uint8List invitationId,
    required Uint8List keyPackageReference,
  }) {
    _requireProvider();
    _validateBoundedNonempty(
      peerKeyPackage,
      SecureCommunicationLimits.maxKeyPackageBytes,
      'peerKeyPackage',
    );
    _validateFixedNonzero(invitationId, 16, 'invitationId');
    _validateFixedNonzero(
      keyPackageReference,
      SecureCommunicationLimits.keyPackageReferenceBytes,
      'keyPackageReference',
    );
    return gateway.prepareBootstrap(
      session: session,
      peerKeyPackage: Uint8List.fromList(peerKeyPackage),
      invitationId: Uint8List.fromList(invitationId),
      keyPackageReference: Uint8List.fromList(keyPackageReference),
    );
  }

  void joinBootstrap({
    required MlsSessionHandle session,
    required Uint8List bundle,
  }) {
    _requireProvider();
    _validateBoundedNonempty(
      bundle,
      SecureCommunicationLimits.maxBootstrapBundleBytes,
      'bundle',
    );
    gateway.joinBootstrap(session: session, bundle: Uint8List.fromList(bundle));
  }

  Uint8List send({
    required MlsSessionHandle session,
    required Uint8List plaintext,
  }) {
    _requireProvider();
    _validateBoundedNonempty(
      plaintext,
      SecureCommunicationLimits.maxApplicationBytes,
      'plaintext',
    );
    return _copyBounded(
      gateway.send(session: session, plaintext: plaintext),
      SecureCommunicationLimits.maxMlsWireBytes,
      'wire',
    );
  }

  Uint8List receive({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) {
    _requireProvider();
    _validateBoundedNonempty(
      wire,
      SecureCommunicationLimits.maxMlsWireBytes,
      'wire',
    );
    return _copyBounded(
      gateway.receive(session: session, wire: wire),
      SecureCommunicationLimits.maxApplicationBytes,
      'plaintext',
    );
  }

  MlsCommitPreparation prepareCommit({required MlsSessionHandle session}) {
    _requireProvider();
    return gateway.prepareCommit(session: session);
  }

  /// Confirms durable enqueue of the exact Commit returned by
  /// [prepareCommit]. A gateway that cannot expose this barrier is rejected
  /// rather than silently advancing an MLS ratchet.
  void confirmCommitEnqueued({
    required MlsSessionHandle session,
    required Uint8List commitDigest,
    required int updateSlot,
  }) {
    _requireProvider();
    _validateFixedNonzero(commitDigest, 32, 'commitDigest');
    _validateUint64(updateSlot, 'updateSlot');
    _commitLifecycleGateway().confirmCommitEnqueued(
      session: session,
      commitDigest: Uint8List.fromList(commitDigest),
      updateSlot: updateSlot,
    );
  }

  MlsCommitDisposition receiveCommit({
    required MlsSessionHandle session,
    required Uint8List commit,
  }) {
    _requireProvider();
    _validateBoundedNonempty(
      commit,
      SecureCommunicationLimits.maxMlsWireBytes,
      'commit',
    );
    return gateway.receiveCommit(
      session: session,
      commit: Uint8List.fromList(commit),
    );
  }

  void acknowledgeCommit({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) {
    _requireProvider();
    _validateBoundedNonempty(
      wire,
      SecureCommunicationLimits.maxMlsWireBytes,
      'wire',
    );
    gateway.acknowledgeCommit(session: session, wire: Uint8List.fromList(wire));
  }

  MlsBootstrapAckPreparation prepareBootstrapAck({
    required MlsSessionHandle session,
  }) {
    _requireProvider();
    final gateway = _bootstrapAckGateway();
    return gateway.prepareBootstrapAck(session: session);
  }

  void confirmBootstrapAckEnqueued({
    required MlsSessionHandle session,
    required Uint8List wireDigest,
    required int updateSlot,
  }) {
    _requireProvider();
    _validateFixedNonzero(wireDigest, 32, 'bootstrapAckDigest');
    _validateUint64(updateSlot, 'updateSlot');
    _bootstrapAckGateway().confirmBootstrapAckEnqueued(
      session: session,
      wireDigest: Uint8List.fromList(wireDigest),
      updateSlot: updateSlot,
    );
  }

  void receiveBootstrapAck({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) {
    _requireProvider();
    _validateBoundedNonempty(
      wire,
      SecureCommunicationLimits.maxMlsWireBytes,
      'bootstrapAckWire',
    );
    _bootstrapAckGateway().receiveBootstrapAck(
      session: session,
      wire: Uint8List.fromList(wire),
    );
  }

  MlsCommitAckPreparation prepareCommitAck({
    required MlsSessionHandle session,
  }) {
    _requireProvider();
    return _commitLifecycleGateway().prepareCommitAck(session: session);
  }

  void confirmCommitAckEnqueued({
    required MlsSessionHandle session,
    required Uint8List wireDigest,
    required int updateSlot,
  }) {
    _requireProvider();
    _validateFixedNonzero(wireDigest, 32, 'commitAckDigest');
    _validateUint64(updateSlot, 'updateSlot');
    _commitLifecycleGateway().confirmCommitAckEnqueued(
      session: session,
      wireDigest: Uint8List.fromList(wireDigest),
      updateSlot: updateSlot,
    );
  }

  Uint8List exportSnapshot({required MlsSessionHandle session}) {
    _requireProvider();
    return _copyBounded(
      gateway.exportSnapshot(session: session),
      SecureCommunicationLimits.maxSessionSnapshotBytes,
      'snapshot',
    );
  }

  MlsSessionHandle restoreSession({
    required CommunicationIdentityHandle localIdentity,
    required MlsSessionSnapshot snapshot,
  }) {
    _requireProvider();
    return gateway.restoreSession(
      localIdentity: localIdentity,
      snapshot: snapshot,
    );
  }

  /// Reads live provider metadata without trusting a cached handle snapshot.
  MlsSessionStatus readSessionStatus({required MlsSessionHandle session}) {
    _requireProvider();
    final gateway = this.gateway;
    if (gateway is! MlsSessionStatusGateway) {
      throw UnsupportedError('Live MLS session status is unavailable.');
    }
    final statusGateway = gateway as MlsSessionStatusGateway;
    return statusGateway.readSessionStatus(session: session);
  }

  void _requireProvider() {
    if (!gateway.mlsSessionSupported) {
      throw StateError('MLS session provider is unavailable.');
    }
  }

  MlsBootstrapAckGateway _bootstrapAckGateway() {
    final candidate = gateway;
    if (candidate is! MlsBootstrapAckGateway) {
      throw UnsupportedError('BootstrapAck provider is unavailable.');
    }
    return candidate as MlsBootstrapAckGateway;
  }

  MlsCommitLifecycleGateway _commitLifecycleGateway() {
    final candidate = gateway;
    if (candidate is! MlsCommitLifecycleGateway) {
      throw UnsupportedError('Commit lifecycle provider is unavailable.');
    }
    return candidate as MlsCommitLifecycleGateway;
  }

  static void _validateCertificate(Uint8List bytes, String name) =>
      _validateBoundedNonempty(bytes, 512, name, rejectZero: true);

  static void _validateFixedKey(Uint8List bytes, String name) =>
      _validateFixedNonzero(bytes, 32, name);

  static void _validateFixedNonzero(Uint8List bytes, int length, String name) {
    if (bytes.length != length || bytes.every((byte) => byte == 0)) {
      throw ArgumentError.value(bytes.length, name);
    }
  }

  static void _validateBoundedNonempty(
    Uint8List bytes,
    int maximum,
    String name, {
    bool rejectZero = false,
  }) {
    if (bytes.isEmpty ||
        bytes.length > maximum ||
        (rejectZero && bytes.every((byte) => byte == 0))) {
      throw ArgumentError.value(bytes.length, name);
    }
  }

  static void _validateUint64(int value, String name) {
    SecureCommunicationLimits.requireUint64(value, name);
  }
}

/// Explicit façade for the complete provider snapshot candidate. It refuses
/// to fall back to the metadata-only API, because doing so would make a
/// successful-looking restore fork the MLS ratchet after a crash.
final class MlsProviderSnapshotUseCases {
  const MlsProviderSnapshotUseCases(this.gateway);

  final MlsSessionGateway gateway;

  MlsProviderSnapshot export({
    required MlsSessionHandle session,
    required Uint8List trustedReceipt,
  }) {
    _requireGateway();
    _validateBoundedNonempty(
      trustedReceipt,
      SecureCommunicationLimits.maxControlBytes,
      'trustedReceipt',
    );
    return _gateway.exportProviderSnapshot(
      session: session,
      trustedReceipt: Uint8List.fromList(trustedReceipt),
    );
  }

  MlsSessionHandle restore({
    required CommunicationIdentityHandle localIdentity,
    required Uint8List peerCertificate,
    required Uint8List peerLeafSignaturePublicKey,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required int currentSlot,
    required MlsSessionRole role,
    required MlsSessionSnapshot expectedMetadata,
    required MlsProviderSnapshot snapshot,
  }) {
    _requireGateway();
    _validateBoundedNonempty(peerCertificate, 512, 'peerCertificate');
    _validateFixedNonzero(
      peerLeafSignaturePublicKey,
      32,
      'peerLeafSignaturePublicKey',
    );
    _validateFixedNonzero(trustedRootPublicKey, 32, 'trustedRootPublicKey');
    if (predecessorCertificate != null) {
      _validateBoundedNonempty(
        predecessorCertificate,
        512,
        'predecessorCertificate',
      );
    }
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    return _gateway.restoreProviderSnapshot(
      localIdentity: localIdentity,
      peerCertificate: Uint8List.fromList(peerCertificate),
      peerLeafSignaturePublicKey: Uint8List.fromList(
        peerLeafSignaturePublicKey,
      ),
      trustedRootPublicKey: Uint8List.fromList(trustedRootPublicKey),
      predecessorCertificate: predecessorCertificate == null
          ? null
          : Uint8List.fromList(predecessorCertificate),
      currentSlot: currentSlot,
      role: role,
      expectedMetadata: expectedMetadata,
      snapshot: snapshot,
    );
  }

  MlsProviderSnapshotGateway get _gateway {
    final candidate = gateway is MlsProviderSnapshotGateway
        ? gateway as MlsProviderSnapshotGateway
        : null;
    if (candidate == null) {
      throw UnsupportedError('Complete provider snapshot is unavailable.');
    }
    return candidate;
  }

  void _requireGateway() {
    if (!gateway.mlsSessionSupported) {
      throw StateError('MLS session provider is unavailable.');
    }
  }

  static void _validateFixedNonzero(Uint8List bytes, int length, String name) {
    if (bytes.length != length || bytes.every((byte) => byte == 0)) {
      throw ArgumentError.value(bytes.length, name);
    }
  }

  static void _validateBoundedNonempty(
    Uint8List bytes,
    int maximum,
    String name,
  ) {
    if (bytes.isEmpty || bytes.length > maximum) {
      throw ArgumentError.value(bytes.length, name);
    }
  }
}

Uint8List _copyBounded(Uint8List value, int maximum, String name) {
  if (value.isEmpty || value.length > maximum) {
    throw ArgumentError.value(value.length, name);
  }
  return Uint8List.fromList(value);
}

Uint8List _copyFixedExact(Uint8List value, int length, String name) {
  if (value.length != length) {
    throw ArgumentError.value(value.length, name);
  }
  return Uint8List.fromList(value);
}

Uint8List _copyFixedNonzero(Uint8List value, int length, String name) {
  if (value.length != length || value.every((byte) => byte == 0)) {
    throw ArgumentError.value(value.length, name);
  }
  return Uint8List.fromList(value);
}
