import 'dart:typed_data';

import 'application_notifier.dart';
import 'identity_use_cases.dart';
import 'mls_session_ports.dart';

/// Explicit risk acknowledgement for software_ephemeral_v1.
///
/// The acknowledgement is process-local and is cleared whenever the host is
/// backgrounded or loses view focus. It is never persisted or inferred from a
/// strict readiness result.
enum SoftwareEphemeralHostLifecycle {
  resumed,
  inactive,
  paused,
  detached,
  hidden,
}

final class SoftwareEphemeralSessionController extends ApplicationNotifier {
  bool _riskAcknowledged = false;
  int _generation = 0;
  bool _foreground = true;
  bool _focused = true;
  bool _disposed = false;
  int get generation => _generation;
  final Set<MlsSessionHandle> _sessions = <MlsSessionHandle>{};
  final Set<CommunicationIdentityHandle> _identities =
      <CommunicationIdentityHandle>{};

  bool get riskAcknowledged => _riskAcknowledged;

  bool get hasActiveSessions => _sessions.isNotEmpty;

  bool acknowledgeRisk({int? expectedGeneration}) {
    if (_disposed ||
        !_foreground ||
        !_focused ||
        (expectedGeneration != null && expectedGeneration != _generation)) {
      return false;
    }
    _riskAcknowledged = true;
    notifyListeners();
    return true;
  }

  void register(MlsSessionHandle session) {
    if (!_riskAcknowledged) {
      throw StateError('Software ephemeral risk has not been acknowledged.');
    }
    _sessions.add(session);
  }

  void registerIdentity(CommunicationIdentityHandle identity) {
    if (!_riskAcknowledged) {
      throw StateError('Software ephemeral risk has not been acknowledged.');
    }
    _identities.add(identity);
  }

  void unregisterIdentity(CommunicationIdentityHandle identity) {
    _identities.remove(identity);
  }

  void unregister(MlsSessionHandle session) {
    _sessions.remove(session);
  }

  /// Disposes registered native handles when the host reports revocation.
  /// Software lifecycle callbacks do not provide protected-memory guarantees.
  void revoke({required String reason}) {
    // Keep the reason available for diagnostics without retaining session data.
    assert(reason.isNotEmpty);
    _generation++;
    _riskAcknowledged = false;
    for (final session in List<MlsSessionHandle>.of(_sessions)) {
      session.dispose();
    }
    _sessions.clear();
    for (final identity in List<CommunicationIdentityHandle>.of(_identities)) {
      identity.dispose();
    }
    _identities.clear();
    notifyListeners();
  }

  void onLifecycle(SoftwareEphemeralHostLifecycle state) {
    if (_disposed) return;
    _foreground = state == SoftwareEphemeralHostLifecycle.resumed;
    if (state != SoftwareEphemeralHostLifecycle.resumed) {
      revoke(reason: 'lifecycle');
    }
  }

  void onViewFocusChanged(bool focused) {
    if (_disposed) return;
    _focused = focused;
    if (!focused) {
      revoke(reason: 'view_focus');
    }
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    revoke(reason: 'dispose');
    super.dispose();
  }
}

/// Process-local MLS workflow for the explicit software_ephemeral_v1 mode.
///
/// The service owns only transient native handles. It intentionally exposes
/// no snapshot, recovery, outbox, or durable-workflow operation.
final class SoftwareEphemeralSessionWorkflow {
  SoftwareEphemeralSessionWorkflow({
    required this.identityGateway,
    required this.sessionGateway,
    required this.lifecycle,
  });

  final SecureCommunicationIdentityGateway identityGateway;
  final MlsSessionGateway sessionGateway;
  final SoftwareEphemeralSessionController lifecycle;
  CommunicationIdentityHandle? _identity;
  MlsSessionHandle? _session;

  bool get active =>
      _identity != null && _session != null && lifecycle.hasActiveSessions;

  MlsSessionHandle start({
    required int notBeforeSlot,
    required int notAfterSlot,
    required Uint8List peerCertificate,
    required Uint8List peerLeafSignaturePublicKey,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required Uint8List conversationGeneration,
    required int currentSlot,
    required int initialEpoch,
    required MlsSessionRole role,
  }) {
    if (!lifecycle.riskAcknowledged) {
      throw StateError('Software ephemeral risk has not been acknowledged.');
    }
    if (!gatewaySupported) {
      throw StateError('Software ephemeral MLS provider is unavailable.');
    }
    if (active) {
      throw StateError('A software ephemeral session is already active.');
    }
    final identity = CreateIdentityUseCase(identityGateway)
        .call(notBeforeSlot: notBeforeSlot, notAfterSlot: notAfterSlot);
    try {
      final session = MlsSessionUseCases(sessionGateway).createSession(
        localIdentity: identity,
        peerCertificate: peerCertificate,
        peerLeafSignaturePublicKey: peerLeafSignaturePublicKey,
        trustedRootPublicKey: trustedRootPublicKey,
        predecessorCertificate: predecessorCertificate,
        conversationGeneration: conversationGeneration,
        currentSlot: currentSlot,
        initialEpoch: initialEpoch,
        role: role,
      );
      lifecycle.registerIdentity(identity);
      lifecycle.register(session);
      _identity = identity;
      _session = session;
      return session;
    } on Object {
      identity.dispose();
      rethrow;
    }
  }

  bool get gatewaySupported =>
      sessionGateway.mlsSessionSupported &&
      (sessionGateway is MlsSessionCapabilityPort
          ? (sessionGateway as MlsSessionCapabilityPort).mlsSessionSupported
          : false);

  Uint8List send(Uint8List plaintext) {
    final session = _requireSession();
    return MlsSessionUseCases(sessionGateway)
        .send(session: session, plaintext: Uint8List.fromList(plaintext));
  }

  Uint8List receive(Uint8List wire) {
    final session = _requireSession();
    return MlsSessionUseCases(sessionGateway)
        .receive(session: session, wire: Uint8List.fromList(wire));
  }

  void close() {
    _session = null;
    _identity = null;
    lifecycle.revoke(reason: 'close');
  }

  MlsSessionHandle _requireSession() {
    final session = _session;
    if (session == null || !lifecycle.hasActiveSessions) {
      throw StateError('No software ephemeral session is active.');
    }
    return session;
  }
}
