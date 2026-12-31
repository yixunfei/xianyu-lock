import '../domain/authenticator_extended_v1_import.dart';

enum AuthenticatorExtendedV1ImportStagingState { ready, consumed, cancelled }

enum AuthenticatorExtendedV1ImportLifecycle {
  active,
  inactive,
  hidden,
  paused,
  detached,
}

final class AuthenticatorExtendedV1ImportReview {
  const AuthenticatorExtendedV1ImportReview({
    required this.accepted,
    this.duplicateFound = false,
    this.warning = '',
  });

  final bool accepted;
  final bool duplicateFound;
  final String warning;
}

/// Owns exactly one native seed handle until review/commit resolves.
final class AuthenticatorExtendedV1ImportStaging {
  AuthenticatorExtendedV1ImportStaging({
    required AuthenticatorExtendedV1ImportArtifact artifact,
    required this.createdAt,
    required this.expiresAt,
    this.scannerRouteId = 'manual',
    this.workspaceId = 'unknown',
    this.operationEpoch = 0,
  }) : _artifact = artifact {
    // ignore: prefer_initializing_formals
    if (!createdAt.isBefore(expiresAt) ||
        scannerRouteId.isEmpty ||
        scannerRouteId.length > 128 ||
        workspaceId.isEmpty ||
        workspaceId.length > 128 ||
        operationEpoch < 0) {
      artifact.dispose();
      throw ArgumentError(
        'Invalid Extended Authenticator v1 import staging binding.',
      );
    }
  }

  AuthenticatorExtendedV1ImportArtifact? _artifact;
  final DateTime createdAt;
  final DateTime expiresAt;
  final String scannerRouteId;
  final String workspaceId;
  final int operationEpoch;
  AuthenticatorExtendedV1ImportStagingState _state =
      AuthenticatorExtendedV1ImportStagingState.ready;
  AuthenticatorExtendedV1ImportLifecycle _lifecycle =
      AuthenticatorExtendedV1ImportLifecycle.active;
  AuthenticatorExtendedV1ImportReview? _review;

  AuthenticatorExtendedV1ImportStagingState get state => _state;

  AuthenticatorExtendedV1ImportLifecycle get lifecycle => _lifecycle;

  AuthenticatorExtendedV1ImportReview? get review => _review;

  AuthenticatorExtendedV1ImportMetadata get metadata {
    final artifact = _requireReady();
    return artifact.metadata;
  }

  bool isExpiredAt(DateTime nowUtc) => !nowUtc.isBefore(expiresAt);

  void setLifecycle(AuthenticatorExtendedV1ImportLifecycle lifecycle) {
    _lifecycle = lifecycle;
    if (lifecycle != AuthenticatorExtendedV1ImportLifecycle.active) {
      cancel();
    }
  }

  void setReview(AuthenticatorExtendedV1ImportReview review) {
    _requireReady();
    _review = review;
    if (!review.accepted) {
      cancel();
    }
  }

  bool matchesContext({
    required String workspaceId,
    required int operationEpoch,
    required String scannerRouteId,
  }) =>
      this.workspaceId == workspaceId &&
      this.operationEpoch == operationEpoch &&
      this.scannerRouteId == scannerRouteId &&
      _lifecycle == AuthenticatorExtendedV1ImportLifecycle.active;

  AuthenticatorExtendedV1ImportArtifact consume(DateTime nowUtc) {
    if (isExpiredAt(nowUtc)) {
      cancel();
      throw StateError('Extended Authenticator v1 import staging expired.');
    }
    final artifact = _requireReady();
    _artifact = null;
    _state = AuthenticatorExtendedV1ImportStagingState.consumed;
    return artifact;
  }

  void invalidate() => cancel();

  void cancel() {
    final artifact = _artifact;
    _artifact = null;
    if (_state == AuthenticatorExtendedV1ImportStagingState.ready) {
      _state = AuthenticatorExtendedV1ImportStagingState.cancelled;
    }
    artifact?.dispose();
  }

  AuthenticatorExtendedV1ImportArtifact _requireReady() {
    final artifact = _artifact;
    if (artifact == null ||
        _state != AuthenticatorExtendedV1ImportStagingState.ready) {
      throw StateError('Extended Authenticator v1 import staging is closed.');
    }
    return artifact;
  }
}
