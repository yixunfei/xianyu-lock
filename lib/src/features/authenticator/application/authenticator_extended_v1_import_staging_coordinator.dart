import '../domain/authenticator_extended_v1_import.dart';
import 'authenticator_extended_v1_import_staging.dart';

/// Ensures an unlocked workspace owns at most one pending import handle.
final class AuthenticatorExtendedV1ImportStagingCoordinator {
  AuthenticatorExtendedV1ImportStaging? _active;

  AuthenticatorExtendedV1ImportStaging? get active => _active;

  AuthenticatorExtendedV1ImportStaging begin({
    required AuthenticatorExtendedV1ImportArtifact artifact,
    required DateTime createdAt,
    required DateTime expiresAt,
    required String scannerRouteId,
    required String workspaceId,
    required int operationEpoch,
  }) {
    _active?.cancel();
    final staging = AuthenticatorExtendedV1ImportStaging(
      artifact: artifact,
      createdAt: createdAt,
      expiresAt: expiresAt,
      scannerRouteId: scannerRouteId,
      workspaceId: workspaceId,
      operationEpoch: operationEpoch,
    );
    _active = staging;
    return staging;
  }

  void cancel() {
    _active?.cancel();
    _active = null;
  }

  void onRouteDisposed() => cancel();

  void onWorkspaceLocked() => cancel();

  void onCredentialChanged() => cancel();

  void onRepositoryVersionChanged() => cancel();

  void onOperationEpochChanged(int epoch) {
    final staging = _active;
    if (staging != null && staging.operationEpoch != epoch) cancel();
  }

  void onLifecycleChanged(AuthenticatorExtendedV1ImportLifecycle lifecycle) {
    final staging = _active;
    if (staging == null) return;
    staging.setLifecycle(lifecycle);
    if (staging.state != AuthenticatorExtendedV1ImportStagingState.ready) {
      _active = null;
    }
  }

  void expire(DateTime nowUtc) {
    final staging = _active;
    if (staging != null && staging.isExpiredAt(nowUtc)) cancel();
  }
}
