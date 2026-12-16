import '../domain/conversation_models.dart';
import '../domain/platform_security_capability_models.dart';
import 'runtime_capability_admission.dart';

enum CommunicationDiagnosticAction {
  supportedDevice,
  reopenApplication,
  stopCapture,
  unlockDevice,
  hardwareDevice,
  prepareIdentity,
  repairStorage,
  updateApplication,
  inspectDiagnostics,
}

/// Read-only explanations derived from the same gates used by admission.
/// No free-form platform errors, identifiers or secret material enter reports.
final class CommunicationGateDiagnostic {
  const CommunicationGateDiagnostic(this.gate, this.reason, this.action);

  final SecureCommunicationAdmissionGate gate;
  final String reason;
  final CommunicationDiagnosticAction action;

  String get code => 'communication.${gate.name}.$reason';
}

List<CommunicationGateDiagnostic> communicationGateDiagnostics(
  SecureCommunicationRuntimeAdmission admission,
  SecureCommunicationProfile profile,
) => List.unmodifiable([
  for (final gate in admission.missingGatesFor(profile))
    _explainGate(admission.platform, gate),
]);

CommunicationGateDiagnostic _explainGate(
  SecurePlatformSecuritySnapshot platform,
  SecureCommunicationAdmissionGate gate,
) {
  final primitive = switch (gate) {
    SecureCommunicationAdmissionGate.protectedDisplay =>
      platform.protectedDisplay,
    SecureCommunicationAdmissionGate.nativeSecretHandles =>
      platform.nativeSecretHandles,
    SecureCommunicationAdmissionGate.platformDeviceKeyWrapping =>
      platform.deviceKeyWrapping,
    SecureCommunicationAdmissionGate.platformEncryptedRecordStore =>
      platform.encryptedRecordStore,
    SecureCommunicationAdmissionGate.platformExactRollbackCheckpoint =>
      platform.exactRollbackCheckpoint,
    SecureCommunicationAdmissionGate.nativePairingConfirmation =>
      platform.nativePairingConfirmation,
    _ => null,
  };
  if (primitive != null) {
    final reason = primitive.structurallyValid
        ? primitive.reason
        : SecurePlatformCapabilityReason.protocolRejected;
    return CommunicationGateDiagnostic(gate, reason.wireName, _action(reason));
  }
  if (gate == SecureCommunicationAdmissionGate.releasePlatform) {
    final unsupported =
        platform.platform == SecureCommunicationPlatform.linux ||
        platform.platform == SecureCommunicationPlatform.unsupported;
    return CommunicationGateDiagnostic(
      gate,
      unsupported ? 'platform_unsupported' : 'protocol_rejected',
      unsupported
          ? CommunicationDiagnosticAction.supportedDevice
          : CommunicationDiagnosticAction.inspectDiagnostics,
    );
  }
  if (gate == SecureCommunicationAdmissionGate.identity) {
    return CommunicationGateDiagnostic(
      gate,
      'identity_unavailable',
      CommunicationDiagnosticAction.prepareIdentity,
    );
  }
  return CommunicationGateDiagnostic(
    gate,
    'native_capability_unavailable',
    CommunicationDiagnosticAction.updateApplication,
  );
}

CommunicationDiagnosticAction _action(SecurePlatformCapabilityReason reason) =>
    switch (reason) {
      SecurePlatformCapabilityReason.applicationInactive =>
        CommunicationDiagnosticAction.reopenApplication,
      SecurePlatformCapabilityReason.captureActive =>
        CommunicationDiagnosticAction.stopCapture,
      SecurePlatformCapabilityReason.deviceLocked =>
        CommunicationDiagnosticAction.unlockDevice,
      SecurePlatformCapabilityReason.hardwareBackedRequired ||
      SecurePlatformCapabilityReason.hardwareSecurityLevelSoftware ||
      SecurePlatformCapabilityReason.hardwareSecurityLevelUnknown ||
      SecurePlatformCapabilityReason.strongboxUnavailable ||
      SecurePlatformCapabilityReason.teeUnavailable =>
        CommunicationDiagnosticAction.hardwareDevice,
      SecurePlatformCapabilityReason.platformUnsupported =>
        CommunicationDiagnosticAction.supportedDevice,
      SecurePlatformCapabilityReason.identityNotReopened ||
      SecurePlatformCapabilityReason.identityReopenFailed =>
        CommunicationDiagnosticAction.prepareIdentity,
      SecurePlatformCapabilityReason.credentialStorageUnavailable ||
      SecurePlatformCapabilityReason.rollbackCheckpointUnavailable ||
      SecurePlatformCapabilityReason.rollbackCheckpointProbeFailed ||
      SecurePlatformCapabilityReason.encryptedStoreNotAttempted ||
      SecurePlatformCapabilityReason.encryptedStoreProbeFailed =>
        CommunicationDiagnosticAction.repairStorage,
      SecurePlatformCapabilityReason.nativeCoreUnavailable ||
      SecurePlatformCapabilityReason.notIntegrated ||
      SecurePlatformCapabilityReason.pluginUnavailable =>
        CommunicationDiagnosticAction.updateApplication,
      _ => CommunicationDiagnosticAction.inspectDiagnostics,
    };
