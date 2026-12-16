import '../../../features/veracrypt/infrastructure/access/veracrypt_container_access.dart';
import '../../../features/veracrypt/infrastructure/management/veracrypt_management_recovery.dart';
import '../../../features/veracrypt/infrastructure/management/veracrypt_mutation_journal_models.dart';
import 'veracrypt_container_access.dart';

enum VeraCryptManagementAdmissionFailure {
  nativeChannelUnavailable,
  writableLeaseOpenFailed,
  identityCaptureFailed,
  journalUnsafeOrDamaged,
}

extension VeraCryptManagementAdmissionFailurePresentation
    on VeraCryptManagementAdmissionFailure {
  String get l10nKey => switch (this) {
    VeraCryptManagementAdmissionFailure.nativeChannelUnavailable =>
      'toolbox.crypto.veracrypt.management.admission.native_unavailable',
    VeraCryptManagementAdmissionFailure.writableLeaseOpenFailed =>
      'toolbox.crypto.veracrypt.management.admission.lease_open_failed',
    VeraCryptManagementAdmissionFailure.identityCaptureFailed =>
      'toolbox.crypto.veracrypt.management.admission.identity_failed',
    VeraCryptManagementAdmissionFailure.journalUnsafeOrDamaged =>
      'toolbox.crypto.veracrypt.management.admission.journal_unsafe',
  };
}

enum VeraCryptManagementAdmissionStage { identityCapture, journalInspection }

typedef VeraCryptManagementIdentityCapture =
    Future<ToolboxVeraCryptContainerIdentity> Function(String containerPath);

typedef VeraCryptManagementPendingLookup =
    Future<ToolboxVeraCryptPendingMutationQuery> Function(
      ToolboxVeraCryptContainerIdentity identity,
    );

final class VeraCryptManagementAdmission {
  const VeraCryptManagementAdmission({
    required this.writeCapability,
    this.pendingCount = 0,
    this.failure,
  }) : assert(pendingCount >= 0),
       assert(
         failure == null ||
             writeCapability !=
                 VeraCryptContainerWriteCapability.nativeStableHandleLease,
         'A failed admission cannot retain in-place write capability.',
       );

  final VeraCryptContainerWriteCapability writeCapability;
  final int pendingCount;
  final VeraCryptManagementAdmissionFailure? failure;
}

Future<VeraCryptManagementAdmission> inspectVeraCryptManagementAdmission({
  required String containerPath,
  required VeraCryptContainerWriteCapability writeCapability,
  required VeraCryptManagementIdentityCapture captureIdentity,
  required VeraCryptManagementPendingLookup listPending,
}) async {
  if (!writeCapability.allowsInPlaceWrite) {
    return VeraCryptManagementAdmission(writeCapability: writeCapability);
  }

  late final ToolboxVeraCryptContainerIdentity identity;
  try {
    identity = await captureIdentity(containerPath);
  } on Object catch (error) {
    return _failedAdmission(
      classifyVeraCryptManagementAdmissionFailure(
        error,
        stage: VeraCryptManagementAdmissionStage.identityCapture,
      ),
    );
  }

  try {
    final pending = await listPending(identity);
    if (pending.hasUninspectableJournals) {
      return _failedAdmission(
        VeraCryptManagementAdmissionFailure.journalUnsafeOrDamaged,
      );
    }
    return VeraCryptManagementAdmission(
      writeCapability: writeCapability,
      pendingCount: pending.pending.length,
    );
  } on Object catch (error) {
    return _failedAdmission(
      classifyVeraCryptManagementAdmissionFailure(
        error,
        stage: VeraCryptManagementAdmissionStage.journalInspection,
      ),
    );
  }
}

VeraCryptManagementAdmissionFailure classifyVeraCryptManagementAdmissionFailure(
  Object error, {
  required VeraCryptManagementAdmissionStage stage,
}) {
  if (stage == VeraCryptManagementAdmissionStage.journalInspection) {
    return VeraCryptManagementAdmissionFailure.journalUnsafeOrDamaged;
  }
  if (error is VeraCryptContainerAccessException) {
    return switch (error.code) {
      'unavailable' =>
        VeraCryptManagementAdmissionFailure.nativeChannelUnavailable,
      'open_failed' || 'busy' || 'unsafe_path' =>
        VeraCryptManagementAdmissionFailure.writableLeaseOpenFailed,
      _ => VeraCryptManagementAdmissionFailure.identityCaptureFailed,
    };
  }
  return VeraCryptManagementAdmissionFailure.identityCaptureFailed;
}

VeraCryptManagementAdmission _failedAdmission(
  VeraCryptManagementAdmissionFailure failure,
) {
  return VeraCryptManagementAdmission(
    writeCapability: VeraCryptContainerWriteCapability.none,
    failure: failure,
  );
}
