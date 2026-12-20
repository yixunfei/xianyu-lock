import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_page_state.dart';

mixin PasswordVaultV1PageMutations<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  Future<PasswordVaultV1CommitResult<PasswordVaultV1RollbackDecision>>
  passwordVaultV1RunSerializedCommit({
    required PasswordVaultV1Session expectedSession,
    required String successKey,
    required FutureOr<void> Function(PasswordVaultV1PageMutationLease lease)
    mutate,
    bool Function()? shouldCommit,
    PasswordVaultV1UserStatus Function()? resultStatus,
    String busyKey = 'toolbox.crypto.common.working',
  }) async {
    passwordVaultV1BeginBusy(busyKey);
    try {
      return await passwordVaultV1MutationCoordinator
          .run<PasswordVaultV1CommitResult<PasswordVaultV1RollbackDecision>>(
            capture: () =>
                passwordVaultV1CaptureMutationContext(expectedSession),
            isCurrent: passwordVaultV1IsMutationLeaseCurrent,
            operation: (lease) async {
              await mutate(lease);
              if (shouldCommit?.call() == false) {
                return PasswordVaultV1CommitResult<
                  PasswordVaultV1RollbackDecision
                >.unchanged();
              }
              return passwordVaultV1CommitMutatedSession(lease);
            },
            apply: (lease, result, isCurrent) =>
                passwordVaultV1ApplyCommittedMutation(
                  lease: lease,
                  result: result,
                  isCurrent: isCurrent,
                  successKey: successKey,
                  resultStatus: resultStatus,
                ),
          );
    } finally {
      passwordVaultV1EndBusy();
    }
  }

  @override
  PasswordVaultV1MutationContext<
    PasswordVaultV1Session,
    PasswordVaultV1LocalEntry,
    ToolboxPasswordVaultFileVersion
  >
  passwordVaultV1CaptureMutationContext(
    PasswordVaultV1Session expectedSession,
  ) {
    final entry = passwordVaultV1ActiveEntry;
    final version = passwordVaultV1ActiveVersion;
    if (!mounted ||
        !passwordVaultV1SessionActiveNotifier.value ||
        !identical(passwordVaultV1Session, expectedSession) ||
        entry == null ||
        version == null) {
      throw const PasswordVaultV1MutationStale();
    }
    return PasswordVaultV1MutationContext(
      session: expectedSession,
      entry: entry,
      version: version,
    );
  }

  @override
  bool passwordVaultV1IsMutationLeaseCurrent(
    PasswordVaultV1PageMutationLease lease,
  ) {
    final version = passwordVaultV1ActiveVersion;
    return mounted &&
        passwordVaultV1SessionActiveNotifier.value &&
        identical(passwordVaultV1Session, lease.session) &&
        identical(passwordVaultV1ActiveEntry, lease.entry) &&
        version != null &&
        version.matches(lease.version);
  }

  Future<PasswordVaultV1CommitResult<PasswordVaultV1RollbackDecision>>
  passwordVaultV1CommitMutatedSession(PasswordVaultV1PageMutationLease lease) {
    return passwordVaultV1CommitCoordinator
        .commit<PasswordVaultV1RollbackDecision>(
          commitFile: () async {
            final encrypted = await lease.session
                .serializeEncryptedContainerAsync();
            if (!passwordVaultV1IsMutationLeaseCurrent(lease)) {
              throw const PasswordVaultV1MutationStale();
            }
            return passwordVaultV1Store.write(
              entry: lease.entry,
              encryptedContainer: encrypted,
              expectedVersion: lease.version,
            );
          },
          synchronizeAnchor: (commit) =>
              passwordVaultV1RollbackCoordinator.synchronizeCommitted(
                session: lease.session,
                version: commit.version,
              ),
          isAnchorSynchronized: (decision) =>
              decision.trust == PasswordVaultV1RollbackTrust.trusted,
        );
  }

  void passwordVaultV1ApplyCommittedMutation({
    required PasswordVaultV1PageMutationLease lease,
    required PasswordVaultV1CommitResult<PasswordVaultV1RollbackDecision>
    result,
    required bool isCurrent,
    required String successKey,
    PasswordVaultV1UserStatus Function()? resultStatus,
  }) {
    passwordVaultV1InvalidateSecretAuthorization();
    final rollback = result.anchor;
    final canRetainSession =
        rollback?.trust == PasswordVaultV1RollbackTrust.trusted ||
        rollback?.trust == PasswordVaultV1RollbackTrust.degraded;
    var retainedSession = false;
    if (result.wasUnchanged && isCurrent && mounted) {
      retainedSession = true;
    }
    if (result.fileWasCommitted && isCurrent && canRetainSession && mounted) {
      try {
        final records = lease.session.records();
        passwordVaultV1UpdateState(() {
          passwordVaultV1ActiveVersion = result.fileCommit!.version;
          passwordVaultV1RollbackTrust = rollback!.trust;
          passwordVaultV1Records = records;
        });
        retainedSession = true;
      } on Object {
        retainedSession = false;
      }
    }
    if (!retainedSession) {
      passwordVaultV1LockVault(silent: true);
    }
    final lockedAfterCommit =
        result.fileWasCommitted &&
        result.anchorWasSynchronized &&
        !retainedSession;
    if (resultStatus != null &&
        (result.fileWasCommitted || result.wasUnchanged)) {
      passwordVaultV1ShowUserStatus(
        resultStatus().withWarnings([
          ...passwordVaultV1ErrorMapper.fromCommit(
            result,
            successKey: successKey,
          ),
          if (lockedAfterCommit)
            passwordVaultV1ErrorMapper.committedSessionLocked(),
        ]),
      );
      return;
    }
    passwordVaultV1ShowCommitStatuses(result, successKey: successKey);
    if (lockedAfterCommit) {
      passwordVaultV1ShowUserStatus(
        passwordVaultV1ErrorMapper.committedSessionLocked(),
      );
    }
  }
}
