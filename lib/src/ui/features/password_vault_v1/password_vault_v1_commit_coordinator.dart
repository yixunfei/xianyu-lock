import '../../../features/password_vault/infrastructure/password_vault_v1_store.dart';

enum PasswordVaultV1CommitStage {
  unchanged,
  prepared,
  fileCommitted,
  anchorSynchronized,
}

final class PasswordVaultV1CommitResult<TAnchor> {
  const PasswordVaultV1CommitResult._({
    required this.stage,
    this.fileCommit,
    this.anchor,
    this.failure,
  });

  factory PasswordVaultV1CommitResult.preparedFailure(Object failure) {
    return PasswordVaultV1CommitResult<TAnchor>._(
      stage: PasswordVaultV1CommitStage.prepared,
      failure: failure,
    );
  }

  factory PasswordVaultV1CommitResult.unchanged() {
    return PasswordVaultV1CommitResult<TAnchor>._(
      stage: PasswordVaultV1CommitStage.unchanged,
    );
  }

  factory PasswordVaultV1CommitResult.fileCommitted({
    required PasswordVaultV1FileCommitResult fileCommit,
    TAnchor? anchor,
    Object? failure,
  }) {
    return PasswordVaultV1CommitResult<TAnchor>._(
      stage: PasswordVaultV1CommitStage.fileCommitted,
      fileCommit: fileCommit,
      anchor: anchor,
      failure: failure,
    );
  }

  factory PasswordVaultV1CommitResult.anchorSynchronized({
    required PasswordVaultV1FileCommitResult fileCommit,
    required TAnchor anchor,
  }) {
    return PasswordVaultV1CommitResult<TAnchor>._(
      stage: PasswordVaultV1CommitStage.anchorSynchronized,
      fileCommit: fileCommit,
      anchor: anchor,
    );
  }

  final PasswordVaultV1CommitStage stage;
  final PasswordVaultV1FileCommitResult? fileCommit;
  final TAnchor? anchor;
  final Object? failure;

  bool get wasUnchanged => stage == PasswordVaultV1CommitStage.unchanged;

  bool get fileWasCommitted =>
      stage == PasswordVaultV1CommitStage.fileCommitted ||
      stage == PasswordVaultV1CommitStage.anchorSynchronized;

  bool get anchorWasSynchronized =>
      stage == PasswordVaultV1CommitStage.anchorSynchronized;
}

final class PasswordVaultV1CommitCoordinator {
  const PasswordVaultV1CommitCoordinator();

  Future<PasswordVaultV1CommitResult<TAnchor>> commit<TAnchor>({
    required Future<PasswordVaultV1FileCommitResult> Function() commitFile,
    required Future<TAnchor> Function(PasswordVaultV1FileCommitResult commit)
    synchronizeAnchor,
    required bool Function(TAnchor anchor) isAnchorSynchronized,
  }) async {
    late final PasswordVaultV1FileCommitResult committed;
    try {
      committed = await commitFile();
    } on Object catch (error) {
      return PasswordVaultV1CommitResult<TAnchor>.preparedFailure(error);
    }

    try {
      final anchor = await synchronizeAnchor(committed);
      if (isAnchorSynchronized(anchor)) {
        return PasswordVaultV1CommitResult<TAnchor>.anchorSynchronized(
          fileCommit: committed,
          anchor: anchor,
        );
      }
      return PasswordVaultV1CommitResult<TAnchor>.fileCommitted(
        fileCommit: committed,
        anchor: anchor,
      );
    } on Object catch (error) {
      return PasswordVaultV1CommitResult<TAnchor>.fileCommitted(
        fileCommit: committed,
        failure: error,
      );
    }
  }
}
