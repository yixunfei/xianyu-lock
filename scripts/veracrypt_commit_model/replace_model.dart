import 'in_place_model.dart';

enum ReplaceState {
  dirty,
  staging,
  stagedDurableVerified,
  prepared,
  published,
  parentDurable,
  reopenedVerified,
  finalized,
  cleanupPending,
  clean,
}

enum ReplaceEvent {
  beginStaging,
  persistStagedVerified,
  cancelStaging,
  persistPrepared,
  publishAtomicReplace,
  persistParentDurable,
  verifyReopened,
  persistFinalized,
  persistCleanupIntent,
  cleanupSucceeded,
  cleanupFailed,
  frontendCancel,
}

enum ReplaceTargetImage { oldImage, newImage, other, unreadable, missing }

enum StagedImage { verifiedCandidate, missing, other, unreadable }

enum ReplaceRecoveryAction {
  openClean,
  resumeStaging,
  publishStaged,
  persistParentDurable,
  verifyReopened,
  persistFinalized,
  persistCleanupIntent,
  cleanupStaged,
  recoveryBlocked,
}

enum ReplaceRecoveryBlockCause {
  cleanStateHasJournal,
  cleanStateHasManifest,
  cleanStateHasStagedArtifact,
  cleanStateHasCleanupDisposition,
  missingCleanupDisposition,
  invalidCleanupDisposition,
  unexpectedCleanupDisposition,
  missingJournal,
  missingManifest,
  invalidManifest,
  parentBindingInvalid,
  unsafeStagedImage,
  unsafeTargetImage,
  stagedCandidateMissing,
  targetStateMismatch,
}

CommitState projectReplaceState(ReplaceState state) => switch (state) {
  ReplaceState.dirty => CommitState.dirty,
  ReplaceState.staging ||
  ReplaceState.stagedDurableVerified => CommitState.preparing,
  ReplaceState.prepared => CommitState.prepared,
  ReplaceState.published || ReplaceState.parentDurable => CommitState.applying,
  ReplaceState.reopenedVerified => CommitState.baseDurable,
  ReplaceState.finalized => CommitState.finalized,
  ReplaceState.cleanupPending => CommitState.cleanupPending,
  ReplaceState.clean => CommitState.clean,
};

final class ReplaceTransitionContext {
  const ReplaceTransitionContext({
    this.stagedDurableVerified = true,
    this.stagingCleanupSucceeded = true,
    this.preparedEvidenceComplete = true,
    this.atomicReplaceCompleted = true,
    this.parentDurableSyncCompleted = true,
    this.reopenedVersionBound = true,
    this.finalizedMarkerDurable = true,
    this.cleanupIntent = const CleanupIntentEvidence.complete(),
    this.cleanupCompletion = const CleanupCompletionEvidence.complete(),
  });

  final bool stagedDurableVerified;
  final bool stagingCleanupSucceeded;
  final bool preparedEvidenceComplete;
  final bool atomicReplaceCompleted;
  final bool parentDurableSyncCompleted;
  final bool reopenedVersionBound;
  final bool finalizedMarkerDurable;
  final CleanupIntentEvidence cleanupIntent;
  final CleanupCompletionEvidence cleanupCompletion;
}

final class ReplaceTransitionResult {
  const ReplaceTransitionResult.accepted(this.state) : accepted = true;

  const ReplaceTransitionResult.rejected(this.state) : accepted = false;

  final ReplaceState state;
  final bool accepted;
}

final class ReplaceRecoveryObservation {
  const ReplaceRecoveryObservation({
    required this.state,
    required this.journalPresent,
    required this.manifestPresent,
    required this.manifestValid,
    required this.parentBindingValid,
    required this.stagedImage,
    required this.targetImage,
    required this.cleanupDisposition,
  });

  final ReplaceState state;
  final bool journalPresent;
  final bool manifestPresent;
  final bool manifestValid;
  final bool parentBindingValid;
  final StagedImage stagedImage;
  final ReplaceTargetImage targetImage;
  final CleanupDispositionProof cleanupDisposition;
}

final class ReplaceRecoveryDecision {
  const ReplaceRecoveryDecision.proceed(this.action)
    : cause = null,
      originalState = null,
      deletesRecoveryArtifacts = false;

  const ReplaceRecoveryDecision.blocked({
    required ReplaceRecoveryBlockCause this.cause,
    required ReplaceState this.originalState,
  }) : action = ReplaceRecoveryAction.recoveryBlocked,
       deletesRecoveryArtifacts = false;

  final ReplaceRecoveryAction action;
  final ReplaceRecoveryBlockCause? cause;
  final ReplaceState? originalState;
  final bool deletesRecoveryArtifacts;
}

ReplaceTransitionResult applyReplaceTransition(
  ReplaceState state,
  ReplaceEvent event,
  ReplaceTransitionContext context,
) {
  final next = switch ((state, event)) {
    (ReplaceState.dirty, ReplaceEvent.beginStaging) => ReplaceState.staging,
    (ReplaceState.staging, ReplaceEvent.persistStagedVerified)
        when context.stagedDurableVerified =>
      ReplaceState.stagedDurableVerified,
    (ReplaceState.staging, ReplaceEvent.cancelStaging) =>
      context.stagingCleanupSucceeded
          ? ReplaceState.dirty
          : ReplaceState.staging,
    (ReplaceState.stagedDurableVerified, ReplaceEvent.cancelStaging) =>
      context.stagingCleanupSucceeded
          ? ReplaceState.dirty
          : ReplaceState.stagedDurableVerified,
    (ReplaceState.stagedDurableVerified, ReplaceEvent.persistPrepared)
        when context.preparedEvidenceComplete =>
      ReplaceState.prepared,
    (ReplaceState.prepared, ReplaceEvent.publishAtomicReplace)
        when context.atomicReplaceCompleted =>
      ReplaceState.published,
    (ReplaceState.published, ReplaceEvent.persistParentDurable)
        when context.parentDurableSyncCompleted =>
      ReplaceState.parentDurable,
    (ReplaceState.parentDurable, ReplaceEvent.verifyReopened)
        when context.reopenedVersionBound =>
      ReplaceState.reopenedVerified,
    (ReplaceState.reopenedVerified, ReplaceEvent.persistFinalized)
        when context.finalizedMarkerDurable =>
      ReplaceState.finalized,
    (ReplaceState.finalized, ReplaceEvent.persistCleanupIntent)
        when context.cleanupIntent.isComplete =>
      ReplaceState.cleanupPending,
    (ReplaceState.cleanupPending, ReplaceEvent.cleanupSucceeded)
        when context.cleanupCompletion.isComplete =>
      ReplaceState.clean,
    (ReplaceState.cleanupPending, ReplaceEvent.cleanupFailed) =>
      ReplaceState.cleanupPending,
    (_, ReplaceEvent.frontendCancel) when _isReplaceIntentDurable(state) =>
      state,
    _ => null,
  };
  return next == null
      ? ReplaceTransitionResult.rejected(state)
      : ReplaceTransitionResult.accepted(next);
}

ReplaceRecoveryDecision recoverReplace(ReplaceRecoveryObservation observation) {
  if (observation.state == ReplaceState.clean) {
    return _recoverCleanReplace(observation);
  }
  if (observation.state == ReplaceState.cleanupPending) {
    return _recoverReplaceCleanupDisposition(observation);
  }
  if (observation.cleanupDisposition.present) {
    return _blockReplaceRecovery(
      observation,
      ReplaceRecoveryBlockCause.unexpectedCleanupDisposition,
    );
  }
  final commonBlock = _commonReplaceBlockCause(observation);
  if (commonBlock != null) {
    return _blockReplaceRecovery(observation, commonBlock);
  }

  final stagedVerified =
      observation.stagedImage == StagedImage.verifiedCandidate;
  final stagedSafe =
      stagedVerified || observation.stagedImage == StagedImage.missing;
  final targetOld = observation.targetImage == ReplaceTargetImage.oldImage;
  final targetNew = observation.targetImage == ReplaceTargetImage.newImage;
  return switch (observation.state) {
    ReplaceState.dirty ||
    ReplaceState.staging ||
    ReplaceState.stagedDurableVerified =>
      targetOld && stagedSafe
          ? const ReplaceRecoveryDecision.proceed(
              ReplaceRecoveryAction.resumeStaging,
            )
          : _blockReplaceRecovery(
              observation,
              ReplaceRecoveryBlockCause.targetStateMismatch,
            ),
    ReplaceState.prepared || ReplaceState.published =>
      targetOld
          ? stagedVerified
                ? const ReplaceRecoveryDecision.proceed(
                    ReplaceRecoveryAction.publishStaged,
                  )
                : _blockReplaceRecovery(
                    observation,
                    ReplaceRecoveryBlockCause.stagedCandidateMissing,
                  )
          : targetNew && stagedSafe
          ? const ReplaceRecoveryDecision.proceed(
              ReplaceRecoveryAction.persistParentDurable,
            )
          : _blockReplaceRecovery(
              observation,
              ReplaceRecoveryBlockCause.targetStateMismatch,
            ),
    ReplaceState.parentDurable => _proceedIfTargetNew(
      observation,
      stagedSafe,
      targetNew,
      ReplaceRecoveryAction.verifyReopened,
    ),
    ReplaceState.reopenedVerified => _proceedIfTargetNew(
      observation,
      stagedSafe,
      targetNew,
      ReplaceRecoveryAction.persistFinalized,
    ),
    ReplaceState.finalized => _proceedIfTargetNew(
      observation,
      stagedSafe,
      targetNew,
      ReplaceRecoveryAction.persistCleanupIntent,
    ),
    ReplaceState.cleanupPending => throw StateError(
      'CleanupPending must use its durable disposition path.',
    ),
    ReplaceState.clean => const ReplaceRecoveryDecision.proceed(
      ReplaceRecoveryAction.openClean,
    ),
  };
}

ReplaceRecoveryDecision _recoverCleanReplace(
  ReplaceRecoveryObservation observation,
) {
  if (observation.journalPresent) {
    return _blockReplaceRecovery(
      observation,
      ReplaceRecoveryBlockCause.cleanStateHasJournal,
    );
  }
  if (observation.manifestPresent) {
    return _blockReplaceRecovery(
      observation,
      ReplaceRecoveryBlockCause.cleanStateHasManifest,
    );
  }
  if (observation.stagedImage != StagedImage.missing) {
    return _blockReplaceRecovery(
      observation,
      ReplaceRecoveryBlockCause.cleanStateHasStagedArtifact,
    );
  }
  return observation.cleanupDisposition.present
      ? _blockReplaceRecovery(
          observation,
          ReplaceRecoveryBlockCause.cleanStateHasCleanupDisposition,
        )
      : const ReplaceRecoveryDecision.proceed(ReplaceRecoveryAction.openClean);
}

ReplaceRecoveryDecision _recoverReplaceCleanupDisposition(
  ReplaceRecoveryObservation observation,
) {
  if (!observation.cleanupDisposition.present) {
    return _blockReplaceRecovery(
      observation,
      ReplaceRecoveryBlockCause.missingCleanupDisposition,
    );
  }
  if (!observation.cleanupDisposition.isValid) {
    return _blockReplaceRecovery(
      observation,
      ReplaceRecoveryBlockCause.invalidCleanupDisposition,
    );
  }
  return const ReplaceRecoveryDecision.proceed(
    ReplaceRecoveryAction.cleanupStaged,
  );
}

ReplaceRecoveryBlockCause? _commonReplaceBlockCause(
  ReplaceRecoveryObservation observation,
) {
  if (!observation.journalPresent) {
    return ReplaceRecoveryBlockCause.missingJournal;
  }
  if (!observation.manifestPresent) {
    return ReplaceRecoveryBlockCause.missingManifest;
  }
  if (!observation.manifestValid) {
    return ReplaceRecoveryBlockCause.invalidManifest;
  }
  if (!observation.parentBindingValid) {
    return ReplaceRecoveryBlockCause.parentBindingInvalid;
  }
  if (observation.stagedImage == StagedImage.other ||
      observation.stagedImage == StagedImage.unreadable) {
    return ReplaceRecoveryBlockCause.unsafeStagedImage;
  }
  if (observation.targetImage == ReplaceTargetImage.other ||
      observation.targetImage == ReplaceTargetImage.unreadable ||
      observation.targetImage == ReplaceTargetImage.missing) {
    return ReplaceRecoveryBlockCause.unsafeTargetImage;
  }
  return null;
}

ReplaceRecoveryDecision _proceedIfTargetNew(
  ReplaceRecoveryObservation observation,
  bool stagedSafe,
  bool targetNew,
  ReplaceRecoveryAction action,
) => targetNew && stagedSafe
    ? ReplaceRecoveryDecision.proceed(action)
    : _blockReplaceRecovery(
        observation,
        ReplaceRecoveryBlockCause.targetStateMismatch,
      );

ReplaceRecoveryDecision _blockReplaceRecovery(
  ReplaceRecoveryObservation observation,
  ReplaceRecoveryBlockCause cause,
) => ReplaceRecoveryDecision.blocked(
  cause: cause,
  originalState: observation.state,
);

bool _isReplaceIntentDurable(ReplaceState state) => switch (state) {
  ReplaceState.prepared ||
  ReplaceState.published ||
  ReplaceState.parentDurable ||
  ReplaceState.reopenedVerified ||
  ReplaceState.finalized ||
  ReplaceState.cleanupPending => true,
  ReplaceState.dirty ||
  ReplaceState.staging ||
  ReplaceState.stagedDurableVerified ||
  ReplaceState.clean => false,
};
