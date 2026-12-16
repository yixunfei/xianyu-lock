enum CommitState {
  clean,
  dirty,
  workspaceCleanupPending,
  preparing,
  prepared,
  applying,
  baseDurable,
  finalized,
  cleanupPending,
}

enum TransitionEvent {
  publishWorkspaceDurableEdit,
  beginPreparing,
  cancelPreparing,
  persistPrepared,
  beginApplying,
  persistBaseDurable,
  persistFinalized,
  cleanupSucceeded,
  cleanupFailed,
  persistCleanupIntent,
  frontendCancel,
}

enum CommitUnitImage { before, after, other, unreadable }

enum RecoveryAction {
  openClean,
  resumeDirty,
  rollForward,
  persistFinalized,
  persistCleanupIntent,
  cleanupWorkspaceJournal,
  cleanupJournal,
  recoveryBlocked,
}

enum RecoveryBlockCause {
  cleanStateHasJournal,
  cleanStateHasManifest,
  cleanStateHasCommitUnits,
  cleanStateHasCleanupDisposition,
  missingCleanupDisposition,
  invalidCleanupDisposition,
  unexpectedCleanupDisposition,
  missingJournal,
  missingManifest,
  invalidManifest,
  sourceBindingInvalid,
  unsafeCommitUnit,
  dependencyConflict,
  stateUnitMismatch,
}

final class PreparedEvidence {
  const PreparedEvidence({
    required this.commitUnitsPresent,
    required this.journalPreallocated,
    required this.journalFlushed,
    required this.journalReadBackAuthenticated,
    required this.preparedMarkerDurable,
    required this.sourceBindingValid,
    required this.dependenciesValid,
  });

  const PreparedEvidence.complete()
    : commitUnitsPresent = true,
      journalPreallocated = true,
      journalFlushed = true,
      journalReadBackAuthenticated = true,
      preparedMarkerDurable = true,
      sourceBindingValid = true,
      dependenciesValid = true;

  final bool commitUnitsPresent;
  final bool journalPreallocated;
  final bool journalFlushed;
  final bool journalReadBackAuthenticated;
  final bool preparedMarkerDurable;
  final bool sourceBindingValid;
  final bool dependenciesValid;

  bool get isComplete =>
      commitUnitsPresent &&
      journalPreallocated &&
      journalFlushed &&
      journalReadBackAuthenticated &&
      preparedMarkerDurable &&
      sourceBindingValid &&
      dependenciesValid;
}

final class WorkspacePublicationEvidence {
  const WorkspacePublicationEvidence({
    required this.cowRecordDurable,
    required this.commitMarkerDurable,
    required this.readBackAuthenticated,
  });

  const WorkspacePublicationEvidence.complete()
    : cowRecordDurable = true,
      commitMarkerDurable = true,
      readBackAuthenticated = true;

  final bool cowRecordDurable;
  final bool commitMarkerDurable;
  final bool readBackAuthenticated;

  bool get isComplete =>
      cowRecordDurable && commitMarkerDurable && readBackAuthenticated;
}

final class BaseDurableEvidence {
  const BaseDurableEvidence({
    required this.allUnitsAfter,
    required this.durableBarrierCompleted,
    required this.flushReadBackVerified,
    required this.baseDurableMarkerDurable,
  });

  const BaseDurableEvidence.complete()
    : allUnitsAfter = true,
      durableBarrierCompleted = true,
      flushReadBackVerified = true,
      baseDurableMarkerDurable = true;

  final bool allUnitsAfter;
  final bool durableBarrierCompleted;
  final bool flushReadBackVerified;
  final bool baseDurableMarkerDurable;

  bool get isComplete =>
      allUnitsAfter &&
      durableBarrierCompleted &&
      flushReadBackVerified &&
      baseDurableMarkerDurable;
}

final class CleanupDispositionProof {
  const CleanupDispositionProof({
    required this.present,
    required this.authenticated,
    required this.transactionAndGenerationBound,
    required this.cleanupKindBound,
    required this.containerAndParentBound,
    required this.ownedArtifactSetExact,
    required this.baseContainerExcluded,
    required this.dispositionSelfExcluded,
  });

  const CleanupDispositionProof.absent()
    : present = false,
      authenticated = false,
      transactionAndGenerationBound = false,
      cleanupKindBound = false,
      containerAndParentBound = false,
      ownedArtifactSetExact = false,
      baseContainerExcluded = false,
      dispositionSelfExcluded = false;

  const CleanupDispositionProof.presentInvalid()
    : present = true,
      authenticated = false,
      transactionAndGenerationBound = false,
      cleanupKindBound = false,
      containerAndParentBound = false,
      ownedArtifactSetExact = false,
      baseContainerExcluded = false,
      dispositionSelfExcluded = false;

  const CleanupDispositionProof.complete()
    : present = true,
      authenticated = true,
      transactionAndGenerationBound = true,
      cleanupKindBound = true,
      containerAndParentBound = true,
      ownedArtifactSetExact = true,
      baseContainerExcluded = true,
      dispositionSelfExcluded = true;

  final bool present;
  final bool authenticated;
  final bool transactionAndGenerationBound;
  final bool cleanupKindBound;
  final bool containerAndParentBound;
  final bool ownedArtifactSetExact;
  final bool baseContainerExcluded;
  final bool dispositionSelfExcluded;

  bool get isValid =>
      present &&
      authenticated &&
      transactionAndGenerationBound &&
      cleanupKindBound &&
      containerAndParentBound &&
      ownedArtifactSetExact &&
      baseContainerExcluded &&
      dispositionSelfExcluded;
}

final class WorkspaceDiscardEvidence {
  const WorkspaceDiscardEvidence({
    required this.cleanupDispositionWritten,
    required this.cleanupDispositionDurable,
    required this.cleanupDispositionProof,
    required this.externallyConfirmedWrites,
    required this.externalSessionDisconnected,
    required this.lossScopeConfirmed,
  });

  const WorkspaceDiscardEvidence.complete()
    : cleanupDispositionWritten = true,
      cleanupDispositionDurable = true,
      cleanupDispositionProof = const CleanupDispositionProof.complete(),
      externallyConfirmedWrites = false,
      externalSessionDisconnected = false,
      lossScopeConfirmed = false;

  final bool cleanupDispositionWritten;
  final bool cleanupDispositionDurable;
  final CleanupDispositionProof cleanupDispositionProof;
  final bool externallyConfirmedWrites;
  final bool externalSessionDisconnected;
  final bool lossScopeConfirmed;

  bool get isAuthorized =>
      !externallyConfirmedWrites ||
      (externalSessionDisconnected && lossScopeConfirmed);

  bool get isReady =>
      cleanupDispositionWritten &&
      cleanupDispositionDurable &&
      cleanupDispositionProof.isValid &&
      isAuthorized;
}

final class CleanupIntentEvidence {
  const CleanupIntentEvidence({
    required this.dispositionWritten,
    required this.dispositionDurable,
    required this.dispositionProof,
  });

  const CleanupIntentEvidence.complete()
    : dispositionWritten = true,
      dispositionDurable = true,
      dispositionProof = const CleanupDispositionProof.complete();

  final bool dispositionWritten;
  final bool dispositionDurable;
  final CleanupDispositionProof dispositionProof;

  bool get isComplete =>
      dispositionWritten && dispositionDurable && dispositionProof.isValid;
}

final class CleanupCompletionEvidence {
  const CleanupCompletionEvidence({
    required this.ownedArtifactsAbsent,
    required this.keyMaterialReleased,
    required this.parentDurable,
    required this.absenceReadBackVerified,
    required this.cleanStateAndDispositionRetirementAtomic,
    required this.controlRecordParentDurable,
    required this.controlRecordReadBackVerified,
  });

  const CleanupCompletionEvidence.complete()
    : ownedArtifactsAbsent = true,
      keyMaterialReleased = true,
      parentDurable = true,
      absenceReadBackVerified = true,
      cleanStateAndDispositionRetirementAtomic = true,
      controlRecordParentDurable = true,
      controlRecordReadBackVerified = true;

  final bool ownedArtifactsAbsent;
  final bool keyMaterialReleased;
  final bool parentDurable;
  final bool absenceReadBackVerified;
  final bool cleanStateAndDispositionRetirementAtomic;
  final bool controlRecordParentDurable;
  final bool controlRecordReadBackVerified;

  bool get isComplete =>
      ownedArtifactsAbsent &&
      keyMaterialReleased &&
      parentDurable &&
      absenceReadBackVerified &&
      cleanStateAndDispositionRetirementAtomic &&
      controlRecordParentDurable &&
      controlRecordReadBackVerified;
}

final class TransitionContext {
  const TransitionContext({
    this.workspacePublication = const WorkspacePublicationEvidence.complete(),
    this.prepared = const PreparedEvidence.complete(),
    this.baseDurable = const BaseDurableEvidence.complete(),
    this.workspaceDiscard = const WorkspaceDiscardEvidence.complete(),
    this.finalizedCleanupIntent = const CleanupIntentEvidence.complete(),
    this.cleanupCompletion = const CleanupCompletionEvidence.complete(),
    this.preparationCleanupSucceeded = true,
    this.finalizedMarkerDurable = true,
  });

  final WorkspacePublicationEvidence workspacePublication;
  final PreparedEvidence prepared;
  final BaseDurableEvidence baseDurable;
  final WorkspaceDiscardEvidence workspaceDiscard;
  final CleanupIntentEvidence finalizedCleanupIntent;
  final CleanupCompletionEvidence cleanupCompletion;
  final bool preparationCleanupSucceeded;
  final bool finalizedMarkerDurable;
}

final class TransitionResult {
  const TransitionResult.accepted(this.state) : accepted = true;

  const TransitionResult.rejected(this.state) : accepted = false;

  final CommitState state;
  final bool accepted;
}

final class RecoveryObservation {
  const RecoveryObservation({
    required this.state,
    required this.journalPresent,
    required this.manifestPresent,
    required this.manifestValid,
    required this.units,
    required this.sourceBindingValid,
    required this.dependenciesValid,
    required this.cleanupDisposition,
  });

  final CommitState state;
  final bool journalPresent;
  final bool manifestPresent;
  final bool manifestValid;
  final List<CommitUnitImage> units;
  final bool sourceBindingValid;
  final bool dependenciesValid;
  final CleanupDispositionProof cleanupDisposition;
}

final class RecoveryDecision {
  const RecoveryDecision.proceed(this.action)
    : cause = null,
      originalState = null,
      deletesJournal = false,
      deletesManifest = false;

  const RecoveryDecision.blocked({
    required RecoveryBlockCause this.cause,
    required CommitState this.originalState,
  }) : action = RecoveryAction.recoveryBlocked,
       deletesJournal = false,
       deletesManifest = false;

  final RecoveryAction action;
  final RecoveryBlockCause? cause;
  final CommitState? originalState;
  final bool deletesJournal;
  final bool deletesManifest;
}

TransitionResult applyInPlaceTransition(
  CommitState state,
  TransitionEvent event,
  TransitionContext context,
) {
  final next = switch ((state, event)) {
    (CommitState.clean, TransitionEvent.publishWorkspaceDurableEdit)
        when context.workspacePublication.isComplete =>
      CommitState.dirty,
    (CommitState.dirty, TransitionEvent.beginPreparing) =>
      CommitState.preparing,
    (CommitState.dirty, TransitionEvent.persistCleanupIntent)
        when context.workspaceDiscard.isReady =>
      CommitState.workspaceCleanupPending,
    (CommitState.workspaceCleanupPending, TransitionEvent.cleanupSucceeded)
        when context.cleanupCompletion.isComplete =>
      CommitState.clean,
    (CommitState.workspaceCleanupPending, TransitionEvent.cleanupFailed) =>
      CommitState.workspaceCleanupPending,
    (CommitState.workspaceCleanupPending, TransitionEvent.frontendCancel) =>
      CommitState.workspaceCleanupPending,
    (CommitState.preparing, TransitionEvent.cancelPreparing) =>
      context.preparationCleanupSucceeded
          ? CommitState.dirty
          : CommitState.preparing,
    (CommitState.preparing, TransitionEvent.persistPrepared)
        when context.prepared.isComplete =>
      CommitState.prepared,
    (CommitState.prepared, TransitionEvent.beginApplying) =>
      CommitState.applying,
    (CommitState.applying, TransitionEvent.persistBaseDurable)
        when context.baseDurable.isComplete =>
      CommitState.baseDurable,
    (CommitState.baseDurable, TransitionEvent.persistFinalized)
        when context.finalizedMarkerDurable =>
      CommitState.finalized,
    (CommitState.finalized, TransitionEvent.persistCleanupIntent)
        when context.finalizedCleanupIntent.isComplete =>
      CommitState.cleanupPending,
    (CommitState.cleanupPending, TransitionEvent.cleanupSucceeded)
        when context.cleanupCompletion.isComplete =>
      CommitState.clean,
    (CommitState.cleanupPending, TransitionEvent.cleanupFailed) =>
      CommitState.cleanupPending,
    (_, TransitionEvent.frontendCancel) when _isAtOrAfterPrepared(state) =>
      state,
    _ => null,
  };
  return next == null
      ? TransitionResult.rejected(state)
      : TransitionResult.accepted(next);
}

RecoveryDecision recoverInPlace(RecoveryObservation observation) {
  if (observation.state == CommitState.clean) {
    if (observation.journalPresent) {
      return _blockRecovery(
        observation,
        RecoveryBlockCause.cleanStateHasJournal,
      );
    }
    if (observation.manifestPresent) {
      return _blockRecovery(
        observation,
        RecoveryBlockCause.cleanStateHasManifest,
      );
    }
    if (observation.units.isNotEmpty) {
      return _blockRecovery(
        observation,
        RecoveryBlockCause.cleanStateHasCommitUnits,
      );
    }
    return observation.cleanupDisposition.present
        ? _blockRecovery(
            observation,
            RecoveryBlockCause.cleanStateHasCleanupDisposition,
          )
        : const RecoveryDecision.proceed(RecoveryAction.openClean);
  }
  if (observation.state == CommitState.workspaceCleanupPending) {
    return _recoverCleanupDisposition(
      observation,
      RecoveryAction.cleanupWorkspaceJournal,
    );
  }
  if (observation.state == CommitState.cleanupPending) {
    return _recoverCleanupDisposition(
      observation,
      RecoveryAction.cleanupJournal,
    );
  }
  if (observation.cleanupDisposition.present) {
    return _blockRecovery(
      observation,
      RecoveryBlockCause.unexpectedCleanupDisposition,
    );
  }
  final commonBlock = _commonRecoveryBlockCause(observation);
  if (commonBlock != null) return _blockRecovery(observation, commonBlock);

  final allBefore = observation.units.every(
    (image) => image == CommitUnitImage.before,
  );
  final allAfter = observation.units.every(
    (image) => image == CommitUnitImage.after,
  );
  final allBeforeOrAfter = observation.units.every(_isSafeCommitUnitImage);
  final hasUnits = observation.units.isNotEmpty;
  return switch (observation.state) {
    CommitState.dirty || CommitState.preparing => _requireDependenciesAndShape(
      observation,
      hasUnits && allBefore,
      RecoveryAction.resumeDirty,
    ),
    CommitState.prepared ||
    CommitState.applying => _requireDependenciesAndShape(
      observation,
      hasUnits && allBeforeOrAfter,
      RecoveryAction.rollForward,
    ),
    CommitState.baseDurable =>
      hasUnits && allAfter
          ? const RecoveryDecision.proceed(RecoveryAction.persistFinalized)
          : _blockRecovery(observation, RecoveryBlockCause.stateUnitMismatch),
    CommitState.finalized =>
      hasUnits && allAfter
          ? const RecoveryDecision.proceed(RecoveryAction.persistCleanupIntent)
          : _blockRecovery(observation, RecoveryBlockCause.stateUnitMismatch),
    CommitState.workspaceCleanupPending || CommitState.cleanupPending =>
      throw StateError('Cleanup states must use their disposition path.'),
    CommitState.clean => const RecoveryDecision.proceed(
      RecoveryAction.openClean,
    ),
  };
}

RecoveryDecision _recoverCleanupDisposition(
  RecoveryObservation observation,
  RecoveryAction action,
) {
  if (!observation.cleanupDisposition.present) {
    return _blockRecovery(
      observation,
      RecoveryBlockCause.missingCleanupDisposition,
    );
  }
  if (!observation.cleanupDisposition.isValid) {
    return _blockRecovery(
      observation,
      RecoveryBlockCause.invalidCleanupDisposition,
    );
  }
  return RecoveryDecision.proceed(action);
}

RecoveryBlockCause? _commonRecoveryBlockCause(RecoveryObservation observation) {
  if (!observation.journalPresent) return RecoveryBlockCause.missingJournal;
  if (!observation.manifestPresent) return RecoveryBlockCause.missingManifest;
  if (!observation.manifestValid) return RecoveryBlockCause.invalidManifest;
  if (!observation.sourceBindingValid) {
    return RecoveryBlockCause.sourceBindingInvalid;
  }
  if (observation.units.any((image) => !_isSafeCommitUnitImage(image))) {
    return RecoveryBlockCause.unsafeCommitUnit;
  }
  return null;
}

RecoveryDecision _requireDependenciesAndShape(
  RecoveryObservation observation,
  bool unitShapeValid,
  RecoveryAction action,
) {
  if (!observation.dependenciesValid) {
    return _blockRecovery(observation, RecoveryBlockCause.dependencyConflict);
  }
  return unitShapeValid
      ? RecoveryDecision.proceed(action)
      : _blockRecovery(observation, RecoveryBlockCause.stateUnitMismatch);
}

RecoveryDecision _blockRecovery(
  RecoveryObservation observation,
  RecoveryBlockCause cause,
) => RecoveryDecision.blocked(cause: cause, originalState: observation.state);

bool _isSafeCommitUnitImage(CommitUnitImage image) =>
    image == CommitUnitImage.before || image == CommitUnitImage.after;

bool _isAtOrAfterPrepared(CommitState state) => switch (state) {
  CommitState.prepared ||
  CommitState.applying ||
  CommitState.baseDurable ||
  CommitState.finalized ||
  CommitState.cleanupPending => true,
  CommitState.clean ||
  CommitState.dirty ||
  CommitState.workspaceCleanupPending ||
  CommitState.preparing => false,
};
