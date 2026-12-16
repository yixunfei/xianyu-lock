import 'assertions.dart';
import 'in_place_model.dart';
import 'replace_model.dart';
import 'verification_report.dart';

ReplaceVerificationReport verifyReplaceModel() {
  _verifyReplaceProjection();
  final transitions = _verifyReplaceTransitions();
  final recoveryCases = _verifyReplaceRecovery();
  final evidenceCases = _verifyReplaceEvidenceGates();
  return ReplaceVerificationReport(
    transitionPairs: transitions.pairs,
    acceptedTransitions: transitions.accepted,
    recoveryCases: recoveryCases,
    evidenceCases: evidenceCases,
  );
}

void _verifyReplaceProjection() {
  for (final state in ReplaceState.values) {
    requireInvariant(
      projectReplaceState(state) == _expectedReplaceProjection[state],
      'Replace phase projection differs from the independent table: $state.',
    );
  }
  requireInvariant(
    projectReplaceState(ReplaceState.parentDurable) == CommitState.applying &&
        projectReplaceState(ReplaceState.reopenedVerified) ==
            CommitState.baseDurable,
    'Replace projection promoted ParentDurable before reopen verification.',
  );
}

const _expectedReplaceProjection = <ReplaceState, CommitState>{
  ReplaceState.dirty: CommitState.dirty,
  ReplaceState.staging: CommitState.preparing,
  ReplaceState.stagedDurableVerified: CommitState.preparing,
  ReplaceState.prepared: CommitState.prepared,
  ReplaceState.published: CommitState.applying,
  ReplaceState.parentDurable: CommitState.applying,
  ReplaceState.reopenedVerified: CommitState.baseDurable,
  ReplaceState.finalized: CommitState.finalized,
  ReplaceState.cleanupPending: CommitState.cleanupPending,
  ReplaceState.clean: CommitState.clean,
};

({int pairs, int accepted}) _verifyReplaceTransitions() {
  var pairs = 0;
  var accepted = 0;
  for (final state in ReplaceState.values) {
    for (final event in ReplaceEvent.values) {
      pairs++;
      final actual = applyReplaceTransition(
        state,
        event,
        const ReplaceTransitionContext(),
      );
      final expected = _expectedReplaceTransitions[(state, event)];
      requireInvariant(
        actual.accepted == (expected != null) &&
            actual.state == (expected ?? state),
        'Replace transition differs from its independent table: '
        '$state / $event.',
      );
      if (actual.accepted) accepted++;
    }
  }
  requireInvariant(
    pairs == 120 &&
        accepted == _expectedReplaceTransitions.length &&
        accepted == 18,
    'Replace transition count changed.',
  );
  return (pairs: pairs, accepted: accepted);
}

const _expectedReplaceTransitions =
    <(ReplaceState, ReplaceEvent), ReplaceState>{
      (ReplaceState.dirty, ReplaceEvent.beginStaging): ReplaceState.staging,
      (ReplaceState.staging, ReplaceEvent.persistStagedVerified):
          ReplaceState.stagedDurableVerified,
      (ReplaceState.staging, ReplaceEvent.cancelStaging): ReplaceState.dirty,
      (ReplaceState.stagedDurableVerified, ReplaceEvent.cancelStaging):
          ReplaceState.dirty,
      (ReplaceState.stagedDurableVerified, ReplaceEvent.persistPrepared):
          ReplaceState.prepared,
      (ReplaceState.prepared, ReplaceEvent.publishAtomicReplace):
          ReplaceState.published,
      (ReplaceState.published, ReplaceEvent.persistParentDurable):
          ReplaceState.parentDurable,
      (ReplaceState.parentDurable, ReplaceEvent.verifyReopened):
          ReplaceState.reopenedVerified,
      (ReplaceState.reopenedVerified, ReplaceEvent.persistFinalized):
          ReplaceState.finalized,
      (ReplaceState.finalized, ReplaceEvent.persistCleanupIntent):
          ReplaceState.cleanupPending,
      (ReplaceState.cleanupPending, ReplaceEvent.cleanupSucceeded):
          ReplaceState.clean,
      (ReplaceState.cleanupPending, ReplaceEvent.cleanupFailed):
          ReplaceState.cleanupPending,
      (ReplaceState.prepared, ReplaceEvent.frontendCancel):
          ReplaceState.prepared,
      (ReplaceState.published, ReplaceEvent.frontendCancel):
          ReplaceState.published,
      (ReplaceState.parentDurable, ReplaceEvent.frontendCancel):
          ReplaceState.parentDurable,
      (ReplaceState.reopenedVerified, ReplaceEvent.frontendCancel):
          ReplaceState.reopenedVerified,
      (ReplaceState.finalized, ReplaceEvent.frontendCancel):
          ReplaceState.finalized,
      (ReplaceState.cleanupPending, ReplaceEvent.frontendCancel):
          ReplaceState.cleanupPending,
    };

int _verifyReplaceRecovery() {
  var cases = 0;
  final actionCounts = <ReplaceRecoveryAction, int>{
    for (final action in ReplaceRecoveryAction.values) action: 0,
  };
  for (final observation in _replaceRecoveryObservations()) {
    cases++;
    final actual = recoverReplace(observation);
    final expected = _expectedReplaceRecovery(observation);
    requireInvariant(
      actual.action == expected.action && actual.cause == expected.cause,
      'Replace recovery differs from its independent decision table.',
    );
    if (actual.action == ReplaceRecoveryAction.recoveryBlocked) {
      requireInvariant(
        actual.originalState == observation.state &&
            !actual.deletesRecoveryArtifacts,
        'Blocked replace recovery lost its original-state/artifact anchor.',
      );
    }
    actionCounts[actual.action] = actionCounts[actual.action]! + 1;
  }
  const expectedCounts = <ReplaceRecoveryAction, int>{
    ReplaceRecoveryAction.openClean: 1,
    ReplaceRecoveryAction.resumeStaging: 6,
    ReplaceRecoveryAction.publishStaged: 2,
    ReplaceRecoveryAction.persistParentDurable: 4,
    ReplaceRecoveryAction.verifyReopened: 2,
    ReplaceRecoveryAction.persistFinalized: 2,
    ReplaceRecoveryAction.persistCleanupIntent: 2,
    ReplaceRecoveryAction.cleanupStaged: 121,
    ReplaceRecoveryAction.recoveryBlocked: 3495,
  };
  requireInvariant(
    cases == 3635 &&
        ReplaceRecoveryAction.values.every(
          (action) => actionCounts[action] == expectedCounts[action],
        ),
    'Replace recovery liveness/action coverage changed: $actionCounts.',
  );
  return cases;
}

({ReplaceRecoveryAction action, ReplaceRecoveryBlockCause? cause})
_expectedReplaceRecovery(ReplaceRecoveryObservation observation) {
  if (observation.state == ReplaceState.clean) {
    if (observation.journalPresent) {
      return _expectedReplaceBlocked(
        ReplaceRecoveryBlockCause.cleanStateHasJournal,
      );
    }
    if (observation.manifestPresent) {
      return _expectedReplaceBlocked(
        ReplaceRecoveryBlockCause.cleanStateHasManifest,
      );
    }
    if (observation.stagedImage != StagedImage.missing) {
      return _expectedReplaceBlocked(
        ReplaceRecoveryBlockCause.cleanStateHasStagedArtifact,
      );
    }
    return observation.cleanupDisposition.present
        ? _expectedReplaceBlocked(
            ReplaceRecoveryBlockCause.cleanStateHasCleanupDisposition,
          )
        : (action: ReplaceRecoveryAction.openClean, cause: null);
  }
  if (observation.state == ReplaceState.cleanupPending) {
    return _expectedReplaceCleanupDisposition(observation);
  }
  if (observation.cleanupDisposition.present) {
    return _expectedReplaceBlocked(
      ReplaceRecoveryBlockCause.unexpectedCleanupDisposition,
    );
  }
  final commonBlock = _expectedReplaceCommonBlockCause(observation);
  if (commonBlock != null) return _expectedReplaceBlocked(commonBlock);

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
          ? (action: ReplaceRecoveryAction.resumeStaging, cause: null)
          : _expectedReplaceBlocked(
              ReplaceRecoveryBlockCause.targetStateMismatch,
            ),
    ReplaceState.prepared || ReplaceState.published =>
      targetOld
          ? stagedVerified
                ? (action: ReplaceRecoveryAction.publishStaged, cause: null)
                : _expectedReplaceBlocked(
                    ReplaceRecoveryBlockCause.stagedCandidateMissing,
                  )
          : _expectedTargetNewAction(
              stagedSafe,
              targetNew,
              ReplaceRecoveryAction.persistParentDurable,
            ),
    ReplaceState.parentDurable => _expectedTargetNewAction(
      stagedSafe,
      targetNew,
      ReplaceRecoveryAction.verifyReopened,
    ),
    ReplaceState.reopenedVerified => _expectedTargetNewAction(
      stagedSafe,
      targetNew,
      ReplaceRecoveryAction.persistFinalized,
    ),
    ReplaceState.finalized => _expectedTargetNewAction(
      stagedSafe,
      targetNew,
      ReplaceRecoveryAction.persistCleanupIntent,
    ),
    ReplaceState.cleanupPending => throw StateError(
      'CleanupPending must use its durable disposition path.',
    ),
    ReplaceState.clean => (
      action: ReplaceRecoveryAction.openClean,
      cause: null,
    ),
  };
}

({ReplaceRecoveryAction action, ReplaceRecoveryBlockCause? cause})
_expectedReplaceCleanupDisposition(ReplaceRecoveryObservation observation) {
  if (!observation.cleanupDisposition.present) {
    return _expectedReplaceBlocked(
      ReplaceRecoveryBlockCause.missingCleanupDisposition,
    );
  }
  return observation.cleanupDisposition.isValid
      ? (action: ReplaceRecoveryAction.cleanupStaged, cause: null)
      : _expectedReplaceBlocked(
          ReplaceRecoveryBlockCause.invalidCleanupDisposition,
        );
}

ReplaceRecoveryBlockCause? _expectedReplaceCommonBlockCause(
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

({ReplaceRecoveryAction action, ReplaceRecoveryBlockCause? cause})
_expectedTargetNewAction(
  bool stagedSafe,
  bool targetNew,
  ReplaceRecoveryAction action,
) => targetNew && stagedSafe
    ? (action: action, cause: null)
    : _expectedReplaceBlocked(ReplaceRecoveryBlockCause.targetStateMismatch);

({ReplaceRecoveryAction action, ReplaceRecoveryBlockCause? cause})
_expectedReplaceBlocked(ReplaceRecoveryBlockCause cause) =>
    (action: ReplaceRecoveryAction.recoveryBlocked, cause: cause);

Iterable<ReplaceRecoveryObservation> _replaceRecoveryObservations() sync* {
  for (final state in ReplaceState.values) {
    for (final disposition in const [
      CleanupDispositionProof.absent(),
      CleanupDispositionProof.presentInvalid(),
      CleanupDispositionProof.complete(),
    ]) {
      yield ReplaceRecoveryObservation(
        state: state,
        journalPresent: false,
        manifestPresent: false,
        manifestValid: false,
        parentBindingValid: false,
        stagedImage: StagedImage.missing,
        targetImage: ReplaceTargetImage.oldImage,
        cleanupDisposition: disposition,
      );
      for (final manifestPresent in [false, true]) {
        final manifestValidity = manifestPresent
            ? const [false, true]
            : const [false];
        for (final manifestValid in manifestValidity) {
          for (final parentValid in [false, true]) {
            for (final staged in StagedImage.values) {
              for (final target in ReplaceTargetImage.values) {
                yield ReplaceRecoveryObservation(
                  state: state,
                  journalPresent: true,
                  manifestPresent: manifestPresent,
                  manifestValid: manifestValid,
                  parentBindingValid: parentValid,
                  stagedImage: staged,
                  targetImage: target,
                  cleanupDisposition: disposition,
                );
              }
            }
          }
        }
      }
    }
  }
  for (final manifestValid in [false, true]) {
    yield ReplaceRecoveryObservation(
      state: ReplaceState.clean,
      journalPresent: false,
      manifestPresent: true,
      manifestValid: manifestValid,
      parentBindingValid: true,
      stagedImage: StagedImage.missing,
      targetImage: ReplaceTargetImage.newImage,
      cleanupDisposition: const CleanupDispositionProof.absent(),
    );
  }
  for (final staged in StagedImage.values.where(
    (image) => image != StagedImage.missing,
  )) {
    yield ReplaceRecoveryObservation(
      state: ReplaceState.clean,
      journalPresent: false,
      manifestPresent: false,
      manifestValid: false,
      parentBindingValid: true,
      stagedImage: staged,
      targetImage: ReplaceTargetImage.newImage,
      cleanupDisposition: const CleanupDispositionProof.absent(),
    );
  }
}

int _verifyReplaceEvidenceGates() {
  final cases =
      _verifyReplacePublishEvidenceGates() +
      _verifyReplaceCleanupIntentEvidenceGate() +
      _verifyReplaceCleanupCompletionEvidenceGate() +
      _verifyReplaceCleanupDispositionRecoveryProofGate() +
      _verifyReplaceStagingCancelEvidenceGate();
  requireInvariant(cases == 1424, 'Replace evidence case count changed.');
  return cases;
}

int _verifyReplacePublishEvidenceGates() {
  var cases = 0;
  const gates = <(ReplaceState, ReplaceEvent)>[
    (ReplaceState.staging, ReplaceEvent.persistStagedVerified),
    (ReplaceState.stagedDurableVerified, ReplaceEvent.persistPrepared),
    (ReplaceState.prepared, ReplaceEvent.publishAtomicReplace),
    (ReplaceState.published, ReplaceEvent.persistParentDurable),
    (ReplaceState.parentDurable, ReplaceEvent.verifyReopened),
    (ReplaceState.reopenedVerified, ReplaceEvent.persistFinalized),
  ];
  for (var index = 0; index < gates.length; index++) {
    for (final evidencePresent in [false, true]) {
      cases++;
      final values = List<bool>.filled(gates.length, true);
      values[index] = evidencePresent;
      final context = ReplaceTransitionContext(
        stagedDurableVerified: values[0],
        preparedEvidenceComplete: values[1],
        atomicReplaceCompleted: values[2],
        parentDurableSyncCompleted: values[3],
        reopenedVersionBound: values[4],
        finalizedMarkerDurable: values[5],
      );
      final actual = applyReplaceTransition(
        gates[index].$1,
        gates[index].$2,
        context,
      );
      requireInvariant(
        actual.accepted == evidencePresent,
        'Replace transition accepted without its durable evidence.',
      );
    }
  }
  return cases;
}

int _verifyReplaceCleanupIntentEvidenceGate() {
  const cases = 1 << 10;
  for (var mask = 0; mask < cases; mask++) {
    bool bit(int index) => mask & (1 << index) != 0;
    final evidence = CleanupIntentEvidence(
      dispositionWritten: bit(0),
      dispositionDurable: bit(1),
      dispositionProof: _replaceCleanupProofFromBits(bit, 2),
    );
    final actual = applyReplaceTransition(
      ReplaceState.finalized,
      ReplaceEvent.persistCleanupIntent,
      ReplaceTransitionContext(cleanupIntent: evidence),
    );
    final expected = List.generate(10, bit).every((value) => value);
    requireInvariant(
      actual.accepted == expected &&
          actual.state ==
              (expected ? ReplaceState.cleanupPending : ReplaceState.finalized),
      'Replace cleanup began before its disposition was durable.',
    );
  }
  return cases;
}

int _verifyReplaceCleanupCompletionEvidenceGate() {
  const cases = 1 << 7;
  for (var mask = 0; mask < cases; mask++) {
    bool bit(int index) => mask & (1 << index) != 0;
    final evidence = CleanupCompletionEvidence(
      ownedArtifactsAbsent: bit(0),
      keyMaterialReleased: bit(1),
      parentDurable: bit(2),
      absenceReadBackVerified: bit(3),
      cleanStateAndDispositionRetirementAtomic: bit(4),
      controlRecordParentDurable: bit(5),
      controlRecordReadBackVerified: bit(6),
    );
    final actual = applyReplaceTransition(
      ReplaceState.cleanupPending,
      ReplaceEvent.cleanupSucceeded,
      ReplaceTransitionContext(cleanupCompletion: evidence),
    );
    final expected = List.generate(7, bit).every((value) => value);
    requireInvariant(
      actual.accepted == expected &&
          actual.state ==
              (expected ? ReplaceState.clean : ReplaceState.cleanupPending),
      'Replace cleanup reported Clean without durable absence evidence.',
    );
  }
  return cases;
}

int _verifyReplaceCleanupDispositionRecoveryProofGate() {
  const cases = 1 << 8;
  for (var mask = 0; mask < cases; mask++) {
    bool bit(int index) => mask & (1 << index) != 0;
    final observation = ReplaceRecoveryObservation(
      state: ReplaceState.cleanupPending,
      journalPresent: false,
      manifestPresent: false,
      manifestValid: false,
      parentBindingValid: false,
      stagedImage: StagedImage.missing,
      targetImage: ReplaceTargetImage.missing,
      cleanupDisposition: _replaceCleanupProofFromBits(bit, 0),
    );
    final actual = recoverReplace(observation);
    final expected = List.generate(8, bit).every((value) => value);
    requireInvariant(
      actual.action ==
          (expected
              ? ReplaceRecoveryAction.cleanupStaged
              : ReplaceRecoveryAction.recoveryBlocked),
      'Replace cleanup accepted an incomplete disposition scope proof.',
    );
  }
  return cases;
}

int _verifyReplaceStagingCancelEvidenceGate() {
  var cases = 0;
  for (final state in [
    ReplaceState.staging,
    ReplaceState.stagedDurableVerified,
  ]) {
    for (final cleanupSucceeded in [false, true]) {
      cases++;
      final actual = applyReplaceTransition(
        state,
        ReplaceEvent.cancelStaging,
        ReplaceTransitionContext(stagingCleanupSucceeded: cleanupSucceeded),
      );
      requireInvariant(
        actual.accepted &&
            actual.state == (cleanupSucceeded ? ReplaceState.dirty : state),
        'Replace staging cancellation hid cleanup failure.',
      );
    }
  }
  return cases;
}

CleanupDispositionProof _replaceCleanupProofFromBits(
  bool Function(int) bit,
  int offset,
) => CleanupDispositionProof(
  present: bit(offset),
  authenticated: bit(offset + 1),
  transactionAndGenerationBound: bit(offset + 2),
  cleanupKindBound: bit(offset + 3),
  containerAndParentBound: bit(offset + 4),
  ownedArtifactSetExact: bit(offset + 5),
  baseContainerExcluded: bit(offset + 6),
  dispositionSelfExcluded: bit(offset + 7),
);
