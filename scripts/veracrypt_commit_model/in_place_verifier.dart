import 'assertions.dart';
import 'in_place_model.dart';
import 'verification_report.dart';

InPlaceVerificationReport verifyInPlaceModel() {
  final transitions = _verifyTransitions();
  final recoveryCases = _verifyRecovery();
  final evidenceCases = _verifyEvidenceGates();
  return InPlaceVerificationReport(
    transitionPairs: transitions.pairs,
    acceptedTransitions: transitions.accepted,
    recoveryCases: recoveryCases,
    evidenceCases: evidenceCases,
  );
}

({int pairs, int accepted}) _verifyTransitions() {
  var cases = 0;
  var acceptedCases = 0;
  for (final state in CommitState.values) {
    for (final event in TransitionEvent.values) {
      cases++;
      final actual = applyInPlaceTransition(
        state,
        event,
        const TransitionContext(),
      );
      final expected = _expectedTransitions[(state, event)];
      requireInvariant(
        actual.accepted == (expected != null),
        'Transition acceptance differs from the independent table: '
        '$state / $event.',
      );
      requireInvariant(
        actual.state == (expected ?? state),
        'Transition target differs from the independent table: '
        '$state / $event.',
      );
      if (actual.accepted) acceptedCases++;
      _verifyTransitionInvariants(state, event, actual);
    }
  }
  requireInvariant(cases == 99, 'Transition matrix size changed unexpectedly.');
  requireInvariant(
    acceptedCases == _expectedTransitions.length && acceptedCases == 19,
    'Transition liveness coverage changed unexpectedly.',
  );
  return (pairs: cases, accepted: acceptedCases);
}

const _expectedTransitions = <(CommitState, TransitionEvent), CommitState>{
  (CommitState.clean, TransitionEvent.publishWorkspaceDurableEdit):
      CommitState.dirty,
  (CommitState.dirty, TransitionEvent.beginPreparing): CommitState.preparing,
  (CommitState.dirty, TransitionEvent.persistCleanupIntent):
      CommitState.workspaceCleanupPending,
  (CommitState.workspaceCleanupPending, TransitionEvent.cleanupSucceeded):
      CommitState.clean,
  (CommitState.workspaceCleanupPending, TransitionEvent.cleanupFailed):
      CommitState.workspaceCleanupPending,
  (CommitState.workspaceCleanupPending, TransitionEvent.frontendCancel):
      CommitState.workspaceCleanupPending,
  (CommitState.preparing, TransitionEvent.cancelPreparing): CommitState.dirty,
  (CommitState.preparing, TransitionEvent.persistPrepared):
      CommitState.prepared,
  (CommitState.prepared, TransitionEvent.beginApplying): CommitState.applying,
  (CommitState.applying, TransitionEvent.persistBaseDurable):
      CommitState.baseDurable,
  (CommitState.baseDurable, TransitionEvent.persistFinalized):
      CommitState.finalized,
  (CommitState.finalized, TransitionEvent.persistCleanupIntent):
      CommitState.cleanupPending,
  (CommitState.cleanupPending, TransitionEvent.cleanupSucceeded):
      CommitState.clean,
  (CommitState.cleanupPending, TransitionEvent.cleanupFailed):
      CommitState.cleanupPending,
  (CommitState.prepared, TransitionEvent.frontendCancel): CommitState.prepared,
  (CommitState.applying, TransitionEvent.frontendCancel): CommitState.applying,
  (CommitState.baseDurable, TransitionEvent.frontendCancel):
      CommitState.baseDurable,
  (CommitState.finalized, TransitionEvent.frontendCancel):
      CommitState.finalized,
  (CommitState.cleanupPending, TransitionEvent.frontendCancel):
      CommitState.cleanupPending,
};

void _verifyTransitionInvariants(
  CommitState from,
  TransitionEvent event,
  TransitionResult result,
) {
  if (!result.accepted) return;
  final forbiddenReverse =
      (event == TransitionEvent.persistCleanupIntent &&
          from == CommitState.dirty) ||
      event == TransitionEvent.cancelPreparing;
  requireInvariant(
    !(_isExpectedIrreversibleState(from) && forbiddenReverse),
    'Accepted a reverse transition after Prepared: $from / $event.',
  );
  if (event == TransitionEvent.frontendCancel &&
      _isExpectedIrreversibleState(from)) {
    requireInvariant(
      result.state == from,
      'Frontend cancellation changed durable intent after Prepared.',
    );
  }
  if (_expectedContainerDurable(result.state)) {
    requireInvariant(
      result.state == CommitState.finalized ||
          result.state == CommitState.cleanupPending,
      'ContainerDurable was reported before Finalized.',
    );
  }
}

int _verifyRecovery() {
  var cases = 0;
  final actionCounts = <RecoveryAction, int>{
    for (final action in RecoveryAction.values) action: 0,
  };
  for (final observation in _recoveryObservations()) {
    cases++;
    final actual = recoverInPlace(observation);
    final expected = _expectedRecovery(observation);
    requireInvariant(
      actual.action == expected.action && actual.cause == expected.cause,
      'Recovery differs from the independent decision table: '
      '${observation.state} / journal=${observation.journalPresent} / '
      'manifest=${observation.manifestValid} / ${observation.units}.',
    );
    actionCounts[actual.action] = actionCounts[actual.action]! + 1;
    _verifyRecoveryInvariants(observation, actual);
  }
  const expectedActionCounts = <RecoveryAction, int>{
    RecoveryAction.openClean: 4,
    RecoveryAction.resumeDirty: 2,
    RecoveryAction.rollForward: 8,
    RecoveryAction.persistFinalized: 2,
    RecoveryAction.persistCleanupIntent: 2,
    RecoveryAction.cleanupWorkspaceJournal: 208,
    RecoveryAction.cleanupJournal: 208,
    RecoveryAction.recoveryBlocked: 5188,
  };
  requireInvariant(cases == 5622, 'Recovery matrix size changed unexpectedly.');
  requireInvariant(
    RecoveryAction.values.every(
      (action) => actionCounts[action] == expectedActionCounts[action],
    ),
    'Recovery liveness/action coverage changed unexpectedly: $actionCounts.',
  );
  return cases;
}

({RecoveryAction action, RecoveryBlockCause? cause}) _expectedRecovery(
  RecoveryObservation observation,
) {
  if (observation.state == CommitState.clean) {
    if (observation.journalPresent) {
      return _expectedBlocked(RecoveryBlockCause.cleanStateHasJournal);
    }
    if (observation.manifestPresent) {
      return _expectedBlocked(RecoveryBlockCause.cleanStateHasManifest);
    }
    if (observation.units.isNotEmpty) {
      return _expectedBlocked(RecoveryBlockCause.cleanStateHasCommitUnits);
    }
    return observation.cleanupDisposition.present
        ? _expectedBlocked(RecoveryBlockCause.cleanStateHasCleanupDisposition)
        : (action: RecoveryAction.openClean, cause: null);
  }
  if (observation.state == CommitState.workspaceCleanupPending) {
    return _expectedCleanupDisposition(
      observation,
      RecoveryAction.cleanupWorkspaceJournal,
    );
  }
  if (observation.state == CommitState.cleanupPending) {
    return _expectedCleanupDisposition(
      observation,
      RecoveryAction.cleanupJournal,
    );
  }
  if (observation.cleanupDisposition.present) {
    return _expectedBlocked(RecoveryBlockCause.unexpectedCleanupDisposition);
  }
  final commonBlock = _expectedCommonBlockCause(observation);
  if (commonBlock != null) return _expectedBlocked(commonBlock);

  final allBefore = observation.units.every(
    (image) => image == CommitUnitImage.before,
  );
  final allAfter = observation.units.every(
    (image) => image == CommitUnitImage.after,
  );
  final allBeforeOrAfter = observation.units.every(_isExpectedSafeUnit);
  final hasUnits = observation.units.isNotEmpty;
  return switch (observation.state) {
    CommitState.dirty || CommitState.preparing => _expectedStateAction(
      dependenciesValid: observation.dependenciesValid,
      unitShapeValid: hasUnits && allBefore,
      action: RecoveryAction.resumeDirty,
    ),
    CommitState.prepared || CommitState.applying => _expectedStateAction(
      dependenciesValid: observation.dependenciesValid,
      unitShapeValid: hasUnits && allBeforeOrAfter,
      action: RecoveryAction.rollForward,
    ),
    CommitState.baseDurable => _expectedStateAction(
      dependenciesValid: true,
      unitShapeValid: hasUnits && allAfter,
      action: RecoveryAction.persistFinalized,
    ),
    CommitState.finalized => _expectedStateAction(
      dependenciesValid: true,
      unitShapeValid: hasUnits && allAfter,
      action: RecoveryAction.persistCleanupIntent,
    ),
    CommitState.workspaceCleanupPending || CommitState.cleanupPending =>
      throw StateError('Cleanup states must use their disposition path.'),
    CommitState.clean => (action: RecoveryAction.openClean, cause: null),
  };
}

({RecoveryAction action, RecoveryBlockCause? cause})
_expectedCleanupDisposition(
  RecoveryObservation observation,
  RecoveryAction action,
) {
  if (!observation.cleanupDisposition.present) {
    return _expectedBlocked(RecoveryBlockCause.missingCleanupDisposition);
  }
  return observation.cleanupDisposition.isValid
      ? (action: action, cause: null)
      : _expectedBlocked(RecoveryBlockCause.invalidCleanupDisposition);
}

RecoveryBlockCause? _expectedCommonBlockCause(RecoveryObservation observation) {
  if (!observation.journalPresent) return RecoveryBlockCause.missingJournal;
  if (!observation.manifestPresent) return RecoveryBlockCause.missingManifest;
  if (!observation.manifestValid) return RecoveryBlockCause.invalidManifest;
  if (!observation.sourceBindingValid) {
    return RecoveryBlockCause.sourceBindingInvalid;
  }
  if (observation.units.any((image) => !_isExpectedSafeUnit(image))) {
    return RecoveryBlockCause.unsafeCommitUnit;
  }
  return null;
}

({RecoveryAction action, RecoveryBlockCause? cause}) _expectedStateAction({
  required bool dependenciesValid,
  required bool unitShapeValid,
  required RecoveryAction action,
}) {
  if (!dependenciesValid) {
    return _expectedBlocked(RecoveryBlockCause.dependencyConflict);
  }
  return unitShapeValid
      ? (action: action, cause: null)
      : _expectedBlocked(RecoveryBlockCause.stateUnitMismatch);
}

({RecoveryAction action, RecoveryBlockCause? cause}) _expectedBlocked(
  RecoveryBlockCause cause,
) => (action: RecoveryAction.recoveryBlocked, cause: cause);

void _verifyRecoveryInvariants(
  RecoveryObservation observation,
  RecoveryDecision decision,
) {
  final action = decision.action;
  if (action == RecoveryAction.recoveryBlocked) {
    requireInvariant(decision.cause != null, 'Blocked recovery omitted cause.');
    requireInvariant(
      decision.originalState == observation.state,
      'Blocked recovery did not preserve original_state.',
    );
    requireInvariant(
      !decision.deletesJournal && !decision.deletesManifest,
      'Blocked recovery attempted destructive artifact cleanup.',
    );
  } else {
    requireInvariant(
      decision.cause == null && decision.originalState == null,
      'Proceeding recovery retained a false blocked payload.',
    );
  }
  if (observation.state == CommitState.clean) {
    final expectedAction =
        observation.journalPresent ||
            observation.manifestPresent ||
            observation.units.isNotEmpty ||
            observation.cleanupDisposition.present
        ? RecoveryAction.recoveryBlocked
        : RecoveryAction.openClean;
    requireInvariant(
      action == expectedAction,
      'Clean state did not reject an unexpected journal.',
    );
  }
  final hasUnsafeImage = observation.units.any(
    (image) =>
        image == CommitUnitImage.other || image == CommitUnitImage.unreadable,
  );
  final isCleanupState =
      observation.state == CommitState.workspaceCleanupPending ||
      observation.state == CommitState.cleanupPending;
  if (observation.journalPresent && hasUnsafeImage && !isCleanupState) {
    requireInvariant(
      action == RecoveryAction.recoveryBlocked,
      'Other/Unreadable was not blocked: ${observation.state}.',
    );
  }
  if (observation.state == CommitState.prepared ||
      observation.state == CommitState.applying) {
    final safe =
        observation.journalPresent &&
        observation.manifestPresent &&
        observation.manifestValid &&
        observation.sourceBindingValid &&
        observation.dependenciesValid &&
        !observation.cleanupDisposition.present &&
        observation.units.isNotEmpty &&
        observation.units.every(_isExpectedSafeUnit);
    requireInvariant(
      action ==
          (safe ? RecoveryAction.rollForward : RecoveryAction.recoveryBlocked),
      'Prepared/Applying recovery changed durable intent.',
    );
  }
  if (isCleanupState) {
    final safeDisposition = observation.cleanupDisposition.isValid;
    final expectedAction = observation.state == CommitState.cleanupPending
        ? RecoveryAction.cleanupJournal
        : RecoveryAction.cleanupWorkspaceJournal;
    requireInvariant(
      action ==
          (safeDisposition ? expectedAction : RecoveryAction.recoveryBlocked),
      'Cleanup recovery bypassed its durable authenticated disposition.',
    );
  }
}

Iterable<RecoveryObservation> _recoveryObservations() sync* {
  for (final state in CommitState.values) {
    for (final sourceValid in [false, true]) {
      for (final dependenciesValid in [false, true]) {
        for (final disposition in const [
          CleanupDispositionProof.absent(),
          CleanupDispositionProof.presentInvalid(),
          CleanupDispositionProof.complete(),
        ]) {
          yield RecoveryObservation(
            state: state,
            journalPresent: false,
            manifestPresent: false,
            manifestValid: false,
            units: const <CommitUnitImage>[],
            sourceBindingValid: sourceValid,
            dependenciesValid: dependenciesValid,
            cleanupDisposition: disposition,
          );
          for (final manifestPresent in [false, true]) {
            final manifestValidity = manifestPresent
                ? const [false, true]
                : const [false];
            for (final manifestValid in manifestValidity) {
              for (final units in _unitImageCases()) {
                yield RecoveryObservation(
                  state: state,
                  journalPresent: true,
                  manifestPresent: manifestPresent,
                  manifestValid: manifestValid,
                  units: units,
                  sourceBindingValid: sourceValid,
                  dependenciesValid: dependenciesValid,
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
    yield RecoveryObservation(
      state: CommitState.clean,
      journalPresent: false,
      manifestPresent: true,
      manifestValid: manifestValid,
      units: const <CommitUnitImage>[],
      sourceBindingValid: true,
      dependenciesValid: true,
      cleanupDisposition: const CleanupDispositionProof.absent(),
    );
  }
  for (final image in CommitUnitImage.values) {
    yield RecoveryObservation(
      state: CommitState.clean,
      journalPresent: false,
      manifestPresent: false,
      manifestValid: false,
      units: [image],
      sourceBindingValid: true,
      dependenciesValid: true,
      cleanupDisposition: const CleanupDispositionProof.absent(),
    );
  }
}

int _verifyEvidenceGates() {
  final cases =
      _verifyPreparedEvidenceGate() +
      _verifyBaseDurableEvidenceGate() +
      _verifyFinalizedEvidenceGate() +
      _verifyWorkspaceDiscardEvidenceGate() +
      _verifyFinalizedCleanupIntentEvidenceGate() +
      _verifyCleanupCompletionEvidenceGate() +
      _verifyCleanupDispositionRecoveryProofGate() +
      _verifyWorkspacePublicationEvidenceGate() +
      _verifyPreparationCancelEvidenceGate();
  requireInvariant(cases == 9884, 'In-place evidence case count changed.');
  return cases;
}

int _verifyPreparedEvidenceGate() {
  const cases = 1 << 7;
  for (var mask = 0; mask < cases; mask++) {
    bool bit(int index) => mask & (1 << index) != 0;
    final evidence = PreparedEvidence(
      commitUnitsPresent: bit(0),
      journalPreallocated: bit(1),
      journalFlushed: bit(2),
      journalReadBackAuthenticated: bit(3),
      preparedMarkerDurable: bit(4),
      sourceBindingValid: bit(5),
      dependenciesValid: bit(6),
    );
    final actual = applyInPlaceTransition(
      CommitState.preparing,
      TransitionEvent.persistPrepared,
      TransitionContext(prepared: evidence),
    );
    final expected = List.generate(7, bit).every((value) => value);
    requireInvariant(
      actual.accepted == expected,
      'Prepared accepted without complete durable evidence.',
    );
  }
  return cases;
}

int _verifyBaseDurableEvidenceGate() {
  const cases = 1 << 4;
  for (var mask = 0; mask < cases; mask++) {
    bool bit(int index) => mask & (1 << index) != 0;
    final evidence = BaseDurableEvidence(
      allUnitsAfter: bit(0),
      durableBarrierCompleted: bit(1),
      flushReadBackVerified: bit(2),
      baseDurableMarkerDurable: bit(3),
    );
    final actual = applyInPlaceTransition(
      CommitState.applying,
      TransitionEvent.persistBaseDurable,
      TransitionContext(baseDurable: evidence),
    );
    final expected = List.generate(4, bit).every((value) => value);
    requireInvariant(
      actual.accepted == expected,
      'BaseDurable accepted without complete durable evidence.',
    );
  }
  return cases;
}

int _verifyFinalizedEvidenceGate() {
  var cases = 0;
  for (final markerDurable in [false, true]) {
    cases++;
    final actual = applyInPlaceTransition(
      CommitState.baseDurable,
      TransitionEvent.persistFinalized,
      TransitionContext(finalizedMarkerDurable: markerDurable),
    );
    requireInvariant(
      actual.accepted == markerDurable,
      'Finalized accepted without a durable marker.',
    );
  }
  return cases;
}

int _verifyWorkspaceDiscardEvidenceGate() {
  const cases = 1 << 13;
  for (var mask = 0; mask < cases; mask++) {
    bool bit(int index) => mask & (1 << index) != 0;
    final evidence = WorkspaceDiscardEvidence(
      cleanupDispositionWritten: bit(0),
      cleanupDispositionDurable: bit(1),
      cleanupDispositionProof: _cleanupProofFromBits(bit, 2),
      externallyConfirmedWrites: bit(10),
      externalSessionDisconnected: bit(11),
      lossScopeConfirmed: bit(12),
    );
    final actual = applyInPlaceTransition(
      CommitState.dirty,
      TransitionEvent.persistCleanupIntent,
      TransitionContext(workspaceDiscard: evidence),
    );
    final authorized = !bit(10) || (bit(11) && bit(12));
    final proofComplete = List.generate(
      8,
      (index) => bit(index + 2),
    ).every((value) => value);
    final expectedAccepted = bit(0) && bit(1) && proofComplete && authorized;
    final expectedState = expectedAccepted
        ? CommitState.workspaceCleanupPending
        : CommitState.dirty;
    requireInvariant(
      actual.accepted == expectedAccepted && actual.state == expectedState,
      'Workspace discard bypassed its durable disposition or authorization.',
    );
  }
  return cases;
}

int _verifyFinalizedCleanupIntentEvidenceGate() {
  const cases = 1 << 10;
  for (var mask = 0; mask < cases; mask++) {
    bool bit(int index) => mask & (1 << index) != 0;
    final evidence = CleanupIntentEvidence(
      dispositionWritten: bit(0),
      dispositionDurable: bit(1),
      dispositionProof: _cleanupProofFromBits(bit, 2),
    );
    final actual = applyInPlaceTransition(
      CommitState.finalized,
      TransitionEvent.persistCleanupIntent,
      TransitionContext(finalizedCleanupIntent: evidence),
    );
    final expected = List.generate(10, bit).every((value) => value);
    requireInvariant(
      actual.accepted == expected &&
          actual.state ==
              (expected ? CommitState.cleanupPending : CommitState.finalized),
      'Finalized cleanup began before its durable disposition was verified.',
    );
  }
  return cases;
}

int _verifyCleanupCompletionEvidenceGate() {
  var cases = 0;
  for (var mask = 0; mask < 1 << 7; mask++) {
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
    final expected = List.generate(7, bit).every((value) => value);
    for (final state in [
      CommitState.workspaceCleanupPending,
      CommitState.cleanupPending,
    ]) {
      cases++;
      final actual = applyInPlaceTransition(
        state,
        TransitionEvent.cleanupSucceeded,
        TransitionContext(cleanupCompletion: evidence),
      );
      requireInvariant(
        actual.accepted == expected &&
            actual.state == (expected ? CommitState.clean : state),
        'Cleanup reported Clean without complete durable absence evidence.',
      );
    }
  }
  return cases;
}

int _verifyCleanupDispositionRecoveryProofGate() {
  const cases = 1 << 8;
  for (var mask = 0; mask < cases; mask++) {
    bool bit(int index) => mask & (1 << index) != 0;
    final observation = RecoveryObservation(
      state: CommitState.workspaceCleanupPending,
      journalPresent: false,
      manifestPresent: false,
      manifestValid: false,
      units: const <CommitUnitImage>[],
      sourceBindingValid: false,
      dependenciesValid: false,
      cleanupDisposition: _cleanupProofFromBits(bit, 0),
    );
    final actual = recoverInPlace(observation);
    final expected = List.generate(8, bit).every((value) => value);
    requireInvariant(
      actual.action ==
          (expected
              ? RecoveryAction.cleanupWorkspaceJournal
              : RecoveryAction.recoveryBlocked),
      'Cleanup recovery accepted an incomplete disposition scope proof.',
    );
  }
  return cases;
}

CleanupDispositionProof _cleanupProofFromBits(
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

int _verifyWorkspacePublicationEvidenceGate() {
  const cases = 1 << 3;
  for (var mask = 0; mask < cases; mask++) {
    bool bit(int index) => mask & (1 << index) != 0;
    final evidence = WorkspacePublicationEvidence(
      cowRecordDurable: bit(0),
      commitMarkerDurable: bit(1),
      readBackAuthenticated: bit(2),
    );
    final actual = applyInPlaceTransition(
      CommitState.clean,
      TransitionEvent.publishWorkspaceDurableEdit,
      TransitionContext(workspacePublication: evidence),
    );
    final expected = bit(0) && bit(1) && bit(2);
    requireInvariant(
      actual.accepted == expected,
      'Dirty accepted before WorkspaceDurable publication evidence.',
    );
  }
  return cases;
}

int _verifyPreparationCancelEvidenceGate() {
  var cases = 0;
  for (final cleanupSucceeded in [false, true]) {
    cases++;
    final actual = applyInPlaceTransition(
      CommitState.preparing,
      TransitionEvent.cancelPreparing,
      TransitionContext(preparationCleanupSucceeded: cleanupSucceeded),
    );
    requireInvariant(
      actual.accepted &&
          actual.state ==
              (cleanupSucceeded ? CommitState.dirty : CommitState.preparing),
      'Preparing cancellation hid preparation-artifact cleanup failure.',
    );
  }
  return cases;
}

Iterable<List<CommitUnitImage>> _unitImageCases() sync* {
  yield const <CommitUnitImage>[];
  for (final first in CommitUnitImage.values) {
    for (final second in CommitUnitImage.values) {
      yield [first, second];
    }
  }
}

bool _isExpectedSafeUnit(CommitUnitImage image) =>
    image == CommitUnitImage.before || image == CommitUnitImage.after;

bool _isExpectedIrreversibleState(CommitState state) => switch (state) {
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

bool _expectedContainerDurable(CommitState state) =>
    state == CommitState.finalized || state == CommitState.cleanupPending;
