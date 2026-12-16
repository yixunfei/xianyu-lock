import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/pending_pairing_setup.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'product_flow_support.dart';

void main() {
  _registerSelectionTests();
  _registerRestorationFailureTests();
  _registerPublicationTests();
  _registerResetTests();
}

void _registerSelectionTests() {
  testWidgets(
    'activation uses each session admission instead of pending pairing',
    (tester) async {
      final fixture = ProductFlowFixture()..setup = _setup(9, admitted: true);
      final otherAdmission = FlowAdmission();
      fixture.sessionAdmissions[8] = otherAdmission;
      final state = await _mount(tester, fixture);
      await state.restorePendingPairing();
      final first = state.sessionKey!;
      final second = await state.attach(8);
      await state.activateSession(second);
      expect(state.appliedTransportAdmissions.last, same(otherAdmission));
      expect(state.admission, same(fixture.trusted));
      await state.activateSession(first);
      expect(state.appliedTransportAdmissions.last, same(fixture.trusted));
      await state.activateSession(second);
      await state.restorePendingPairing();
      expect(state.appliedTransportAdmissions.last, same(fixture.trusted));
    },
  );

  testWidgets('pending pairing and each conversation retain their own export', (
    tester,
  ) async {
    final fixture = ProductFlowFixture()..setup = _setup(9);
    final state = await _mount(tester, fixture);
    await state.restorePendingPairing();
    final invitation = _artifact('invitation', 9);
    state.outgoing = invitation;
    final other = await state.attach(8);
    state.selectSession(other);
    final message = _artifact('message', 8);
    state.outgoing = message;
    state.phase = 3;
    state.epoch = 2;
    expect(state.hasCurrentInvitation, isFalse);
    expect(state.hasCurrentPeerInvitation, isFalse);
    await expectLater(
      state.confirmPairing(),
      throwsA(CommunicationOperationIssue.sessionMismatch),
    );
    await state.restorePendingPairing();
    expect(state.sessionKey, isNull);
    expect(state.generation, flowBytes(16, 9));
    expect(state.hasCurrentInvitation, isTrue);
    expect(state.outgoing, same(invitation));
    expect(state.phase, 0);
    state.selectSession(other);
    expect(state.outgoing, same(message));
    expect(state.phase, 3);
    expect(state.epoch, 2);
  }, timeout: const Timeout(Duration(seconds: 30)));

  testWidgets(
    'restoring an attached pairing selects the original trusted session',
    (tester) async {
      final fixture = ProductFlowFixture()..setup = _setup(9, admitted: true);
      final state = await _mount(tester, fixture);
      final original = await state.attach(9);
      final other = await state.attach(8);
      state.selectSession(original);
      final originalWire = _artifact('bootstrap', 9);
      state.outgoing = originalWire;
      state.phase = 2;
      state.selectSession(other);
      await state.restorePendingPairing();
      expect(state.sessionKey, original);
      expect(state.outgoing, same(originalWire));
      expect(state.phase, 2);
      expect(fixture.invitationRecoveries, 0);
      expect(state.workflow.sessionKeys, hasLength(2));
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _registerRestorationFailureTests() {
  testWidgets('mismatched persisted admission cannot switch conversations', (
    tester,
  ) async {
    final fixture = ProductFlowFixture()
      ..setup = SecureCommunicationPendingPairingSetup(
        revision: 1,
        generation: flowBytes(16, 9),
        role: 1,
        localInvitation: flowBytes(16, 3),
        peerInvitation: flowBytes(16, 4),
        admission: flowBytes(16, 7),
      );
    final state = await _mount(tester, fixture);
    await state.attach(9);
    final other = await state.attach(8);
    state.selectSession(other);
    await expectLater(state.restorePendingPairing(), throwsStateError);
    expect(state.sessionKey, other);
    expect(fixture.invitationRecoveries, 0);
  }, timeout: const Timeout(Duration(seconds: 30)));

  testWidgets(
    'failed invitation recovery disposes temporary handles and keeps selection',
    (tester) async {
      final fixture = ProductFlowFixture()
        ..setup = _setup(9)
        ..rejectPeerRecovery = true;
      final state = await _mount(tester, fixture);
      final other = await state.attach(8);
      state.selectSession(other);
      final outgoing = _artifact('message', 8);
      state.outgoing = outgoing;
      await expectLater(state.restorePendingPairing(), throwsStateError);
      expect(state.sessionKey, other);
      expect(state.outgoing, same(outgoing));
      expect(fixture.openedInvitations.single.disposed, isTrue);
      fixture.rejectPeerRecovery = false;
      await state.restorePendingPairing();
      expect(state.generation, flowBytes(16, 9));
      expect(state.hasCurrentPeerInvitation, isTrue);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _registerPublicationTests() {
  testWidgets(
    'failed initial publication leaves start available and never replaces saved pairing',
    (tester) async {
      final fixture = ProductFlowFixture()..rejectSave = true;
      final state = await _mount(tester, fixture);
      await expectLater(state.startPairing(), throwsStateError);
      expect(state.generation, isNull);
      expect(state.pendingSetup, isNull);
      expect(state.publications, 0);
      fixture.rejectSave = false;
      fixture.setup = _setup(9);
      await expectLater(
        state.startPairing(),
        throwsA(CommunicationOperationIssue.pendingPairingExists),
      );
      expect(fixture.setup!.generation, flowBytes(16, 9));
      expect(state.publications, 0);
      fixture.setup = null;
      await state.startPairing();
      expect(state.publications, 1);
      expect(state.hasCurrentInvitation, isTrue);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _registerResetTests() {
  testWidgets(
    'reset requires confirmation and preserves the selected established session export',
    (tester) async {
      final fixture = ProductFlowFixture()..setup = _setup(9);
      final state = await _mount(tester, fixture);
      final other = await state.attach(8);
      state.selectSession(other);
      final outgoing = _artifact('message', 8);
      state.outgoing = outgoing;
      state.approveReset = false;
      await expectLater(
        state.resetPairing(),
        throwsA(CommunicationOperationIssue.cancelled),
      );
      expect(fixture.setup, isNotNull);
      expect(state.sessionKey, other);
      state.approveReset = true;
      await state.resetPairing();
      expect(fixture.setup, isNull);
      expect(state.sessionKey, isNull);
      state.selectSession(other);
      expect(state.outgoing, same(outgoing));
      expect(state.workflow.sessionKeys, [other]);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );

  testWidgets(
    'switching and resetting never disposes a borrowed session admission',
    (tester) async {
      final fixture = ProductFlowFixture()..setup = _setup(9, admitted: true);
      final state = await _mount(tester, fixture);
      await state.restorePendingPairing();
      state.selectSession(await state.attach(8));
      await state.resetPairing();
      expect(fixture.trusted.disposed, isFalse);
      expect(state.retainedAdmissions, [fixture.trusted]);
      await tester.pumpWidget(const SizedBox());
      expect(fixture.trusted.disposed, isTrue);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

Future<ProductFlowState> _mount(
  WidgetTester tester,
  ProductFlowFixture fixture,
) async {
  final key = GlobalKey<ProductFlowState>();
  await tester.pumpWidget(
    MaterialApp(home: ProductFlowHarness(fixture, key: key)),
  );
  return key.currentState!;
}

SecureCommunicationPendingPairingSetup _setup(
  int id, {
  bool admitted = false,
}) => SecureCommunicationPendingPairingSetup(
  revision: 1,
  generation: flowBytes(16, id),
  role: 1,
  localInvitation: flowBytes(16, 3),
  peerInvitation: flowBytes(16, 4),
  admission: admitted ? flowBytes(16, 2) : null,
);

SecureCommunicationArtifact _artifact(String kind, int id) =>
    SecureCommunicationArtifact(
      kind: kind,
      generation: flowBytes(16, id),
      senderRole: 1,
      slot: 12,
      bytes: flowBytes(3, id),
    );
