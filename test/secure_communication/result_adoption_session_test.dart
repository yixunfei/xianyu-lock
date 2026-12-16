import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'product_flow_support.dart';
import 'support.dart';

typedef JobOperation = SecureCommunicationDurableJobOperation;

void main() {
  _registerSnapshotOwnership();
  testWidgets(
    'late original command recovery never reveals in another session',
    (tester) async {
      final fixture = ProductFlowFixture();
      final state = await _mount(tester, fixture);
      final original = await state.attach(9);
      final other = await state.attach(10);
      state.selectSession(original);
      fixture.nextResult = flowResult(
        JobOperation.applicationReceive,
        message: TestProtectedMessageHandle(),
      );
      final committed = await state.workflow.execute(
        sessionKey: original,
        operation: JobOperation.applicationReceive,
        currentSlot: 12,
        wire: flowBytes(3, 7),
      );
      committed.dispose();
      state.workflow.requireResultRecovery(original);
      final message = TestProtectedMessageHandle();
      fixture.nextResult = flowResult(
        JobOperation.commandResultRead,
        originalOperation: JobOperation.applicationReceive,
        message: message,
      );
      fixture.onRequest = (request) {
        if (request.operation == JobOperation.commandResultRead) {
          state.selectSession(other);
        }
      };
      final recovering = expectLater(
        state.recoverCommand(),
        throwsA(CommunicationOperationIssue.sessionMismatch),
      );
      await recovering;
      expect((state.surface as TestProtectedSurface).showCalls, 0);
      expect(message.disposed, isTrue);
      expect(state.workflow.requiresRecovery(original), isTrue);
      expect(state.workflow.requiresRecovery(other), isFalse);
      expect(
        fixture.requests.where((r) => r.operation.journalsResult),
        hasLength(1),
      );
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
  testWidgets(
    'session change during revalidation prevents protected result display',
    (tester) async {
      final fixture = ProductFlowFixture();
      final state = await _mount(tester, fixture);
      final original = await state.attach(9);
      final other = await state.attach(10);
      state.selectSession(original);
      final message = TestProtectedMessageHandle();
      state.revalidation = () async => state.selectSession(other);
      await expectLater(
        state.acceptResult(
          flowResult(JobOperation.applicationReceive, message: message),
        ),
        throwsA(CommunicationOperationIssue.sessionMismatch),
      );
      expect((state.surface as TestProtectedSurface).showCalls, 0);
      expect(message.disposed, isTrue);
      expect(fixture.requests, isEmpty);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _registerSnapshotOwnership() {
  testWidgets('late snapshot restore cannot replace another session state', (
    tester,
  ) async {
    final fixture = ProductFlowFixture();
    final state = await _mount(tester, fixture);
    final original = await state.attach(9);
    final other = await state.attach(10);
    state.selectSession(original);
    fixture.nextResult = flowResult(
      JobOperation.snapshotRestore,
      phase: 3,
      epoch: 9,
    );
    fixture.onRequest = (request) {
      if (request.operation == JobOperation.snapshotRestore) {
        state.selectSession(other);
        state.phase = 2;
        state.epoch = 4;
      }
    };
    await expectLater(
      state.receiveArtifact(
        SecureCommunicationArtifact(
          kind: 'snapshot',
          generation: flowBytes(16, 9),
          senderRole: 1,
          slot: 12,
          bytes: flowBytes(128, 5),
        ),
      ),
      throwsA(CommunicationOperationIssue.sessionMismatch),
    );
    expect(state.sessionKey, other);
    expect(state.phase, 2);
    expect(state.epoch, 4);
    expect((state.surface as TestProtectedSurface).showCalls, 0);
  });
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
