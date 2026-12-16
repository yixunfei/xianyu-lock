import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'product_flow_support.dart';
import 'support.dart';

void main() {
  testWidgets(
    'media reception rejects wrong session, own role and recovery before native work',
    (tester) async {
      final fixture = ProductFlowFixture();
      await tester.pumpWidget(MaterialApp(home: ProductFlowHarness(fixture)));
      final state = tester.state<ProductFlowState>(
        find.byType(ProductFlowHarness),
      );
      final key = await state.attach(9);
      state.selectSession(key);
      for (final artifact in [_message(8, 2), _message(9, 1)]) {
        await expectLater(
          state.receiveExchangePayload(
            SecureCommunicationExchangePayload.artifact(artifact),
          ),
          throwsA(CommunicationOperationIssue.sessionMismatch),
        );
      }
      state.workflow.requireResultRecovery(key);
      await expectLater(
        state.receiveExchangePayload(
          SecureCommunicationExchangePayload.artifact(_message(9, 2)),
        ),
        throwsA(CommunicationOperationIssue.recoveryRequired),
      );
      expect(fixture.requests, isEmpty);
    },
    timeout: const Timeout(Duration(seconds: 15)),
  );

  testWidgets('media reception rechecks routing after runtime validation', (
    tester,
  ) async {
    final fixture = ProductFlowFixture();
    await tester.pumpWidget(MaterialApp(home: ProductFlowHarness(fixture)));
    final state = tester.state<ProductFlowState>(
      find.byType(ProductFlowHarness),
    );
    state.selectSession(await state.attach(9));
    final other = await state.attach(8);
    state.revalidation = () async => state.selectSession(other);
    await expectLater(
      state.receiveExchangePayload(
        SecureCommunicationExchangePayload.artifact(_message(9, 2)),
      ),
      throwsA(CommunicationOperationIssue.sessionMismatch),
    );
    expect(fixture.requests, isEmpty);
  }, timeout: const Timeout(Duration(seconds: 15)));

  testWidgets('matching media message enters protected native receive', (
    tester,
  ) async {
    final fixture = ProductFlowFixture();
    await tester.pumpWidget(MaterialApp(home: ProductFlowHarness(fixture)));
    final state = tester.state<ProductFlowState>(
      find.byType(ProductFlowHarness),
    );
    state.selectSession(await state.attach(9));
    final message = TestProtectedMessageHandle();
    fixture.nextResult = flowResult(
      SecureCommunicationDurableJobOperation.applicationReceive,
      message: message,
    );
    await state.receiveExchangePayload(
      SecureCommunicationExchangePayload.artifact(_message(9, 2)),
    );
    expect(fixture.requests.map((request) => request.operation), [
      SecureCommunicationDurableJobOperation.applicationReceive,
      SecureCommunicationDurableJobOperation.snapshotExport,
      // Reception also checks the post-receive update window before the
      // next send, which requires a fresh authenticated snapshot.
      SecureCommunicationDurableJobOperation.snapshotExport,
    ]);
    expect((state.surface as TestProtectedSurface).showCalls, 1);
    expect(message.disposed, isTrue);
  }, timeout: const Timeout(Duration(seconds: 15)));
}

SecureCommunicationArtifact _message(int generation, int role) =>
    SecureCommunicationArtifact(
      kind: 'message',
      generation: flowBytes(16, generation),
      senderRole: role,
      slot: 12,
      bytes: flowBytes(3, 1),
    );
