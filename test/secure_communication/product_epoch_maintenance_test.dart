import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'product_flow_support.dart';

typedef Operation = SecureCommunicationDurableJobOperation;

void main() {
  _epochTransitionTests();
  _recoveryAdoptionTests();
}

void _epochTransitionTests() {
  testWidgets(
    'due follower prepares request before any plaintext prompt and retries exact result',
    (tester) async {
      final fixture = ProductFlowFixture()..updateDue = true;
      final state = await mount(tester, fixture);
      fixture.nextResult = flowResult(
        Operation.updateRequestSend,
        wire: [16, 1],
      );
      // The harness has no prompt service: reaching plaintext input would fail.
      await state.send();
      expect(state.outgoing!.kind, 'updateRequest');
      expect(state.outgoing!.bytes, [16, 1]);
      expect(state.workflow.requiresRecovery(state.sessionKey!), isFalse);
      fixture.nextResult = flowResult(
        Operation.commandResultRead,
        originalOperation: Operation.updateRequestSend,
        wire: [16, 1],
      );
      await state.send();
      expect(state.outgoing!.bytes, [16, 1]);
      expect(
        fixture.requests.where(
          (r) => r.operation == Operation.updateRequestSend,
        ),
        hasLength(1),
      );
      expect(
        fixture.requests.where((r) => r.operation == Operation.applicationSend),
        isEmpty,
      );
      expect(
        fixture.requests
            .lastWhere((r) => r.operation == Operation.commandResultRead)
            .input,
        [0, 0, 0, 16],
      );
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );

  testWidgets('due coordinator prepares commit and preserves ACK barrier', (
    tester,
  ) async {
    final fixture = ProductFlowFixture()
      ..epoch = 2
      ..updateDue = true;
    final state = await mount(tester, fixture);
    fixture.nextResult = flowResult(Operation.commitPrepare, wire: [7, 2]);
    fixture.onRequest = (request) {
      if (request.operation == Operation.commitPrepare) fixture.phase = 5;
    };
    expect(await state.ensureCurrentEpoch(), isFalse);
    expect(state.outgoing!.kind, 'commit');
    expect(state.phase, 5);
    expect(await state.ensureCurrentEpoch(), isFalse);
    expect(
      fixture.requests.where((r) => r.operation.journalsResult),
      hasLength(1),
    );
  }, timeout: const Timeout(Duration(seconds: 10)));

  testWidgets(
    'authenticated update request is routed to atomic receive and commit operation',
    (tester) async {
      final fixture = ProductFlowFixture()..epoch = 2;
      final state = await mount(tester, fixture);
      fixture.nextResult = flowResult(
        Operation.updateRequestReceive,
        wire: [17, 2],
      );
      await state.receiveArtifact(
        SecureCommunicationArtifact(
          kind: 'updateRequest',
          generation: flowBytes(16, 9),
          senderRole: 2,
          slot: 12,
          bytes: flowBytes(4, 16),
        ),
      );
      final request = fixture.requests.first;
      expect(request.operation, Operation.updateRequestReceive);
      expect(request.updateSlot, 12);
      expect(state.outgoing!.kind, 'commit');
      expect(state.workflow.requiresRecovery(state.sessionKey!), isFalse);
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );
}

void _recoveryAdoptionTests() {
  testWidgets(
    'restart requires result adoption before identity export with retained sessions',
    (tester) async {
      final fixture = ProductFlowFixture();
      var state = await mount(tester, fixture);
      fixture.nextResult = flowResult(
        Operation.initiatorBootstrap,
        wire: [2, 1],
      );
      await state.bootstrap();
      expect(state.workflow.canExportIdentityRecovery, isTrue);
      await tester.pumpWidget(const SizedBox());
      state = await mount(tester, fixture);
      expect(state.workflow.sessionKeys, isNotEmpty);
      expect(state.workflow.canExportIdentityRecovery, isFalse);
      fixture.nextResult = flowResult(
        Operation.commandResultRead,
        originalOperation: Operation.initiatorBootstrap,
        wire: [2, 1],
      );
      await state.recoverCommand();
      expect(state.workflow.canExportIdentityRecovery, isTrue);
      expect(state.workflow.sessionKeys, isNotEmpty);
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );
}

Future<ProductFlowState> mount(
  WidgetTester tester,
  ProductFlowFixture fixture,
) async {
  await tester.pumpWidget(MaterialApp(home: ProductFlowHarness(fixture)));
  final state = tester.state<ProductFlowState>(find.byType(ProductFlowHarness));
  state.selectSession(await state.attach(9));
  return state;
}
