import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';

import 'product_flow_support.dart';
import 'outbox_history_support.dart';
import 'send_origin_support.dart';

typedef Operation = SecureCommunicationDurableJobOperation;

void main() {
  testWidgets('history cancellation creates no command or outbox read', (
    tester,
  ) async {
    final fixture = ProductFlowFixture()
      ..outboxHistory = historyBytes([historyEntry()]);
    final state = await _mount(tester, fixture);
    final reading = expectLater(state.readOutbox(), throwsA(anything));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();
    await reading;
    expect(fixture.requests.map((r) => r.operation), [Operation.outboxList]);
    expect(
      fixture.requests.single.commandId.every((byte) => byte == 0),
      isTrue,
    );
    expect(fixture.entries, isEmpty);
    expect(state.workflow.requiresRecovery(state.sessionKey!), isFalse);
  });

  testWidgets('history rejects an exact read for a different native command', (
    tester,
  ) async {
    final fixture = ProductFlowFixture();
    final state = await _mount(tester, fixture);
    final wire = flowBytes(3, 5);
    final origin = originFixture(wire: wire, operation: 5, generation: 9);
    final entry = historyEntry(origin: origin)
      ..['commandId'] = historyEntry(sequence: 99)['commandId'];
    fixture.outboxHistory = historyBytes([entry]);
    fixture.nextResult = flowResult(
      Operation.outboxRead,
      wire: wire,
      sendOrigin: origin,
    );
    final reading = expectLater(state.readOutbox(), throwsFormatException);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Message  #0'));
    await tester.pumpAndSettle();
    await reading;
    expect(state.outgoing, isNull);
    expect(fixture.requests.where((r) => r.operation.journalsResult), isEmpty);
  });

  for (final revoke in [false, true]) {
    testWidgets(
      'history rejects selection after ${revoke ? 'revocation' : 'session change'}',
      (tester) async {
        final fixture = ProductFlowFixture()
          ..outboxHistory = historyBytes([historyEntry()]);
        final state = await _mount(tester, fixture);
        final reading = expectLater(state.readOutbox(), throwsStateError);
        await tester.pumpAndSettle();
        if (revoke) {
          state.admitted = false;
        } else {
          state.selectSession(await state.attach(10));
        }
        await tester.tap(find.text('Message  #0'));
        await tester.pumpAndSettle();
        await reading;
        expect(state.outgoing, isNull);
        expect(fixture.requests.map((r) => r.operation), [
          Operation.outboxList,
        ]);
      },
    );
  }
}

Future<ProductFlowState> _mount(
  WidgetTester tester,
  ProductFlowFixture fixture,
) async {
  await tester.pumpWidget(MaterialApp(home: ProductFlowHarness(fixture)));
  final state = tester.state<ProductFlowState>(find.byType(ProductFlowHarness));
  state.selectSession(await state.attach(9));
  return state;
}
