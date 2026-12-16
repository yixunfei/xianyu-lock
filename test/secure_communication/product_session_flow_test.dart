import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/protected_message_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'product_flow_support.dart';
import 'support.dart';
import 'send_origin_support.dart';
import 'outbox_history_support.dart';

typedef JobOperation = SecureCommunicationDurableJobOperation;

void main() {
  _registerWelcomeTests();
  _registerMessageAndEpochTests();
  _registerRecoveryTests();
  _registerLocalIdentityRecoveryTests();
  _registerOutboxOriginTests();
}

void _registerOutboxOriginTests() {
  testWidgets(
    'business output without origin retains command recovery barrier',
    (tester) async {
      final fixture = ProductFlowFixture();
      final state = await _mount(tester, fixture);
      state.selectSession(await state.attach(9));
      fixture.nextResult = flowResult(
        JobOperation.initiatorBootstrap,
        wire: [10, 11],
        includeOrigin: false,
      );
      await expectLater(state.bootstrap(), throwsFormatException);
      expect(state.outgoing, isNull);
      expect(state.workflow.requiresRecovery(state.sessionKey!), isTrue);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
  testWidgets(
    'outbox recovery uses native type and slot without a type dialog',
    (tester) async {
      final fixture = ProductFlowFixture();
      final state = await _mount(tester, fixture);
      state.selectSession(await state.attach(9));
      final wire = flowBytes(4, 5);
      final origin = originFixture(
        wire: wire,
        operation: 7,
        generation: 9,
        slot: 11,
      );
      fixture.nextResult = flowResult(
        JobOperation.outboxRead,
        wire: wire,
        sendOrigin: origin,
      );
      fixture.outboxHistory = historyBytes([historyEntry(origin: origin)]);
      final reading = expectLater(state.readOutbox(), completes);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Key rotation  #0'));
      await tester.pumpAndSettle();
      await reading;
      expect(state.outgoing!.kind, 'commit');
      expect(state.outgoing!.slot, 11);
      expect(state.outgoing!.bytes, wire);
      expect(state.outgoing!.nativeOrigin, same(origin));
      expect(find.byType(AlertDialog), findsNothing);
      expect(
        fixture.requests.where((r) => r.operation.journalsResult),
        isEmpty,
      );
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _registerLocalIdentityRecoveryTests() {
  testWidgets(
    'identity-only recovery can subsequently reopen the session catalog',
    (tester) async {
      final fixture = ProductFlowFixture();
      var state = await _mount(tester, fixture);
      state.selectSession(await state.attach(9));
      fixture.nextResult = flowResult(
        JobOperation.initiatorBootstrap,
        wire: [50, 51],
      );
      await state.bootstrap();
      await tester.pumpWidget(const SizedBox());
      state = await _mount(tester, fixture);
      state.identity = null;
      await state.recoverLocalIdentity();
      expect(state.workflow.sessionKeys, isEmpty);
      fixture.rejectCatalog = true;
      await expectLater(state.openIdentity(create: false), throwsStateError);
      expect(state.identity, same(fixture.identity));
      expect(fixture.identity.disposed, isFalse);
      fixture.rejectCatalog = false;
      await state.openIdentity(create: false);
      expect(state.workflow.sessionKeys, hasLength(1));
      expect(state.workflow.requiresRecovery(state.sessionKey!), isTrue);
      state.workflow.dispose();
      expect(fixture.identity.disposed, isFalse);
      await tester.pumpWidget(const SizedBox());
      expect(fixture.identity.disposed, isTrue);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _registerWelcomeTests() {
  testWidgets('Welcome and ACK follow the actual product receive actions', (
    tester,
  ) async {
    final pair = await _mountPair(tester);
    pair.first.fixture.phase = 2;
    pair.first.fixture.nextResult = flowResult(
      JobOperation.initiatorBootstrap,
      wire: [10, 11],
    );
    await pair.first.state.bootstrap();
    final welcome = pair.first.state.outgoing!;
    expect(welcome.kind, 'bootstrap');
    expect(pair.first.state.phase, 2);
    pair.second.fixture.nextResult = flowResult(
      JobOperation.recipientJoin,
      wire: [12, 13],
    );
    await pair.second.state.receiver.accept(welcome);
    final ack = pair.second.state.outgoing!;
    expect(ack.kind, 'bootstrapAck');
    expect(ack.senderRole, 2);
    pair.first.fixture.phase = 3;
    pair.first.fixture.nextResult = flowResult(
      JobOperation.initiatorBootstrapAck,
    );
    await pair.first.state.receiver.accept(ack);
    expect(pair.first.state.phase, 3);
    expect(pair.first.state.outgoing, isNull);
    expect(
      pair.first.fixture.requests
          .where((r) => r.operation.journalsResult)
          .map((r) => r.operation),
      [JobOperation.initiatorBootstrap, JobOperation.initiatorBootstrapAck],
    );
  }, timeout: const Timeout(Duration(seconds: 30)));
}

void _registerMessageAndEpochTests() {
  testWidgets(
    'bidirectional message results preserve ciphertext and protected handles',
    (tester) async {
      final pair = await _mountPair(tester);
      for (final (sender, recipient) in [
        (pair.first, pair.second),
        (pair.second, pair.first),
      ]) {
        final wire = [20, sender.state.role];
        sender.fixture.nextResult = flowResult(
          JobOperation.applicationSend,
          wire: wire,
          role: sender.state.role,
        );
        final source = TestNativePlaintextSource(8);
        await sender.state.acceptResult(
          await sender.state.workflow.execute(
            sessionKey: sender.state.sessionKey!,
            operation: JobOperation.applicationSend,
            currentSlot: 12,
            plaintext: source,
          ),
        );
        source.dispose();
        final message = TestProtectedMessageHandle();
        recipient.fixture.nextResult = flowResult(
          JobOperation.applicationReceive,
          message: message,
        );
        await recipient.state.receiver.accept(sender.state.outgoing!);
        expect(sender.state.outgoing!.bytes, wire);
        expect(message.disposed, isTrue);
        expect((recipient.state.surface as TestProtectedSurface).showCalls, 1);
        expect(
          recipient.state.workflow.requiresRecovery(
            recipient.state.sessionKey!,
          ),
          isFalse,
        );
      }
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );

  testWidgets(
    'two epoch updates retain ACK until exchange and clear confirmed commits',
    (tester) async {
      final pair = await _mountPair(tester);
      var epoch = 1;
      for (final (sender, recipient) in [
        (pair.first, pair.second),
        (pair.second, pair.first),
      ]) {
        epoch++;
        sender.fixture.phase = 5;
        sender.fixture.epoch = epoch;
        sender.fixture.nextResult = flowResult(
          JobOperation.commitPrepare,
          wire: [30, epoch],
          role: sender.state.role,
        );
        await sender.state.commit();
        expect(sender.state.phase, 5);
        recipient.fixture.epoch = epoch;
        recipient.fixture.nextResult = flowResult(
          JobOperation.commitReceive,
          wire: [31, epoch],
          role: recipient.state.role,
        );
        await recipient.state.receiver.accept(sender.state.outgoing!);
        expect(recipient.state.outgoing!.kind, 'commitAck');
        sender.fixture.phase = 3;
        sender.fixture.nextResult = flowResult(JobOperation.commitAck);
        await sender.state.receiver.accept(recipient.state.outgoing!);
        expect(sender.state.phase, 3);
        expect(sender.state.epoch, epoch);
        expect(sender.state.outgoing, isNull);
      }
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _registerRecoveryTests() {
  testWidgets(
    'failed result adoption and restart recover original command without sending again',
    (tester) async {
      final fixture = ProductFlowFixture()..rejectSnapshot = true;
      var state = await _mount(tester, fixture);
      state.selectSession(await state.attach(9));
      fixture.nextResult = flowResult(
        JobOperation.initiatorBootstrap,
        wire: [40, 41],
      );
      await expectLater(state.bootstrap(), throwsStateError);
      expect(state.workflow.requiresRecovery(state.sessionKey!), isTrue);
      expect(state.outgoing, isNull);
      final originalId = fixture.requests.first.commandId;
      await tester.pumpWidget(const SizedBox());
      fixture.rejectSnapshot = false;
      fixture.phase = 2;
      state = await _mount(tester, fixture);
      await state.openIdentity(create: false);
      expect(state.workflow.requiresRecovery(state.sessionKey!), isTrue);
      fixture.nextResult = flowResult(
        JobOperation.commandResultRead,
        originalOperation: JobOperation.initiatorBootstrap,
        wire: [40, 41],
      );
      await state.recoverCommand();
      expect(state.outgoing!.kind, 'bootstrap');
      expect(state.outgoing!.bytes, [40, 41]);
      expect(state.phase, 2);
      expect(state.workflow.requiresRecovery(state.sessionKey!), isFalse);
      final recovery = fixture.requests.singleWhere(
        (r) => r.operation == JobOperation.commandResultRead,
      );
      expect(recovery.commandId, originalId);
      expect(recovery.input, [0, 0, 0, 2]);
      expect(
        fixture.requests.where((r) => r.operation.journalsResult),
        hasLength(1),
      );
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );

  testWidgets(
    'cancelled message display preserves recovery barrier and releases the message',
    (tester) async {
      final fixture = ProductFlowFixture();
      final state = await _mount(tester, fixture);
      state.selectSession(await state.attach(9));
      state.surface = _CancelledSurface();
      final message = TestProtectedMessageHandle();
      fixture.nextResult = flowResult(
        JobOperation.applicationReceive,
        message: message,
      );
      await expectLater(
        state.receiver.accept(
          SecureCommunicationArtifact(
            kind: 'message',
            generation: flowBytes(16, 9),
            senderRole: 2,
            slot: 12,
            bytes: flowBytes(3, 7),
          ),
        ),
        throwsA(CommunicationOperationIssue.cancelled),
      );
      expect(message.disposed, isTrue);
      expect(state.workflow.requiresRecovery(state.sessionKey!), isTrue);
      expect(fixture.requests, hasLength(1));
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

typedef _Endpoint = ({ProductFlowFixture fixture, ProductFlowState state});

Future<({_Endpoint first, _Endpoint second})> _mountPair(
  WidgetTester tester,
) async {
  final first = ProductFlowFixture();
  final second = ProductFlowFixture();
  final firstKey = GlobalKey<ProductFlowState>();
  final secondKey = GlobalKey<ProductFlowState>();
  await tester.pumpWidget(
    MaterialApp(
      home: Column(
        children: [
          ProductFlowHarness(first, key: firstKey),
          ProductFlowHarness(second, key: secondKey),
        ],
      ),
    ),
  );
  firstKey.currentState!.selectSession(await firstKey.currentState!.attach(9));
  secondKey.currentState!.selectSession(
    await secondKey.currentState!.attach(9, role: 2),
  );
  return (
    first: (fixture: first, state: firstKey.currentState!),
    second: (fixture: second, state: secondKey.currentState!),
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

class _CancelledSurface implements ProtectedMessageSurfacePort {
  @override
  bool supports(SecureCommunicationProfile profile) => true;
  @override
  Future<void> show({
    required ProtectedMessageHandle message,
    required Duration maximumDuration,
  }) async => throw CommunicationOperationIssue.cancelled;
  @override
  Future<void> close(ProtectedSurfaceCloseReason reason) async {}
}
