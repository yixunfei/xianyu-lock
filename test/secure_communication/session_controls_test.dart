import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_session_controls.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('Welcome can resume pending bootstrap only for the initiator', (
    tester,
  ) async {
    for (final role in [1, 2]) {
      for (final phase in [0, 1, 2, 3, 5, 6]) {
        await _mount(tester, role: role, phase: phase);
        expect(_enabled(tester, 'bootstrap'), role == 1 && phase <= 1);
        expect(_enabled(tester, 'send'), phase == 3);
        expect(_enabled(tester, 'recover'), isFalse);
      }
    }
  }, timeout: const Timeout(Duration(seconds: 30)));

  testWidgets('recovery barrier blocks mutation and snapshot export', (
    tester,
  ) async {
    await _mount(tester, phase: 3, recovery: true, canRecover: true);
    for (final action in ['bootstrap', 'send', 'commit', 'snapshot']) {
      expect(_enabled(tester, action), isFalse);
    }
    for (final action in ['recover', 'inspect', 'outbox']) {
      expect(_enabled(tester, action), isTrue);
    }
    final calls = <SecureCommunicationSessionAction>[];
    await _mount(tester, phase: 3, canRecover: true, onAction: calls.add);
    expect(find.text('Recover last result'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('secure_durable_recover')));
    expect(calls, [SecureCommunicationSessionAction.recover]);
  }, timeout: const Timeout(Duration(seconds: 30)));

  testWidgets(
    'epoch coordinator and host admission govern narrow-screen controls',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(320, 640));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await _mount(tester, phase: 3);
      expect(_enabled(tester, 'commit'), isTrue);
      expect(tester.takeException(), isNull);
      await _mount(tester, phase: 3, coordinator: false);
      expect(_enabled(tester, 'commit'), isFalse);
      await _mount(tester, phase: 3, enabled: false, canRecover: true);
      for (final action in SecureCommunicationSessionAction.values) {
        expect(_enabled(tester, action.name), isFalse);
      }
      expect(tester.takeException(), isNull);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );

  testWidgets('send is the primary action and maintenance stays folded', (
    tester,
  ) async {
    await _mount(tester, phase: 3);
    expect(
      tester
          .widget<FilledButton>(
            find.byKey(const ValueKey('secure_durable_send')),
          )
          .onPressed,
      isNotNull,
    );
    expect(find.byKey(const ValueKey('secure_durable_snapshot')), findsNothing);
    await tester.tap(find.text('More conversation actions'));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey('secure_durable_snapshot')),
      findsOneWidget,
    );
  });
}

bool _enabled(WidgetTester tester, String action) =>
    tester
        .widget<ButtonStyleButton>(
          find.byKey(ValueKey('secure_durable_$action'), skipOffstage: false),
        )
        .onPressed !=
    null;

Future<void> _mount(
  WidgetTester tester, {
  int role = 1,
  required int phase,
  bool recovery = false,
  bool canRecover = false,
  bool enabled = true,
  bool coordinator = true,
  ValueChanged<SecureCommunicationSessionAction>? onAction,
}) => tester.pumpWidget(
  MaterialApp(
    home: Scaffold(
      body: SingleChildScrollView(
        child: SecureCommunicationSessionControls(
          enabled: enabled,
          recoveryRequired: recovery,
          canRecover: canRecover,
          role: role,
          phase: phase,
          epoch: 1,
          coordinatesEpoch: coordinator,
          onAction: onAction ?? (_) {},
        ),
      ),
    ),
  ),
);
