import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_guide.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_section.dart';

void main() {
  testWidgets('folding retains a channel draft and selection reveals it', (
    tester,
  ) async {
    final text = TextEditingController(text: 'configured peer');
    addTearDown(text.dispose);
    Widget app(bool reveal) => MaterialApp(
      home: Scaffold(
        body: SecureCommunicationSection(
          title: 'Channel',
          reveal: reveal,
          child: TextField(controller: text),
        ),
      ),
    );
    await tester.pumpWidget(app(false));
    final state = tester.state(find.byType(TextField, skipOffstage: false));
    expect(find.byType(TextField), findsNothing);
    await tester.pumpWidget(app(true));
    await tester.pumpAndSettle();
    expect(find.byType(TextField), findsOneWidget);
    await tester.enterText(find.byType(TextField), 'edited peer');
    await tester.tap(find.text('Channel'));
    await tester.pumpAndSettle();
    expect(find.byType(TextField), findsNothing);
    expect(
      tester.state(find.byType(TextField, skipOffstage: false)),
      same(state),
    );
    expect(text.text, 'edited peer');
  });

  testWidgets('changing the selected channel collapses the previous section', (
    tester,
  ) async {
    Widget app(String selected) => MaterialApp(
      home: Scaffold(
        body: Column(
          children: [
            SecureCommunicationSection(
              title: 'LAN',
              reveal: selected == 'lan',
              child: const Text('LAN controls'),
            ),
            SecureCommunicationSection(
              title: 'Direct',
              reveal: selected == 'direct',
              child: const Text('Direct controls'),
            ),
          ],
        ),
      ),
    );

    await tester.pumpWidget(app('lan'));
    await tester.pumpAndSettle();
    expect(find.text('LAN controls'), findsOneWidget);
    expect(find.text('Direct controls'), findsNothing);

    await tester.pumpWidget(app('direct'));
    await tester.pumpAndSettle();
    expect(find.text('LAN controls'), findsNothing);
    expect(find.text('Direct controls'), findsOneWidget);
  });

  _registerHelpDialog();
}

void _registerHelpDialog() {
  testWidgets(
    'help opens a bounded independently scrollable guide and closes',
    (tester) async {
      tester.view.physicalSize = const Size(390, 700);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: Builder(
              builder: (context) => IconButton(
                icon: const Icon(Icons.help_outline),
                onPressed: () => showSecureCommunicationGuide(context),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.byIcon(Icons.help_outline));
      await tester.pumpAndSettle();
      expect(find.text('Secure communication guide'), findsOneWidget);
      await tester.scrollUntilVisible(
        find.text('Self-hosted rendezvous coordination'),
        300,
        scrollable: find.byType(Scrollable).first,
      );
      expect(find.text('Self-hosted rendezvous coordination'), findsOneWidget);
      await tester.scrollUntilVisible(
        find.text('Interruptions and troubleshooting'),
        300,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.tap(find.text('Interruptions and troubleshooting'));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      await tester.tap(find.byKey(const ValueKey('communication_guide_close')));
      await tester.pumpAndSettle();
      expect(find.byType(SecureCommunicationGuide), findsNothing);
    },
  );
}
