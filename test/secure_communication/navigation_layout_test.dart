import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_shell.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'navigation_test_support.dart';

void main() {
  testWidgets('navigation and resize preserve drafts and mounted owners', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 900);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final controller = TextEditingController();
    final focus = FocusNode();
    addTearDown(controller.dispose);
    addTearDown(focus.dispose);
    var selected = SecureCommunicationDestination.channels;
    await tester.pumpWidget(
      MaterialApp(
        home: StatefulBuilder(
          builder: (context, setState) {
            void select(SecureCommunicationDestination value) {
              setState(() => selected = value);
            }

            return SecureCommunicationNavigation(
              selected: selected,
              onSelected: select,
              child: SecureCommunicationShell(
                title: 'Secure communication',
                selected: selected,
                onSelected: select,
                child: SecureCommunicationDestinationView(
                  destinations: const {SecureCommunicationDestination.channels},
                  child: TextField(controller: controller, focusNode: focus),
                ),
              ),
            );
          },
        ),
      ),
    );
    await tester.enterText(find.byType(TextField), 'configured peer');
    final owner = tester.state(find.byType(TextField));
    expect(focus.hasFocus, isTrue);
    await navigateCommunication(tester, SecureCommunicationDestination.history);
    expect(find.byType(TextField), findsNothing);
    expect(focus.hasFocus, isFalse);
    expect(
      tester.state(find.byType(TextField, skipOffstage: false)),
      same(owner),
    );
    tester.view.physicalSize = const Size(360, 740);
    await tester.pumpAndSettle();
    await navigateCommunication(
      tester,
      SecureCommunicationDestination.channels,
    );
    expect(tester.state(find.byType(TextField)), same(owner));
    expect(controller.text, 'configured peer');
    expect(tester.takeException(), isNull);
  }, timeout: const Timeout(Duration(seconds: 30)));

  _registerCompactNavigation();
}

void _registerCompactNavigation() {
  testWidgets(
    'compact navigation stays reachable after scrolling at large text',
    (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(320, 640);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      var selected = SecureCommunicationDestination.conversation;
      await tester.pumpWidget(
        MaterialApp(
          home: StatefulBuilder(
            builder: (context, setState) => MediaQuery(
              data: MediaQuery.of(context)
                  .copyWith(textScaler: TextScaler.linear(1.5)),
              child: SecureCommunicationShell(
                title: 'Secure communication',
                selected: selected,
                onSelected: (value) => setState(() => selected = value),
                child: const SizedBox(height: 2200, child: Text('Content')),
              ),
            ),
          ),
        ),
      );
      final scroll = find.byType(SingleChildScrollView);
      await tester.drag(scroll, const Offset(0, -1000));
      await tester.pumpAndSettle();
      await navigateCommunication(
        tester,
        SecureCommunicationDestination.security,
      );
      expect(selected, SecureCommunicationDestination.security);
      expect(find.text('Security & diagnostics'), findsWidgets);
      expect(tester.takeException(), isNull);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}
