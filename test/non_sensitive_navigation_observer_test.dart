import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/app/non_sensitive_navigation_observer.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';

void main() {
  _registerPickerRevokedOnPop();
  _registerRetainedStackCleanup();
  for (final name in [null, '/tool/password_vault', '/unknown', '/']) {
    testWidgets('only reviewed replacement root can retain: $name', (
      tester,
    ) async {
      final observer = NonSensitiveNavigationObserver();
      final navigator = GlobalKey<NavigatorState>();
      await tester.pumpWidget(
        MaterialApp(
          navigatorKey: navigator,
          navigatorObservers: [observer],
          home: const Scaffold(),
        ),
      );
      expect(observer.canRetainContext, isTrue);
      navigator.currentState!.pushReplacement(
        MaterialPageRoute<void>(
          settings: RouteSettings(name: name),
          builder: (_) => const Scaffold(),
        ),
      );
      await tester.pumpAndSettle();
      expect(observer.canRetainContext, name == '/');
    });
  }
  testWidgets('vault below an allowed tool still requires workspace exit', (
    tester,
  ) async {
    final observer = NonSensitiveNavigationObserver();
    final navigator = GlobalKey<NavigatorState>();
    await tester.pumpWidget(
      MaterialApp(
        navigatorKey: navigator,
        navigatorObservers: [observer],
        home: const Scaffold(),
      ),
    );
    expect(observer.canRetainContext, isTrue);
    navigator.currentState!.push(
      MaterialPageRoute<void>(
        settings: const RouteSettings(name: '/tool/password_vault'),
        builder: (_) => const Scaffold(),
      ),
    );
    await tester.pumpAndSettle();
    expect(observer.canRetainContext, isFalse);
    navigator.currentState!.push(
      MaterialPageRoute<void>(
        settings: const RouteSettings(name: '/tool/text_crypto'),
        builder: (_) => const Scaffold(),
      ),
    );
    await tester.pumpAndSettle();
    expect(observer.canRetainContext, isFalse);
    navigator.currentState!.pop();
    await tester.pumpAndSettle();
    navigator.currentState!.pop();
    await tester.pumpAndSettle();
    navigator.currentState!.push(
      MaterialPageRoute<void>(
        settings: const RouteSettings(name: '/tool/text_crypto'),
        builder: (_) => const Scaffold(),
      ),
    );
    await tester.pumpAndSettle();
    expect(observer.canRetainContext, isTrue);
  });
}

void _registerRetainedStackCleanup() {
  testWidgets(
    'retention clears every mounted tool and requires a cleanup handler',
    (tester) async {
      final observer = NonSensitiveNavigationObserver();
      final navigator = GlobalKey<NavigatorState>();
      final cleared = <String>[];
      await tester.pumpWidget(
        MaterialApp(
          navigatorKey: navigator,
          navigatorObservers: [observer],
          home: const Scaffold(),
        ),
      );
      for (final name in ['text_crypto', 'dense_text']) {
        navigator.currentState!.push(
          MaterialPageRoute<void>(
            settings: RouteSettings(name: '/tool/$name'),
            builder: (_) => RetainedToolCleanup(
              clear: () => cleared.add(name),
              child: const Scaffold(),
            ),
          ),
        );
        await tester.pumpAndSettle();
      }
      expect(observer.clearRetainedTools(), isTrue);
      expect(cleared, ['text_crypto', 'dense_text']);
      navigator.currentState!.push(
        MaterialPageRoute<void>(
          settings: const RouteSettings(name: '/tool/file_crypto'),
          builder: (_) => const Scaffold(),
        ),
      );
      await tester.pumpAndSettle();
      expect(observer.clearRetainedTools(), isFalse);
    },
  );
}

void _registerPickerRevokedOnPop() {
  testWidgets('popping a route revokes its picker before widget disposal', (
    tester,
  ) async {
    final picker = ToolboxPickerInteractionCoordinator();
    addTearDown(picker.dispose);
    final navigator = GlobalKey<NavigatorState>();
    final observer = NonSensitiveNavigationObserver();
    await tester.pumpWidget(
      MaterialApp(
        navigatorKey: navigator,
        navigatorObservers: [observer],
        home: const Scaffold(),
      ),
    );
    const pageKey = ValueKey('picker-page');
    navigator.currentState!.push(
      MaterialPageRoute<void>(
        settings: const RouteSettings(name: '/tool/dense_text'),
        builder: (_) => const Scaffold(key: pageKey),
      ),
    );
    await tester.pumpAndSettle();
    expect(observer.canRetainContext, isTrue);
    final interaction = picker.begin(purpose: 'import');

    navigator.currentState!.pop();

    expect(find.byKey(pageKey, skipOffstage: false), findsOneWidget);
    expect(interaction.isCancelled, isTrue);
    expect(picker.markPickerReturned(interaction), isFalse);
    await tester.pumpAndSettle();
  });
}
