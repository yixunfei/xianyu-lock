import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_tool_handoff.dart';
import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_page_base.dart';
import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_stage_options.dart';
import 'package:cipher_vault_toolbox/src/ui/features/text_steganography/text_steganography_page.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'product_flow_support.dart';

final _identity = SecureCommunicationPublicIdentity(
  rootPublicKey: flowBytes(32, 1),
  mlsLeafSignaturePublicKey: flowBytes(32, 2),
);
final _payload = SecureCommunicationExchangePayload.publicIdentity(_identity);

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  testWidgets('image handoff prefills public identity and returns once', (
    tester,
  ) async {
    SecureCommunicationExchangePayload? received;
    await _source(tester, (context) async {
      received = await openCommunicationExchangeTool(
        context,
        steganography: true,
        outgoing: _payload,
      );
    });
    final target = tester.widget<SteganographyPageConfig>(_imagePage());
    expect(target.initialText, _payload.encodeText());
    expect(target.initiallyReveal, isFalse);
    target.onExchangeReturn!(_payload);
    target.onExchangeReturn!(_payload);
    await tester.pumpAndSettle();
    expect(received?.encode(), _payload.encode());
    expect(find.text('source'), findsOneWidget);
  });

  testWidgets('image receive opens reveal and back cancels handoff', (
    tester,
  ) async {
    var completed = false;
    await _source(tester, (context) async {
      expect(
        await openCommunicationExchangeTool(context, steganography: true),
        isNull,
      );
      completed = true;
    });
    final state = tester.state<SteganographyPageStateBase>(_imagePage());
    expect(state.steganographyMode, SteganographyMode.reveal);
    Navigator.of(state.context).pop();
    await tester.pumpAndSettle();
    expect(completed, isTrue);
  });

  testWidgets('text handoff expires and rejects stale return', (tester) async {
    Object? error;
    SecureCommunicationExchangePayload? received;
    await _source(tester, (context) async {
      try {
        received = await openCommunicationTextSteganographyTool(
          context,
          timeout: const Duration(seconds: 1),
        );
      } on Object catch (e) {
        error = e;
      }
    });
    final page = tester.widget<TextSteganographyPage>(
      find.byType(TextSteganographyPage),
    );
    expect(page.initiallyDecode, isTrue);
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    page.onExchangeReturn!(_payload);
    await tester.pump();
    expect(error, CommunicationOperationIssue.handoffExpired);
    expect(received, isNull);
    expect(find.text('source'), findsOneWidget);
  });

  testWidgets('text handoff does not pop a route above its destination', (
    tester,
  ) async {
    SecureCommunicationExchangePayload? received;
    await _source(tester, (context) async {
      received = await openCommunicationTextSteganographyTool(
        context,
        identity: _identity,
      );
    });
    final finder = find.byType(TextSteganographyPage);
    final page = tester.widget<TextSteganographyPage>(finder);
    expect(page.initialPublicIdentity, same(_identity));
    final navigator = Navigator.of(tester.element(finder));
    navigator.push<void>(
      MaterialPageRoute(builder: (_) => const Scaffold(body: Text('overlay'))),
    );
    await tester.pumpAndSettle();
    page.onExchangeReturn!(_payload);
    await tester.pump();
    expect(find.text('overlay'), findsOneWidget);
    expect(received, isNull);
    navigator.pop();
    await tester.pumpAndSettle();
    page.onExchangeReturn!(_payload);
    await tester.pumpAndSettle();
    expect(received?.encode(), _payload.encode());
  });
}

Finder _imagePage() =>
    find.byWidgetPredicate((widget) => widget is SteganographyPageConfig);

Future<void> _source(
  WidgetTester tester,
  Future<void> Function(BuildContext) open,
) async {
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  await tester.pumpWidget(
    MaterialApp(
      home: Builder(
        builder: (context) => Scaffold(
          body: TextButton(
            onPressed: () => open(context),
            child: const Text('source'),
          ),
        ),
      ),
    ),
  );
  await tester.tap(find.text('source'));
  await tester.pumpAndSettle();
}
