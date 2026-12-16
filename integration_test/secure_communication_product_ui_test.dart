// Normal app entry and real product controls. Only the independent peer's
// trusted test control channel automates safety-code comparison; never log it.
import 'dart:convert';
import 'dart:io';

import 'package:cipher_vault_toolbox/main.dart' as product;
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/crypto_security_hub/hub_sections.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets(
    'normal Android product UI pairs and decrypts MLS across epochs',
    (tester) async {
      await product.main();
      await _openCommunication(tester);
      await _selectTemporary(tester);
      await _pair(tester);
      for (var epoch = 1; epoch <= 3; epoch++) {
        await _messages(tester, epoch);
        if (epoch < 3) await _rotate(tester, epoch + 1);
        debugPrint('CVT_PRODUCT_UI epoch=$epoch bidirectional_mls=verified');
      }
      await _tap(tester, find.byKey(const ValueKey('secure_ephemeral_close')));
      await _until(tester, () async => (await _control())['started'] == false);
      expect(find.byKey(const ValueKey('ephemeral_message')), findsNothing);
      expect(
        find.byKey(const ValueKey('secure_ephemeral_acknowledge')),
        findsOneWidget,
      );
      debugPrint(
        'CVT_PRODUCT_UI normal_entry=verified risk_confirmation=verified welcome_ack=verified destroy=verified human_comparison=not_run',
      );
    },
    timeout: const Timeout(Duration(seconds: 160)),
  );
}

Future<void> _openCommunication(WidgetTester tester) async {
  debugPrint('CVT_PRODUCT_UI stage=hub_navigation');
  await tester.pumpAndSettle(
    const Duration(milliseconds: 100),
    EnginePhase.sendSemanticsUpdate,
    const Duration(seconds: 10),
  );
  final module = find.byWidgetPredicate(
    (widget) =>
        widget is CryptoSecurityModuleCard &&
        widget.module.id == 'secure_communication',
  );
  await _until(tester, () async => module.evaluate().isNotEmpty);
  await _tap(
    tester,
    find.descendant(
      of: module,
      matching: find.byIcon(Icons.chevron_right_rounded),
    ),
  );
  final selector = find.byType(SegmentedButton<SecureCommunicationProfile>);
  await _until(tester, () async {
    if (selector.evaluate().isEmpty) return false;
    final segments = tester
        .widget<SegmentedButton<SecureCommunicationProfile>>(selector)
        .segments;
    return segments.last.enabled;
  });
  final segments = tester
      .widget<SegmentedButton<SecureCommunicationProfile>>(selector)
      .segments;
  expect(
    segments.first.enabled,
    isFalse,
    reason: 'emulator strict gate must remain closed',
  );
  debugPrint('CVT_PRODUCT_UI stage=diagnostics');
  await _tap(
    tester,
    find.byKey(const ValueKey('secure_communication_diagnostics')),
  );
  await _until(
    tester,
    () async => find
        .byKey(const ValueKey('secure_communication_copy_diagnostics'))
        .evaluate()
        .isNotEmpty,
  );
  expect(
    find
        .byWidgetPredicate(
          (w) =>
              w is SelectableText &&
              (w.data?.contains('hardware_security_level_software') ?? false),
        )
        .evaluate()
        .isNotEmpty,
    isTrue,
  );
  await _tap(
    tester,
    find.byKey(const ValueKey('secure_communication_close_diagnostics')),
  );
}

Future<void> _selectTemporary(WidgetTester tester) async {
  debugPrint('CVT_PRODUCT_UI stage=risk_confirmation');
  final selector = find.byType(SegmentedButton<SecureCommunicationProfile>);
  final icon = find.descendant(
    of: selector,
    matching: find.byIcon(Icons.timer_outlined),
  );
  await _tap(tester, icon);
  await _tap(tester, find.text('我已了解风险并继续'));
  await _until(
    tester,
    () async =>
        find.byKey(const ValueKey('ephemeral_host')).evaluate().isNotEmpty,
  );
  expect(find.textContaining('Communication is unavailable'), findsNothing);
  expect(find.textContaining('通信不可用'), findsNothing);
}

Future<void> _pair(WidgetTester tester) async {
  debugPrint('CVT_PRODUCT_UI stage=pairing');
  await _control('listen', {'port': 43131});
  await _enter(tester, 'ephemeral_host', '10.0.2.2');
  await _enter(tester, 'ephemeral_port', '43131');
  await _tap(tester, find.byKey(const ValueKey('ephemeral_connect')));
  await _until(
    tester,
    () async =>
        find
            .byKey(const ValueKey('ephemeral_local_code'))
            .evaluate()
            .isNotEmpty &&
        (await _control())['confirm'] == true,
  );
  final text = tester
      .widget<SelectableText>(
        find.byKey(const ValueKey('ephemeral_local_code')),
      )
      .data!;
  final localCode = text.substring(text.indexOf('：') + 1).trim();
  final remote = await _control();
  await _control('confirm', {'code': localCode});
  await _enter(tester, 'ephemeral_peer_code', remote['code'] as String);
  await _tap(tester, find.byKey(const ValueKey('ephemeral_confirm')));
  await _until(
    tester,
    () async =>
        find.byKey(const ValueKey('ephemeral_send')).evaluate().isNotEmpty &&
        (await _control())['active'] == true,
  );
}

Future<void> _messages(WidgetTester tester, int epoch) async {
  final sent = 'product-ui-out-$epoch';
  final received = 'product-ui-in-$epoch';
  await _enter(tester, 'ephemeral_message', sent);
  await _tap(tester, find.byKey(const ValueKey('ephemeral_send')));
  await _until(
    tester,
    () async => ((await _control())['messages'] as List).contains(sent),
  );
  await _control('send', {'text': received});
  await _until(
    tester,
    () async => find
        .byWidgetPredicate(
          (w) => w is Text && w.data == '收到：$received',
          description: 'peer plaintext rendered',
        )
        .evaluate()
        .isNotEmpty,
  );
  final remote = await _control();
  expect(remote['epoch'] == epoch, isTrue, reason: 'peer epoch');
  expect(
    find
        .byWidgetPredicate(
          (w) =>
              w is Text &&
              (w.data?.startsWith('MLS epoch：$epoch · 可收发') ?? false),
        )
        .evaluate()
        .isNotEmpty,
    isTrue,
  );
}

Future<void> _rotate(WidgetTester tester, int epoch) async {
  if ((await _control())['coordinator'] == true) {
    await _control('update');
  } else {
    await _tap(tester, find.byKey(const ValueKey('ephemeral_update')));
  }
  await _until(tester, () async {
    final remote = await _control();
    return remote['active'] == true &&
        remote['epoch'] == epoch &&
        find
            .byWidgetPredicate(
              (w) =>
                  w is Text &&
                  (w.data?.startsWith('MLS epoch：$epoch · 可收发') ?? false),
            )
            .evaluate()
            .isNotEmpty;
  });
}

Future<void> _tap(WidgetTester tester, Finder finder) async {
  await tester.ensureVisible(finder);
  // The first frame can contain the route's modal barrier. Wait for the real
  // control to accept input; do not invoke its callback around navigation.
  await _until(tester, () async => finder.hitTestable().evaluate().isNotEmpty);
  await tester.tap(finder);
  await tester.pump(const Duration(milliseconds: 200));
}

Future<void> _enter(WidgetTester tester, String key, String text) async {
  final field = find.byKey(ValueKey(key));
  await tester.ensureVisible(field);
  await tester.enterText(field, text);
  await SystemChannels.textInput.invokeMethod<void>('TextInput.hide');
  await tester.pump(const Duration(milliseconds: 100));
}

Future<void> _until(WidgetTester tester, Future<bool> Function() ready) async {
  final clock = Stopwatch()..start();
  while (clock.elapsed < const Duration(seconds: 20)) {
    await tester.pump(const Duration(milliseconds: 100));
    if (await ready()) return;
  }
  throw StateError('Bounded product UI stage timed out');
}

Future<Map<String, dynamic>> _control([
  String command = 'status',
  Map<String, Object> body = const {},
]) async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 3);
  try {
    final request = await client.postUrl(
      Uri.parse('http://10.0.2.2:43201/$command'),
    );
    request.headers.contentType = ContentType.json;
    request.write(jsonEncode(body));
    final response = await request.close().timeout(const Duration(seconds: 5));
    if (response.statusCode != 200) {
      throw StateError('Test peer control rejected');
    }
    return jsonDecode(await utf8.decoder.bind(response).join())
        as Map<String, dynamic>;
  } finally {
    client.close(force: true);
  }
}
