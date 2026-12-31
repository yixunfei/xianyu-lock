import 'dart:async';

import 'package:cipher_vault_toolbox/src/app/clipboard_cleanup_notices.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_clipboard.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_input_runtime_test_support.dart';

late final TestWidgetsFlutterBinding binding;
const channel = MethodChannel(
  'app.vocabulary.cipher_vault_toolbox/secure_clipboard_dialog_test',
);
late final TestDefaultBinaryMessenger messenger;
final clients = <ToolboxSecureClipboardClient>[];
var ownershipSequence = 0;

ToolboxSecureClipboardClient createClient({
  ToolboxClipboardOrdinaryWriter? ordinaryWriter,
  ToolboxClipboardOrdinaryReader? ordinaryReader,
}) {
  final client = ToolboxSecureClipboardClient(
    channel: channel,
    ordinaryWriter: ordinaryWriter,
    ordinaryReader: ordinaryReader,
    methodTimeout: const Duration(milliseconds: 200),
    clearTimeout: const Duration(milliseconds: 200),
  );
  clients.add(client);
  return client;
}

Map<String, Object?> writtenResult() {
  ownershipSequence += 1;
  final suffix = String.fromCharCode(0x61 + ownershipSequence % 26);
  return <String, Object?>{
    'protocolVersion': 1,
    'status': 'writtenWithPlatformHints',
    'ownershipId': '${List<String>.filled(42, 'a').join()}$suffix',
    'cleanupScheduled': true,
  };
}

void main() {
  binding = TestWidgetsFlutterBinding.ensureInitialized();
  messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  setUp(() {
    installSecureInputModeForTesting(SecureInputMode.platformNative);
    binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  });

  tearDown(() async {
    resetSecureInputRuntimeForTesting();
    binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    messenger.setMockMethodCallHandler(channel, null);
    for (final client in clients) {
      await client.dispose();
    }
    clients.clear();
    ownershipSequence = 0;
  });

  _registerFirstRiskDialogIsNonDismissibleAndCancelWritesNothing();

  _registerPlatformHintsPathWritesOnceAndShowsNoFallbackDialog();

  _registerOrdinaryFallbackRequiresAnIndependentSecondConfirmation();

  _registerOTPRiskConsentIsSessionOnlyAndResetByLifecycle();

  _registerLifecycleHidesEitherConfirmationWithZeroWrites();

  _registerLateCommittedWriteAfterLifecycleIsClearedByOwnership();

  _registerOversizedTextReachesNoNativeWriteAfterConfirmation();
  _registerHighRiskClipboardPolicy();
  _registerUnconfirmedCleanupNotice();
}

void _registerUnconfirmedCleanupNotice() {
  testWidgets('unconfirmed clipboard cleanup is reported on resume', (
    tester,
  ) async {
    final receipt = Completer<void>();
    var clipboard = '';
    final client = createClient(
      ordinaryReader: () async => clipboard,
      ordinaryWriter: (value) async {
        await receipt.future;
        clipboard = value;
      },
    );
    final key = GlobalKey<NavigatorState>();
    final notices = ClipboardCleanupNotices(key, client: client)..start();
    addTearDown(notices.dispose);
    await tester.pumpWidget(
      MaterialApp(navigatorKey: key, home: const Scaffold()),
    );
    final pending = client.writeOrdinaryOwned(
      text: 'late value',
      ttl: const Duration(seconds: 30),
      requestId: client.createRequestId(),
      capabilities: const ToolboxSecureClipboardCapabilities.ordinaryFallback(),
    );
    await tester.pump(const Duration(milliseconds: 200));
    expect((await pending).status, ToolboxClipboardWriteStatus.indeterminate);
    binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump(const Duration(milliseconds: 799));
    expect(client.cleanupUnconfirmed.value, isFalse);
    await tester.pump(const Duration(milliseconds: 1));
    expect(client.cleanupUnconfirmed.value, isTrue);
    expect(find.byType(SnackBar), findsNothing);
    receipt.complete();
    await tester.pump();
    expect(clipboard, 'late value', reason: 'the proof has been discarded');
    binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    await tester.pumpAndSettle();
    expect(client.cleanupUnconfirmed.value, isFalse);
    expect(
      find.text(
        AppI18n('en').t('toolbox.crypto.clipboard.cleanup_unconfirmed'),
      ),
      findsOneWidget,
    );
    expect(find.text('late value'), findsNothing);
    await tester.pump(const Duration(seconds: 9));
    await tester.pumpAndSettle();
    expect(find.byType(SnackBar), findsNothing);
  });
}

void _registerHighRiskClipboardPolicy() {
  _registerHighRiskClipboardPolicyPart1();
  _registerHighRiskClipboardPolicyPart2();
}

void _registerFirstRiskDialogIsNonDismissibleAndCancelWritesNothing() {
  testWidgets(
    'first risk dialog is non-dismissible and cancel writes nothing',
    (tester) async {
      var platformCalls = 0;
      messenger.setMockMethodCallHandler(channel, (_) async {
        platformCalls += 1;
        return null;
      });
      await _pumpHarness(tester, client: createClient());

      await tester.tap(
        find.byKey(const ValueKey('crypto_clipboard_test_copy')),
      );
      await tester.pumpAndSettle();

      final dialog = find.byKey(const ValueKey('crypto_clipboard_risk_dialog'));
      expect(dialog, findsOneWidget);
      expect(
        tester
            .getSize(find.byKey(const ValueKey('crypto_clipboard_risk_cancel')))
            .height,
        greaterThanOrEqualTo(48),
      );
      expect(
        tester
            .getSize(
              find.byKey(const ValueKey('crypto_clipboard_risk_continue')),
            )
            .height,
        greaterThanOrEqualTo(48),
      );

      await tester.binding.handlePopRoute();
      await tester.pumpAndSettle();
      expect(dialog, findsOneWidget);

      await tester.tap(
        find.byKey(const ValueKey('crypto_clipboard_risk_cancel')),
      );
      await tester.pumpAndSettle();
      expect(dialog, findsNothing);
      expect(platformCalls, 0);
      expect(_copyCount(tester), '0');
    },
  );
}

void _registerPlatformHintsPathWritesOnceAndShowsNoFallbackDialog() {
  testWidgets('platform hints path writes once and shows no fallback dialog', (
    tester,
  ) async {
    final methods = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      methods.add(call.method);
      if (call.method == 'getCapabilities') {
        return _capabilities(sensitive: true, nativeOrdinary: true);
      }
      if (call.method == 'copySensitive') {
        return writtenResult();
      }
      fail('Unexpected method ${call.method}');
    });
    await _pumpHarness(tester, client: createClient());

    await _confirmRiskAndSettle(tester);

    expect(_copyCount(tester), '1');
    expect(
      tester
          .widget<Text>(find.byKey(const ValueKey('crypto_clipboard_test_ttl')))
          .data,
      '30',
    );
    expect(methods, <String>['getCapabilities', 'copySensitive']);
    expect(
      find.byKey(const ValueKey('crypto_clipboard_fallback_dialog')),
      findsNothing,
    );
  });
}

void _registerOrdinaryFallbackRequiresAnIndependentSecondConfirmation() {
  testWidgets('ordinary fallback requires an independent second confirmation', (
    tester,
  ) async {
    final ordinaryWrites = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'getCapabilities');
      return _capabilities(sensitive: false, nativeOrdinary: false);
    });
    await _pumpHarness(
      tester,
      client: createClient(
        ordinaryWriter: (text) async => ordinaryWrites.add(text),
        ordinaryReader: () async =>
            ordinaryWrites.isEmpty ? null : ordinaryWrites.last,
      ),
    );

    await tester.tap(find.byKey(const ValueKey('crypto_clipboard_test_copy')));
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey('crypto_clipboard_risk_continue')),
    );
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey('crypto_clipboard_fallback_dialog')),
      findsOneWidget,
    );
    expect(
      tester
          .getSize(
            find.byKey(const ValueKey('crypto_clipboard_fallback_cancel')),
          )
          .height,
      greaterThanOrEqualTo(48),
    );
    await tester.tap(
      find.byKey(const ValueKey('crypto_clipboard_fallback_cancel')),
    );
    await tester.pumpAndSettle();
    expect(ordinaryWrites, isEmpty);
    expect(_copyCount(tester), '0');

    await tester.tap(find.byKey(const ValueKey('crypto_clipboard_test_copy')));
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey('crypto_clipboard_risk_continue')),
    );
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey('crypto_clipboard_fallback_continue')),
    );
    await tester.pumpAndSettle();
    expect(ordinaryWrites, <String>['clipboard-test-secret']);
    expect(_copyCount(tester), '1');
  });
}

void _registerOTPRiskConsentIsSessionOnlyAndResetByLifecycle() {
  testWidgets('OTP risk consent is session-only and reset by lifecycle', (
    tester,
  ) async {
    var sensitiveWrites = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'getCapabilities') {
        return _capabilities(sensitive: true, nativeOrdinary: true);
      }
      if (call.method == 'copySensitive') {
        sensitiveWrites += 1;
        return writtenResult();
      }
      fail('Unexpected method ${call.method}');
    });
    await _pumpHarness(
      tester,
      client: createClient(),
      contentClass: ToolboxClipboardContentClass.otp,
      allowOtpSessionRemember: true,
    );

    await tester.tap(find.byKey(const ValueKey('crypto_clipboard_test_copy')));
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey('crypto_clipboard_otp_remember_session')),
    );
    await tester.tap(
      find.byKey(const ValueKey('crypto_clipboard_risk_continue')),
    );
    await tester.pumpAndSettle();
    expect(_copyCount(tester), '1');

    await tester.tap(find.byKey(const ValueKey('crypto_clipboard_test_copy')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey('crypto_clipboard_risk_dialog')),
      findsNothing,
    );
    expect(_copyCount(tester), '2');
    expect(sensitiveWrites, 2);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    expect(tester.binding.lifecycleState, AppLifecycleState.resumed);
    await tester.tap(find.byKey(const ValueKey('crypto_clipboard_test_copy')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey('crypto_clipboard_risk_dialog')),
      findsOneWidget,
    );
  });
}

void _registerLifecycleHidesEitherConfirmationWithZeroWrites() {
  testWidgets('lifecycle hides either confirmation with zero writes', (
    tester,
  ) async {
    var capabilityCalls = 0;
    final ordinaryWrites = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      capabilityCalls += 1;
      return _capabilities(sensitive: false, nativeOrdinary: false);
    });
    await _pumpHarness(
      tester,
      client: createClient(
        ordinaryWriter: (text) async => ordinaryWrites.add(text),
      ),
    );
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();

    await tester.tap(find.byKey(const ValueKey('crypto_clipboard_test_copy')));
    await tester.pumpAndSettle();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    expect(tester.binding.lifecycleState, AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey('crypto_clipboard_risk_dialog')),
      findsNothing,
    );
    expect(capabilityCalls, 0);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    await tester.tap(find.byKey(const ValueKey('crypto_clipboard_test_copy')));
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey('crypto_clipboard_risk_continue')),
    );
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey('crypto_clipboard_fallback_dialog')),
      findsOneWidget,
    );
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey('crypto_clipboard_fallback_dialog')),
      findsNothing,
    );
    expect(ordinaryWrites, isEmpty);
  });
}

void _registerLateCommittedWriteAfterLifecycleIsClearedByOwnership() {
  testWidgets('late committed write after lifecycle is cleared by ownership', (
    tester,
  ) async {
    final pendingWrite = Completer<Object?>();
    var clearCalls = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'getCapabilities') {
        return _capabilities(sensitive: true, nativeOrdinary: true);
      }
      if (call.method == 'copySensitive') {
        return pendingWrite.future;
      }
      if (call.method == 'clearOwned') {
        clearCalls += 1;
        final arguments = Map<Object?, Object?>.from(call.arguments! as Map);
        return <String, Object?>{
          'protocolVersion': 1,
          'status': 'cleared',
          'ownershipId': arguments['ownershipId']!,
        };
      }
      fail('Unexpected method ${call.method}');
    });
    await _pumpHarness(tester, client: createClient());

    await tester.tap(find.byKey(const ValueKey('crypto_clipboard_test_copy')));
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey('crypto_clipboard_risk_continue')),
    );
    await tester.pump();

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();
    pendingWrite.complete(writtenResult());
    await tester.pumpAndSettle();

    expect(_copyCount(tester), '0');
    expect(clearCalls, 1);
  });
}

void _registerOversizedTextReachesNoNativeWriteAfterConfirmation() {
  testWidgets('oversized text reaches no native write after confirmation', (
    tester,
  ) async {
    var copyCalls = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'getCapabilities') {
        return _capabilities(sensitive: true, nativeOrdinary: true);
      }
      if (call.method == 'copySensitive') {
        copyCalls += 1;
        return writtenResult();
      }
      fail('Unexpected method ${call.method}');
    });
    await _pumpHarness(
      tester,
      client: createClient(),
      text: List<String>.filled(256 * 1024 + 1, 'x').join(),
    );

    await _confirmRiskAndSettle(tester);

    expect(copyCalls, 0);
    expect(_copyCount(tester), '0');
    expect(find.byType(SnackBar), findsOneWidget);
  });
}

Future<void> _pumpHarness(
  WidgetTester tester, {
  required ToolboxSecureClipboardClient client,
  ToolboxClipboardContentClass contentClass =
      ToolboxClipboardContentClass.credential,
  bool allowOtpSessionRemember = false,
  String text = 'clipboard-test-secret',
}) async {
  await tester.pumpWidget(
    MaterialApp(
      home: buildSensitiveClipboardHarnessForTesting(
        client: client,
        contentClass: contentClass,
        allowOtpSessionRemember: allowOtpSessionRemember,
        text: text,
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _confirmRiskAndSettle(WidgetTester tester) async {
  await tester.tap(find.byKey(const ValueKey('crypto_clipboard_test_copy')));
  await tester.pumpAndSettle();
  await tester.tap(
    find.byKey(const ValueKey('crypto_clipboard_risk_continue')),
  );
  await tester.pumpAndSettle();
}

String _copyCount(WidgetTester tester) {
  return tester
      .widget<Text>(find.byKey(const ValueKey('crypto_clipboard_test_count')))
      .data!;
}

Map<String, Object?> _capabilities({
  required bool sensitive,
  required bool nativeOrdinary,
}) {
  return <String, Object?>{
    'protocolVersion': 1,
    'sensitiveWriteAvailable': sensitive,
    'ordinaryOwnedWriteAvailable': nativeOrdinary,
    'maximumTtlSeconds': 600,
    'maximumUtf8Bytes': 256 * 1024,
  };
}

void _registerHighRiskClipboardPolicyPart1() {
  testWidgets('high-risk bearer link uses protected native clipboard', (
    tester,
  ) async {
    resetSecureInputRuntimeForTesting();
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
    final methods = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      methods.add(call.method);
      if (call.method == 'getCapabilities') {
        return _capabilities(sensitive: true, nativeOrdinary: true);
      }
      if (call.method == 'copySensitive') {
        return writtenResult();
      }
      fail('Unexpected method ${call.method}');
    });
    await _pumpHarness(
      tester,
      client: createClient(),
      contentClass: ToolboxClipboardContentClass.bearerLink,
      text: 'https://example.invalid/public/file',
    );

    await _confirmRiskAndSettle(tester);

    expect(_copyCount(tester), '1');
    expect(methods, <String>['getCapabilities', 'copySensitive']);
    expect(
      find.byKey(const ValueKey('crypto_clipboard_fallback_dialog')),
      findsNothing,
    );
  });

  testWidgets('high-risk clipboard has no remember or ordinary fallback', (
    tester,
  ) async {
    resetSecureInputRuntimeForTesting();
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
    final ordinaryWrites = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'getCapabilities');
      return _capabilities(sensitive: false, nativeOrdinary: false);
    });
    await _pumpHarness(
      tester,
      client: createClient(
        ordinaryWriter: (text) async => ordinaryWrites.add(text),
      ),
      contentClass: ToolboxClipboardContentClass.otp,
      allowOtpSessionRemember: true,
    );

    await tester.tap(find.byKey(const ValueKey('crypto_clipboard_test_copy')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey('crypto_clipboard_otp_remember_session')),
      findsNothing,
    );
    await tester.tap(
      find.byKey(const ValueKey('crypto_clipboard_risk_continue')),
    );
    await tester.pumpAndSettle();

    expect(
      find.byKey(const ValueKey('crypto_clipboard_fallback_dialog')),
      findsNothing,
    );
    expect(ordinaryWrites, isEmpty);
    expect(_copyCount(tester), '0');
  });
}

void _registerHighRiskClipboardPolicyPart2() {
  testWidgets('high-risk clipboard clamps TTL and confirms every OTP copy', (
    tester,
  ) async {
    resetSecureInputRuntimeForTesting();
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
    final ttlValues = <int>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'getCapabilities') {
        return _capabilities(sensitive: true, nativeOrdinary: true);
      }
      final arguments = Map<Object?, Object?>.from(call.arguments! as Map);
      ttlValues.add(arguments['ttlSeconds']! as int);
      return writtenResult();
    });
    await _pumpHarness(
      tester,
      client: createClient(),
      contentClass: ToolboxClipboardContentClass.otp,
      allowOtpSessionRemember: true,
    );

    await _confirmRiskAndSettle(tester);
    await tester.tap(find.byKey(const ValueKey('crypto_clipboard_test_copy')));
    await tester.pumpAndSettle();

    expect(ttlValues, <int>[10]);
    expect(
      tester
          .widget<Text>(find.byKey(const ValueKey('crypto_clipboard_test_ttl')))
          .data,
      '10',
    );
    expect(
      find.byKey(const ValueKey('crypto_clipboard_risk_dialog')),
      findsOneWidget,
    );
  });
}
