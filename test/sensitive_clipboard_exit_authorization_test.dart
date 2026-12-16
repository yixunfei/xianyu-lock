import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/sensitive_exit_authorization.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_clipboard.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/sensitive_clipboard_coordinator.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_input_runtime_test_support.dart';

const _channel = MethodChannel('test/clipboard-exit-authorization');

void main() {
  final binding = TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  setUp(() {
    installSecureInputModeForTesting(SecureInputMode.platformNative);
    binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  });
  tearDown(() {
    binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    messenger.setMockMethodCallHandler(_channel, null);
    resetSecureInputRuntimeForTesting();
  });
  _registerMainPart1(binding, messenger);
  _registerMainPart2(binding, messenger);
}

Future<void> _authorize(WidgetTester tester) async {
  await tester.tap(find.byKey(const ValueKey('authorize-handle-copy')));
  await tester.pumpAndSettle();
  await tester.tap(
    find.byKey(const ValueKey('crypto_clipboard_risk_continue')),
  );
  await tester.pumpAndSettle();
}

class _AuthorizationHarness extends StatefulWidget {
  const _AuthorizationHarness({required this.onAuthorized});

  final ValueChanged<SensitiveClipboardExitAuthorization> onAuthorized;

  @override
  State<_AuthorizationHarness> createState() => _AuthorizationHarnessState();
}

class _AuthorizationHarnessState extends State<_AuthorizationHarness> {
  late final SensitiveClipboardCoordinator _coordinator =
      SensitiveClipboardCoordinator();

  @override
  void dispose() {
    _coordinator.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: FilledButton(
        key: const ValueKey('authorize-handle-copy'),
        onPressed: () async {
          final authorization = await _coordinator.authorizeHandleOnlyCopy(
            context: context,
            contentClass: ToolboxClipboardContentClass.credential,
            ttl: const Duration(seconds: 10),
          );
          if (authorization != null) {
            widget.onAuthorized(authorization);
          }
        },
        child: const Text('authorize'),
      ),
    );
  }
}

final class _CredentialHandle implements CryptoNativeCredentialHandle {
  @override
  int get handleForNativePlatformUse => 41;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  int get unicodeScalarLength => 6;

  @override
  int get utf16Length => 6;

  @override
  int get utf8Length => 6;

  @override
  CryptoNativeCredentialHandle duplicate() => _CredentialHandle();

  @override
  bool equals(CryptoNativeCredentialHandle other) => identical(this, other);

  @override
  void dispose() {}
}

const _actionResponse = <String, Object?>{
  'protocolVersion': toolboxSecureSecretProtocolVersion,
  'status': 'completed',
  'nativeCode': null,
};

void _registerMainPart1(
  TestWidgetsFlutterBinding binding,
  TestDefaultBinaryMessenger messenger,
) {
  test('authorization expires independently of clipboard retention TTL', () {
    var nowMicros = 1000;
    final authorization = SensitiveClipboardExitAuthorizationIssuer.issue(
      const Duration(seconds: 5),
      isCurrent: () => true,
      clockMicros: () => nowMicros,
    );

    nowMicros += SensitiveClipboardExitAuthorizationIssuer
        .authorizationLifetime
        .inMicroseconds;

    expect(authorization.consume(), isFalse);
  });

  test(
    'authorization fails closed when its monotonic clock goes backwards',
    () {
      var nowMicros = 1000;
      final authorization = SensitiveClipboardExitAuthorizationIssuer.issue(
        const Duration(seconds: 5),
        isCurrent: () => true,
        clockMicros: () => nowMicros,
      );

      nowMicros -= 1;

      expect(authorization.consume(), isFalse);
    },
  );

  testWidgets('authorization cannot be consumed after lifecycle loss', (
    tester,
  ) async {
    SensitiveClipboardExitAuthorization? authorization;
    var nativeCalls = 0;
    messenger.setMockMethodCallHandler(_channel, (_) async {
      nativeCalls += 1;
      return _actionResponse;
    });
    await tester.pumpWidget(
      MaterialApp(
        home: _AuthorizationHarness(
          onAuthorized: (value) => authorization = value,
        ),
      ),
    );

    await _authorize(tester);
    expect(authorization, isNotNull);

    binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await tester.pump();
    final result = await ToolboxSecureSecretService(channel: _channel)
        .copyCredentialToClipboardWithExitAuthorization(
          _CredentialHandle(),
          authorization: authorization!,
        );

    expect(result.status, ToolboxSecureSecretActionStatus.unavailable);
    expect(nativeCalls, 0);
  });
}

void _registerMainPart2(
  TestWidgetsFlutterBinding binding,
  TestDefaultBinaryMessenger messenger,
) {
  testWidgets('starting a newer flow revokes an issued authorization', (
    tester,
  ) async {
    final authorizations = <SensitiveClipboardExitAuthorization>[];
    var nativeCalls = 0;
    messenger.setMockMethodCallHandler(_channel, (_) async {
      nativeCalls += 1;
      return _actionResponse;
    });
    await tester.pumpWidget(
      MaterialApp(
        home: _AuthorizationHarness(onAuthorized: authorizations.add),
      ),
    );

    await _authorize(tester);
    await tester.tap(find.byKey(const ValueKey('authorize-handle-copy')));
    await tester.pumpAndSettle();
    final result = await ToolboxSecureSecretService(channel: _channel)
        .copyCredentialToClipboardWithExitAuthorization(
          _CredentialHandle(),
          authorization: authorizations.single,
        );

    expect(result.status, ToolboxSecureSecretActionStatus.unavailable);
    expect(nativeCalls, 0);
  });
}
