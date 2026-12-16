import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/ui/features/text_steganography/text_steganography_key_prompt.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../support/secure_input_runtime_test_support.dart';

const _channel = MethodChannel('test/text-steganography-system-ime');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
  });
  tearDown(() {
    _messenger.setMockMethodCallHandler(_channel, null);
    resetSecureInputRuntimeForTesting();
  });

  test(
    'payload opt-in invokes the dedicated native system IME method',
    () async {
      MethodCall? invocation;
      _messenger.setMockMethodCallHandler(_channel, (call) async {
        invocation = call;
        return _unavailableResponse();
      });
      final service = ToolboxSecureSecretService(channel: _channel);

      final result = await service.promptCredential(_payloadPrompt);

      expect(result.status, ToolboxSecureSecretStatus.unavailable);
      expect(invocation?.method, 'promptPayloadCredential');
      expect(invocation?.arguments, <String, Object?>{
        'protocolVersion': toolboxSecureSecretProtocolVersion,
        'title': _payloadPrompt.title,
        'message': _payloadPrompt.message,
        'confirmLabel': _payloadPrompt.confirmLabel,
        'cancelLabel': _payloadPrompt.cancelLabel,
        'invalidLabel': _payloadPrompt.invalidLabel,
        'maxUtf8Bytes': _payloadPrompt.maximumUtf8Bytes,
        'allowEmpty': false,
        'pasteLabel': 'Paste',
      });
    },
  );

  test('payload paste stays disabled when the label is omitted', () async {
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      expect(call.method, 'promptPayloadCredential');
      expect((call.arguments as Map<Object?, Object?>)['pasteLabel'], '');
      return _unavailableResponse();
    });

    await ToolboxSecureSecretService(channel: _channel).promptCredential(
      const ToolboxSecureSecretPrompt(
        title: 'Hidden payload',
        message: 'Enter Unicode text',
        confirmLabel: 'Encode',
        cancelLabel: 'Cancel',
        invalidLabel: 'Invalid',
        maximumUtf8Bytes: 118,
        kind: SensitiveValueKind.decryptedDetail,
        allowSystemIme: true,
      ),
    );
  });

  test('system IME opt-in is rejected for a passphrase prompt', () async {
    final service = ToolboxSecureSecretService(channel: _channel);

    await expectLater(
      service.promptCredential(_invalidKeyPrompt),
      throwsArgumentError,
    );
  });

  testWidgets('text steganography key prompt keeps secure keyboard routing', (
    tester,
  ) async {
    ToolboxSecureSecretPrompt? prompt;
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) {
            prompt = buildTextSteganographyKeyPrompt(context);
            return const SizedBox.shrink();
          },
        ),
      ),
    );

    expect(prompt?.kind, SensitiveValueKind.operationPassphrase);
    expect(prompt?.allowSystemIme, isFalse);
    expect(prompt?.payloadPasteLabel, isNull);
  });
}

TestDefaultBinaryMessenger get _messenger =>
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

const _payloadPrompt = ToolboxSecureSecretPrompt(
  title: 'Hidden payload',
  message: 'Enter Unicode text',
  confirmLabel: 'Encode',
  cancelLabel: 'Cancel',
  invalidLabel: 'Invalid',
  maximumUtf8Bytes: 118,
  kind: SensitiveValueKind.decryptedDetail,
  allowSystemIme: true,
  payloadPasteLabel: 'Paste',
);

const _invalidKeyPrompt = ToolboxSecureSecretPrompt(
  title: 'Key',
  message: 'Enter key',
  confirmLabel: 'Continue',
  cancelLabel: 'Cancel',
  invalidLabel: 'Invalid',
  maximumUtf8Bytes: 128,
  kind: SensitiveValueKind.operationPassphrase,
  allowSystemIme: true,
);

Map<String, Object?> _unavailableResponse() => <String, Object?>{
  'protocolVersion': toolboxSecureSecretProtocolVersion,
  'status': 'unavailable',
  'handle': null,
  'utf16Length': null,
  'protection': null,
  'nativeCode': null,
};
