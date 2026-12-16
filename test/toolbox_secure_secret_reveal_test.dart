import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/protected_message_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_protected_message.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_protected_surface.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_input_runtime_test_support.dart';

const _channel = MethodChannel('test/secure-secret-reveal');
const _reveal = ToolboxSecureSecretReveal(
  title: 'Account',
  dismissLabel: 'Dismiss',
  maximumDuration: Duration(seconds: 30),
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  setUp(() => installSecureInputModeForTesting(SecureInputMode.platformNative));
  tearDown(() {
    resetSecureInputRuntimeForTesting();
    messenger.setMockMethodCallHandler(_channel, null);
  });

  _registerRevealLifetimeTests(messenger);
  _registerRevealFailureTests(messenger);
  _registerProtectedMessageSurfaceTests(messenger);
  _registerCommunicationFailureTests(messenger);
}

void _registerProtectedMessageSurfaceTests(
  TestDefaultBinaryMessenger messenger,
) {
  test('cancel active sensitive action carries no secret handle', () async {
    MethodCall? received;
    messenger.setMockMethodCallHandler(_channel, (call) async {
      received = call;
      return _actionResponse('completed');
    });
    final service = ToolboxSecureSecretService(channel: _channel);

    final result = await service.cancelActiveSensitiveAction();

    expect(result.status, ToolboxSecureSecretActionStatus.completed);
    expect(received?.method, 'cancelActiveSensitiveAction');
    expect(
      Map<Object?, Object?>.from(received!.arguments! as Map),
      <String, Object?>{'protocolVersion': toolboxSecureSecretProtocolVersion},
    );
  });

  test(
    'protected message surface borrows a handle and closes natively',
    () async {
      final calls = <MethodCall>[];
      messenger.setMockMethodCallHandler(_channel, (call) async {
        calls.add(call);
        return _actionResponse('completed');
      });
      final credential = _FakeCredentialHandle(81);
      final message =
          SecureCommunicationNativeProtectedMessage.adoptOwnedCredential(
            credential,
          );
      final surface = SecureCommunicationProtectedSurface(
        runtimeCapabilityAvailable: () => true,
        title: 'Protected message',
        dismissLabel: 'Dismiss',
        secureSecretService: ToolboxSecureSecretService(channel: _channel),
      );

      expect(surface.supports(SecureCommunicationProfile.strictV1), isTrue);
      expect(surface.supports(SecureCommunicationProfile.balancedV1), isFalse);
      await surface.show(
        message: message,
        maximumDuration: const Duration(seconds: 20),
      );
      await surface.close(ProtectedSurfaceCloseReason.background);

      expect(calls.map((call) => call.method), <String>[
        'revealCommunicationMessage',
        'cancelActiveSensitiveAction',
      ]);
      expect(
        Map<Object?, Object?>.from(calls.first.arguments! as Map),
        containsPair('handle', 1081),
      );
      expect(
        Map<Object?, Object?>.from(calls.last.arguments! as Map).keys,
        <Object?>['protocolVersion'],
      );
      expect(credential.duplicates.single.disposeCount, 1);

      message.dispose();
      expect(credential.disposeCount, 1);
    },
  );
}

void _registerCommunicationFailureTests(TestDefaultBinaryMessenger messenger) {
  test(
    'cancelled communication display is not reported as completed',
    () async {
      messenger.setMockMethodCallHandler(
        _channel,
        (_) async => _actionResponse('cancelled'),
      );
      final credential = _FakeCredentialHandle(84);
      final message =
          SecureCommunicationNativeProtectedMessage.adoptOwnedCredential(
            credential,
          );
      final surface = SecureCommunicationProtectedSurface(
        runtimeCapabilityAvailable: () => true,
        title: 'Protected message',
        dismissLabel: 'Dismiss',
        secureSecretService: ToolboxSecureSecretService(channel: _channel),
      );
      await expectLater(
        surface.show(
          message: message,
          maximumDuration: const Duration(seconds: 20),
        ),
        throwsA(CommunicationOperationIssue.cancelled),
      );
      expect(credential.duplicates.single.disposeCount, 1);
      expect(credential.disposeCount, 0);
      message.dispose();
      expect(credential.disposeCount, 1);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );

  test(
    'communication never falls back to the ordinary native reveal',
    () async {
      final methods = <String>[];
      messenger.setMockMethodCallHandler(_channel, (call) async {
        methods.add(call.method);
        if (call.method == 'revealCommunicationMessage') {
          throw MissingPluginException();
        }
        return _actionResponse('completed');
      });
      final credential = _FakeCredentialHandle(82);
      final service = ToolboxSecureSecretService(channel: _channel);
      final result = await service.revealCommunicationMessage(
        credential,
        _reveal,
      );
      expect(result.status, ToolboxSecureSecretActionStatus.unavailable);
      expect(methods, ['revealCommunicationMessage']);
      expect(credential.duplicates.single.disposeCount, 1);
      expect(credential.disposeCount, 0);
    },
  );

  test(
    'native revocation rejects display and releases only the lease',
    () async {
      messenger.setMockMethodCallHandler(
        _channel,
        (_) async => _actionResponse('unavailable'),
      );
      final credential = _FakeCredentialHandle(83);
      final message =
          SecureCommunicationNativeProtectedMessage.adoptOwnedCredential(
            credential,
          );
      final surface = SecureCommunicationProtectedSurface(
        runtimeCapabilityAvailable: () => true,
        title: 'Protected message',
        dismissLabel: 'Dismiss',
        secureSecretService: ToolboxSecureSecretService(channel: _channel),
      );
      await expectLater(
        surface.show(
          message: message,
          maximumDuration: const Duration(seconds: 20),
        ),
        throwsStateError,
      );
      expect(credential.duplicates.single.disposeCount, 1);
      expect(credential.disposeCount, 0);
      message.dispose();
      expect(credential.disposeCount, 1);
    },
  );
}

void _registerRevealLifetimeTests(TestDefaultBinaryMessenger messenger) {
  test(
    'reveal sends the duplicated handle and strict native request',
    () async {
      MethodCall? received;
      messenger.setMockMethodCallHandler(_channel, (call) async {
        received = call;
        return _actionResponse('completed');
      });
      final credential = _FakeCredentialHandle(41);
      final service = ToolboxSecureSecretService(channel: _channel);

      final result = await service.revealCredential(credential, _reveal);

      expect(result.status, ToolboxSecureSecretActionStatus.completed);
      expect(received?.method, 'revealCredential');
      expect(
        Map<Object?, Object?>.from(received!.arguments! as Map),
        <String, Object?>{
          'protocolVersion': toolboxSecureSecretProtocolVersion,
          'handle': 1041,
          'title': 'Account',
          'dismissLabel': 'Dismiss',
          'ttlSeconds': 30,
        },
      );
      expect(credential.duplicateCount, 1);
      expect(credential.disposeCount, 0);
      expect(credential.duplicates.single.disposeCount, 1);
    },
  );
}

void _registerRevealFailureTests(TestDefaultBinaryMessenger messenger) {
  test(
    'reveal retains its duplicate until the native response completes',
    () async {
      final invoked = Completer<void>();
      final response = Completer<Object?>();
      messenger.setMockMethodCallHandler(_channel, (call) {
        invoked.complete();
        return response.future;
      });
      final credential = _FakeCredentialHandle(50);
      final service = ToolboxSecureSecretService(channel: _channel);

      final resultFuture = service.revealCredential(credential, _reveal);
      await invoked.future;

      final duplicate = credential.duplicates.single;
      expect(duplicate.disposeCount, 0);
      response.complete(_actionResponse('completed'));

      final result = await resultFuture;
      expect(result.status, ToolboxSecureSecretActionStatus.completed);
      expect(duplicate.disposeCount, 1);
      expect(credential.disposeCount, 0);
    },
  );

  test(
    'reveal retains its duplicate across asynchronous prompt setup',
    () async {
      MethodCall? received;
      messenger.setMockMethodCallHandler(_channel, (call) async {
        received = call;
        return _actionResponse('completed');
      });
      final coordinator = ToolboxNativePromptInteractionCoordinator();
      addTearDown(coordinator.dispose);
      final credential = _FakeCredentialHandle(60);
      final service = ToolboxSecureSecretService(
        channel: _channel,
        promptInteractionCoordinator: coordinator,
      );

      final result = await service.revealCredential(credential, _reveal);

      expect(result.status, ToolboxSecureSecretActionStatus.completed);
      expect(received?.arguments, containsPair('handle', 1060));
      expect(credential.duplicates.single.disposeCount, 1);
      expect(credential.disposeCount, 0);
    },
  );

  test('reveal releases its duplicate once after a platform failure', () async {
    messenger.setMockMethodCallHandler(_channel, (_) async {
      throw PlatformException(code: 'reveal-failed');
    });
    final credential = _FakeCredentialHandle(70);
    final service = ToolboxSecureSecretService(channel: _channel);

    await expectLater(
      service.revealCredential(credential, _reveal),
      throwsA(isA<PlatformException>()),
    );

    expect(credential.duplicates.single.disposeCount, 1);
    expect(credential.disposeCount, 0);
  });

  test('failed reveal does not prevent a later clipboard copy', () async {
    final methods = <String>[];
    messenger.setMockMethodCallHandler(_channel, (call) async {
      methods.add(call.method);
      return _actionResponse(
        call.method == 'revealCredential' ? 'unavailable' : 'completed',
        nativeCode: call.method == 'revealCredential' ? -1003 : null,
      );
    });
    final credential = _FakeCredentialHandle(90);
    final service = ToolboxSecureSecretService(channel: _channel);

    final reveal = await service.revealCredential(credential, _reveal);
    final copy = await service.copyCredentialToClipboard(
      credential,
      ttl: const Duration(seconds: 15),
    );

    expect(reveal.status, ToolboxSecureSecretActionStatus.unavailable);
    expect(reveal.nativeCode, -1003);
    expect(copy.status, ToolboxSecureSecretActionStatus.completed);
    expect(methods, <String>['revealCredential', 'copyCredentialToClipboard']);
    expect(credential.duplicateCount, 2);
    expect(
      credential.duplicates.map((duplicate) => duplicate.disposeCount),
      everyElement(1),
    );
  });
}

final class _FakeCredentialHandle implements CryptoNativeCredentialHandle {
  _FakeCredentialHandle(this._handle);

  final int _handle;
  int disposeCount = 0;
  int duplicateCount = 0;
  final List<_FakeCredentialHandle> duplicates = <_FakeCredentialHandle>[];

  @override
  int get handleForNativePlatformUse {
    if (disposeCount > 0) {
      throw StateError('Fake native credential handle is disposed.');
    }
    return _handle;
  }

  @override
  int get unicodeScalarLength => 16;

  @override
  int get utf16Length => 16;

  @override
  int get utf8Length => 16;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeCredentialHandle duplicate() {
    duplicateCount += 1;
    final duplicate = _FakeCredentialHandle(handleForNativePlatformUse + 1000);
    duplicates.add(duplicate);
    return duplicate;
  }

  @override
  bool equals(CryptoNativeCredentialHandle other) =>
      other.handleForNativePlatformUse == handleForNativePlatformUse;

  @override
  void dispose() {
    disposeCount += 1;
  }
}

Map<String, Object?> _actionResponse(String status, {int? nativeCode}) =>
    <String, Object?>{
      'protocolVersion': toolboxSecureSecretProtocolVersion,
      'status': status,
      'nativeCode': nativeCode,
    };
