import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/password_derivation/domain/derivation_biometry.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_biometrics.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const channel = MethodChannel('password-derivation-test');
final messenger =
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
late PlatformPasswordDerivationBiometrics biometrics;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late ToolboxNativePromptInteractionCoordinator coordinator;
  setUp(() {
    coordinator = ToolboxNativePromptInteractionCoordinator();
    biometrics = PlatformPasswordDerivationBiometrics(
      coordinator,
      channel: channel,
    );
  });
  tearDown(() {
    coordinator.dispose();
    messenger.setMockMethodCallHandler(channel, null);
  });
  _capabilityTests();
  _operationTests();
}

void _capabilityTests() {
  test(
    'availability requires cryptographic binding, not just authentication',
    () async {
      messenger.setMockMethodCallHandler(
        channel,
        (call) async => _response(call, {'available': true}),
      );
      expect((await biometrics.capabilities()).available, isFalse);
      messenger.setMockMethodCallHandler(
        channel,
        (call) async =>
            _response(call, {'available': true, 'cryptographicBinding': true}),
      );
      expect((await biometrics.capabilities()).available, isTrue);
      messenger.setMockMethodCallHandler(
        channel,
        (call) async => {'protocolVersion': 1, 'requestId': 'wrong'},
      );
      expect((await biometrics.capabilities()).available, isFalse);
      await expectLater(biometrics.cancel(), completes);
    },
  );
  test(
    'mobile modality hints require a matching, completed cryptographic binding',
    () {
      const result = <String, Object?>{
        'status': 'completed',
        'available': true,
        'cryptographicBinding': true,
        'method': 'faceID',
        'promptMessage': 'Use face recognition',
      };
      DerivationBiometricCapability decode(
        String platform, [
        Map<String, Object?> overrides = const {},
      ]) => decodeDerivationCapability({
        ...result,
        ...overrides,
      }, platform: platform);
      expect(decode('ios').method, DerivationBiometry.faceID);
      expect(decode('ios').available, isTrue);
      expect(decode('ios').promptMessage, isNull);
      expect(
        decode('ios', {'method': 'touchID'}).method,
        DerivationBiometry.touchID,
      );
      expect(decode('ios', {'method': 'unknown'}).available, isFalse);
      expect(decode('ios', {'status': 'failed'}).available, isFalse);
      expect(decode('ios', {'cryptographicBinding': false}).available, isFalse);
      expect(
        decode('ios', {'issue': 'notEnrolled'}).issue,
        BiometryIssue.notEnrolled,
      );
      expect(decode('android').available, isFalse);
      expect(
        decode('android', {
          'method': 'androidStrong',
          'cryptographicBinding': false,
        }).available,
        isFalse,
      );
      final strong = decode('android', {'method': 'androidStrong'});
      expect(strong.method, DerivationBiometry.androidStrong);
      expect(strong.promptMessage, 'Use face recognition');
      expect(strong.available, isTrue);
    },
  );
}

void _operationTests() {
  test(
    'native biometric failures survive the bridge without a credential',
    () async {
      for (final issue in BiometryIssue.values) {
        messenger.setMockMethodCallHandler(
          channel,
          (call) async => _response(call, {'status': issue.name}),
        );
        await expectLater(
          biometrics.unlock('expected', 'reason'),
          throwsA(
            isA<DerivationBiometricException>().having(
              (error) => error.issue,
              'issue',
              issue,
            ),
          ),
        );
      }
    },
  );
  test(
    'enrollment checks exact profile and never consumes caller factor',
    () async {
      CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
      final factor = NativePasswordDerivationBackend().randomSecret();
      try {
        messenger.setMockMethodCallHandler(
          channel,
          (call) async =>
              _response(call, {'status': 'accepted', 'profileSalt': 'wrong'}),
        );
        expect(await biometrics.enroll('expected', factor, 'reason'), isFalse);
        messenger.setMockMethodCallHandler(
          channel,
          (call) async => _response(call, {
            'status': 'accepted',
            'profileSalt': 'expected',
          }),
        );
        expect(await biometrics.enroll('expected', factor, 'reason'), isTrue);
        final calls = <String>[];
        messenger.setMockMethodCallHandler(channel, (call) async {
          calls.add(call.method);
          return _response(call, {
            'status': call.method == 'restore' ? 'accepted' : 'invalid',
            'profileSalt': 'expected',
          });
        });
        expect(await biometrics.enroll('expected', factor, 'reason'), isFalse);
        expect(await biometrics.restore('expected', factor, 'reason'), isTrue);
        expect(calls, ['enroll', 'restore']);
        expect(factor.utf8Length, 43);
      } finally {
        factor.dispose();
      }
    },
  );
  test(
    'hard lifecycle boundary rejects a late system authentication response',
    () async {
      final pending = Completer<Object?>();
      MethodCall? request;
      messenger.setMockMethodCallHandler(channel, (call) {
        request = call;
        return pending.future;
      });
      final result = biometrics.unlock('expected', 'reason');
      await Future<void>.delayed(Duration.zero);
      biometrics.coordinator.updateLifecycle(
        ToolboxNativePromptHostLifecycle.paused,
      );
      pending.complete(
        _response(request!, {'status': 'accepted', 'profileSalt': 'expected'}),
      );
      expect(await result, isNull);
    },
  );
}

Map<String, Object?> _response(MethodCall call, Map<String, Object?> fields) =>
    {
      'protocolVersion': 1,
      'requestId': (call.arguments as Map)['requestId'],
      ...fields,
    };
