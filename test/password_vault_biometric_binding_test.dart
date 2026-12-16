import 'dart:async';
import 'dart:ffi';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_biometric_binding.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:ffi/ffi.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

const _channel = MethodChannel('test/password-vault-biometric');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(_channel, null));

  _registerCapabilityBoundaryTests(messenger);
  _registerUnlockSchemaRejectionTests(messenger);
  _registerAcceptedResponseValidationTests(messenger);
  _registerPromptAdoptionTests(messenger);
  _registerEnrollmentCleanupTests(messenger);
  _registerEnrollmentCleanupFailureTests(messenger);

  test('binding admission follows the latched session strength', () {
    const software = PasswordVaultBiometricCapability(
      available: true,
      securityLevel: PasswordVaultBiometricSecurityLevel.software,
    );
    const unknown = PasswordVaultBiometricCapability(
      available: true,
      securityLevel: PasswordVaultBiometricSecurityLevel.unknown,
    );

    expect(software.supportsBinding(requireStrongDeviceBinding: false), isTrue);
    expect(software.supportsBinding(requireStrongDeviceBinding: true), isFalse);
    expect(unknown.supportsBinding(requireStrongDeviceBinding: false), isFalse);
  });
}

void _registerCapabilityBoundaryTests(TestDefaultBinaryMessenger messenger) {
  test(
    'capability request uses an opaque request ID and requires its echo',
    () async {
      late String requestId;
      messenger.setMockMethodCallHandler(_channel, (call) async {
        expect(call.method, 'getCapabilities');
        final arguments = _methodArguments(call);
        expect(
          arguments['protocolVersion'],
          passwordVaultBiometricProtocolVersion,
        );
        requestId = arguments['requestId']! as String;
        expect(requestId, matches(RegExp(r'^[A-Za-z0-9_-]{22}$')));
        return <String, Object?>{
          'protocolVersion': passwordVaultBiometricProtocolVersion,
          'requestId': requestId,
          'available': true,
          'strongDeviceBinding': true,
          'securityLevel': 'tee',
        };
      });

      final capability = await _service().capability();

      expect(capability.available, isTrue);
      expect(capability.strongDeviceBinding, isTrue);
      expect(capability.securityLevel, PasswordVaultBiometricSecurityLevel.tee);
    },
  );

  test('mismatched response request ID fails closed', () async {
    messenger.setMockMethodCallHandler(_channel, (call) async {
      return <String, Object?>{
        'protocolVersion': passwordVaultBiometricProtocolVersion,
        'requestId': 'not-the-request-id',
        'available': true,
        'strongDeviceBinding': true,
        'securityLevel': 'tee',
      };
    });

    final capability = await _service().capability();

    expect(capability.available, isFalse);
    expect(capability.strongDeviceBinding, isFalse);
  });

  test(
    'capability rejects a strong flag inconsistent with its level',
    () async {
      messenger.setMockMethodCallHandler(_channel, (call) async {
        final arguments = _methodArguments(call);
        return <String, Object?>{
          'protocolVersion': passwordVaultBiometricProtocolVersion,
          'requestId': arguments['requestId'],
          'available': true,
          'strongDeviceBinding': true,
          'securityLevel': 'software',
        };
      });

      final capability = await _service().capability();

      expect(capability.available, isFalse);
      expect(capability.strongDeviceBinding, isFalse);
      expect(
        capability.securityLevel,
        PasswordVaultBiometricSecurityLevel.unknown,
      );
    },
  );

  test(
    'unlock destroys its handle when the request ID echo mismatches',
    () async {
      final nativeCredential = _createTransferredCredential();
      messenger.setMockMethodCallHandler(_channel, (call) async {
        return _acceptedResponse(
          call,
          nativeCredential,
          overrides: const <Object?, Object?>{
            'requestId': 'not-the-request-id',
          },
        );
      });

      final result = await _unlock(_service());

      expect(result.status, PasswordVaultBiometricUnlockStatus.unavailable);
      expect(_isNativeCredentialHandleActive(nativeCredential.handle), isFalse);
    },
  );
}

void _registerUnlockSchemaRejectionTests(TestDefaultBinaryMessenger messenger) {
  for (final malformedShape in <String>['missing field', 'extra field']) {
    test('unlock rejects a strict schema $malformedShape', () async {
      final nativeCredential = _createTransferredCredential();
      messenger.setMockMethodCallHandler(_channel, (call) async {
        final response = _acceptedResponse(call, nativeCredential);
        if (malformedShape == 'missing field') {
          response.remove('viewId');
        } else {
          response['unexpected'] = true;
        }
        return response;
      });

      final result = await _unlock(_service());

      expect(result.status, PasswordVaultBiometricUnlockStatus.unavailable);
      expect(_isNativeCredentialHandleActive(nativeCredential.handle), isFalse);
    });
  }

  test(
    'unlock rejects a non-string response key and destroys its handle',
    () async {
      final nativeCredential = _createTransferredCredential();
      messenger.setMockMethodCallHandler(_channel, (call) async {
        return _acceptedResponse(call, nativeCredential)..[42] = 'invalid-key';
      });

      final result = await _unlock(_service());

      expect(result.status, PasswordVaultBiometricUnlockStatus.unavailable);
      expect(_isNativeCredentialHandleActive(nativeCredential.handle), isFalse);
    },
  );

  test('non-accepted unlock response cannot smuggle a live handle', () async {
    final nativeCredential = _createTransferredCredential();
    messenger.setMockMethodCallHandler(_channel, (call) async {
      return _acceptedResponse(
        call,
        nativeCredential,
        overrides: const <Object?, Object?>{'status': 'cancelled'},
      );
    });

    final result = await _unlock(_service());

    expect(result.status, PasswordVaultBiometricUnlockStatus.cancelled);
    expect(_isNativeCredentialHandleActive(nativeCredential.handle), isFalse);
  });
}

void _registerAcceptedResponseValidationTests(
  TestDefaultBinaryMessenger messenger,
) {
  test('accepted unlock with invalid identity destroys its handle', () async {
    final nativeCredential = _createTransferredCredential();
    messenger.setMockMethodCallHandler(_channel, (call) async {
      return _acceptedResponse(
        call,
        nativeCredential,
        overrides: const <Object?, Object?>{'authenticatedVaultId': ''},
      );
    });

    final result = await _unlock(_service());

    expect(result.status, PasswordVaultBiometricUnlockStatus.unavailable);
    expect(_isNativeCredentialHandleActive(nativeCredential.handle), isFalse);
  });

  test('accepted unlock with invalid protection destroys its handle', () async {
    final nativeCredential = _createTransferredCredential();
    messenger.setMockMethodCallHandler(_channel, (call) async {
      return _acceptedResponse(
        call,
        nativeCredential,
        overrides: const <Object?, Object?>{'protection': 255},
      );
    });

    final result = await _unlock(_service());

    expect(result.status, PasswordVaultBiometricUnlockStatus.unavailable);
    expect(_isNativeCredentialHandleActive(nativeCredential.handle), isFalse);
  });

  test(
    'accepted unlock with mismatched native metadata destroys its handle',
    () async {
      final nativeCredential = _createTransferredCredential();
      messenger.setMockMethodCallHandler(_channel, (call) async {
        return _acceptedResponse(
          call,
          nativeCredential,
          overrides: <Object?, Object?>{
            'utf16Length': nativeCredential.utf16Length + 1,
          },
        );
      });

      final result = await _unlock(_service());

      expect(result.status, PasswordVaultBiometricUnlockStatus.unavailable);
      expect(_isNativeCredentialHandleActive(nativeCredential.handle), isFalse);
    },
  );
}

void _registerPromptAdoptionTests(TestDefaultBinaryMessenger messenger) {
  _registerPromptAdoptionTestsPart1(messenger);
  _registerPromptAdoptionTestsPart2(messenger);
}

void _registerEnrollmentCleanupTests(TestDefaultBinaryMessenger messenger) {
  test(
    'rejected enrolled result removes only the exact enrolled identity',
    () async {
      final enrollmentResponse = Completer<Object?>();
      final enrollmentInvoked = Completer<MethodCall>();
      var removeCalls = 0;
      messenger.setMockMethodCallHandler(_channel, (call) {
        if (call.method == 'enroll') {
          enrollmentInvoked.complete(call);
          return enrollmentResponse.future;
        }
        expect(call.method, 'remove');
        removeCalls += 1;
        final arguments = _methodArguments(call);
        expect(arguments['localVaultId'], 'local-vault-id');
        expect(
          arguments['expectedAuthenticatedVaultId'],
          'authenticated-vault-id',
        );
        expect(arguments['expectedViewId'], 'view-id');
        expect(arguments['expectedCredentialGeneration'], 7);
        return Future<Object?>.value(_statusResponse(call, status: 'removed'));
      });
      final coordinator = ToolboxNativePromptInteractionCoordinator();
      addTearDown(coordinator.dispose);
      final service = _service(coordinator: coordinator);

      final resultFuture = _enroll(service);
      final call = await enrollmentInvoked.future;
      coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.hidden);
      enrollmentResponse.complete(_statusResponse(call, status: 'enrolled'));

      final result = await resultFuture;
      expect(result.status, PasswordVaultBiometricEnrollmentStatus.cancelled);
      expect(removeCalls, 1);
    },
  );
}

void _registerEnrollmentCleanupFailureTests(
  TestDefaultBinaryMessenger messenger,
) {
  for (final cleanupStatus in <String>[
    'failed',
    'unavailable',
    'identityMismatch',
  ]) {
    test(
      'rejected enrollment is indeterminate when cleanup is $cleanupStatus',
      () async {
        final enrollmentResponse = Completer<Object?>();
        final enrollmentInvoked = Completer<MethodCall>();
        messenger.setMockMethodCallHandler(_channel, (call) {
          if (call.method == 'enroll') {
            enrollmentInvoked.complete(call);
            return enrollmentResponse.future;
          }
          expect(call.method, 'remove');
          _expectExactEnrollmentIdentity(_methodArguments(call));
          return Future<Object?>.value(
            _statusResponse(call, status: cleanupStatus),
          );
        });
        final coordinator = ToolboxNativePromptInteractionCoordinator();
        addTearDown(coordinator.dispose);
        final service = _service(coordinator: coordinator);

        final resultFuture = _enroll(service);
        final call = await enrollmentInvoked.future;
        coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.hidden);
        enrollmentResponse.complete(_statusResponse(call, status: 'enrolled'));

        final result = await resultFuture;
        expect(
          result.status,
          PasswordVaultBiometricEnrollmentStatus.indeterminate,
        );
      },
    );
  }

  test(
    'malformed enrollment response uses exact cleanup and fails closed',
    () async {
      var removeCalls = 0;
      messenger.setMockMethodCallHandler(_channel, (call) async {
        if (call.method == 'enroll') {
          return _statusResponse(call, status: 'enrolled')
            ..['requestId'] = 'mismatched-request-id';
        }
        expect(call.method, 'remove');
        removeCalls += 1;
        _expectExactEnrollmentIdentity(_methodArguments(call));
        return _statusResponse(call, status: 'failed');
      });

      final result = await _enroll(_service());

      expect(
        result.status,
        PasswordVaultBiometricEnrollmentStatus.indeterminate,
      );
      expect(removeCalls, 1);
    },
  );
}

PlatformPasswordVaultBiometricBindingService _service({
  ToolboxNativePromptInteractionCoordinator? coordinator,
  Duration adoptionTimeout = const Duration(seconds: 5),
}) => PlatformPasswordVaultBiometricBindingService(
  channel: _channel,
  promptInteractionCoordinator: coordinator,
  promptAdoptionTimeout: adoptionTimeout,
);

Future<PasswordVaultBiometricUnlockResult> _unlock(
  PasswordVaultBiometricBindingService service,
) => service.unlock(
  localVaultId: 'local-vault-id',
  localizedReason: 'Unlock the test vault.',
);

Future<PasswordVaultBiometricEnrollmentResult> _enroll(
  PasswordVaultBiometricBindingService service,
) async {
  final credential = createNativeTestCredential('test-only-enrollment-secret');
  try {
    return await service.enroll(
      localVaultId: 'local-vault-id',
      authenticatedVaultId: 'authenticated-vault-id',
      viewId: 'view-id',
      credentialGeneration: 7,
      credential: credential,
      localizedReason: 'Enable biometrics for the test vault.',
    );
  } finally {
    credential.dispose();
  }
}

Map<Object?, Object?> _statusResponse(
  MethodCall call, {
  required String status,
}) => <Object?, Object?>{
  'protocolVersion': passwordVaultBiometricProtocolVersion,
  'requestId': _methodArguments(call)['requestId'],
  'status': status,
};

void _expectExactEnrollmentIdentity(Map<Object?, Object?> arguments) {
  expect(arguments['localVaultId'], 'local-vault-id');
  expect(arguments['expectedAuthenticatedVaultId'], 'authenticated-vault-id');
  expect(arguments['expectedViewId'], 'view-id');
  expect(arguments['expectedCredentialGeneration'], 7);
}

Map<Object?, Object?> _acceptedResponse(
  MethodCall call,
  _TransferredCredential credential, {
  Map<Object?, Object?> overrides = const <Object?, Object?>{},
}) {
  final response = <Object?, Object?>{
    'protocolVersion': passwordVaultBiometricProtocolVersion,
    'requestId': _methodArguments(call)['requestId'],
    'status': 'accepted',
    'handle': credential.handle,
    'utf16Length': credential.utf16Length,
    'protection': credential.protectionCode,
    'authenticatedVaultId': 'authenticated-vault-id',
    'viewId': 'view-id',
    'credentialGeneration': 7,
  };
  response.addAll(overrides);
  return response;
}

Map<Object?, Object?> _methodArguments(MethodCall call) =>
    Map<Object?, Object?>.from(call.arguments! as Map);

Future<void> _flushEvents() => Future<void>.delayed(Duration.zero);

final class _TransferredCredential {
  const _TransferredCredential({
    required this.handle,
    required this.utf16Length,
    required this.protectionCode,
  });

  final int handle;
  final int utf16Length;
  final int protectionCode;
}

_TransferredCredential _createTransferredCredential() {
  final source = createNativeTestCredential('test-only-biometric-secret');
  final outputHandle = calloc<Uint64>();
  final outputProtection = calloc<Uint8>();
  try {
    final status = cvtCryptoProtectedSecretDuplicate(
      source.handleForNativePlatformUse,
      outputHandle,
      outputProtection,
    );
    if (status != 0 || outputHandle.value == 0) {
      throw StateError(
        'Unable to duplicate native test credential (status $status).',
      );
    }
    final credential = _TransferredCredential(
      handle: outputHandle.value,
      utf16Length: source.utf16Length,
      protectionCode: source.protection.code,
    );
    addTearDown(() => cvtCryptoProtectedSecretDestroy(credential.handle));
    return credential;
  } finally {
    source.dispose();
    calloc.free(outputHandle);
    calloc.free(outputProtection);
  }
}

bool _isNativeCredentialHandleActive(int handle) {
  final kind = calloc<Uint8>();
  final utf8Length = calloc<IntPtr>();
  final utf16Length = calloc<IntPtr>();
  final scalarLength = calloc<IntPtr>();
  final protection = calloc<Uint8>();
  try {
    return cvtCryptoProtectedSecretMetadata(
          handle,
          kind,
          utf8Length,
          utf16Length,
          scalarLength,
          protection,
        ) ==
        0;
  } finally {
    calloc.free(kind);
    calloc.free(utf8Length);
    calloc.free(utf16Length);
    calloc.free(scalarLength);
    calloc.free(protection);
  }
}

void _registerPromptAdoptionTestsPart1(TestDefaultBinaryMessenger messenger) {
  test(
    'unlock adopts a result only after host focus and lifecycle recover',
    () async {
      final nativeCredential = _createTransferredCredential();
      final response = Completer<Object?>();
      final invoked = Completer<MethodCall>();
      messenger.setMockMethodCallHandler(_channel, (call) {
        invoked.complete(call);
        return response.future;
      });
      final coordinator = ToolboxNativePromptInteractionCoordinator();
      addTearDown(coordinator.dispose);
      final service = _service(coordinator: coordinator);

      final resultFuture = _unlock(service);
      final call = await invoked.future;
      coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.inactive);
      coordinator.updateViewFocused(false);
      response.complete(_acceptedResponse(call, nativeCredential));
      var completed = false;
      unawaited(resultFuture.then((_) => completed = true));
      await _flushEvents();
      expect(completed, isFalse);

      coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.resumed);
      await _flushEvents();
      expect(completed, isFalse);

      coordinator.updateViewFocused(true);
      final result = await resultFuture;
      expect(result.status, PasswordVaultBiometricUnlockStatus.accepted);
      expect(_isNativeCredentialHandleActive(nativeCredential.handle), isTrue);

      result.dispose();
      expect(_isNativeCredentialHandleActive(nativeCredential.handle), isFalse);
    },
  );

  test('hard lifecycle boundary rejects and destroys a late handle', () async {
    final nativeCredential = _createTransferredCredential();
    final response = Completer<Object?>();
    final invoked = Completer<MethodCall>();
    messenger.setMockMethodCallHandler(_channel, (call) {
      invoked.complete(call);
      return response.future;
    });
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final service = _service(coordinator: coordinator);

    final resultFuture = _unlock(service);
    final call = await invoked.future;
    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.hidden);
    response.complete(_acceptedResponse(call, nativeCredential));

    final result = await resultFuture;
    expect(result.status, PasswordVaultBiometricUnlockStatus.cancelled);
    expect(_isNativeCredentialHandleActive(nativeCredential.handle), isFalse);
  });
}

void _registerPromptAdoptionTestsPart2(TestDefaultBinaryMessenger messenger) {
  test(
    'queued focus loss after a platform result destroys the native handle',
    () async {
      final nativeCredential = _createTransferredCredential();
      final response = Completer<Object?>();
      final invoked = Completer<MethodCall>();
      messenger.setMockMethodCallHandler(_channel, (call) {
        invoked.complete(call);
        return response.future;
      });
      final coordinator = ToolboxNativePromptInteractionCoordinator();
      addTearDown(coordinator.dispose);
      final service = _service(
        coordinator: coordinator,
        adoptionTimeout: const Duration(milliseconds: 1),
      );

      final resultFuture = _unlock(service);
      final call = await invoked.future;
      response.complete(_acceptedResponse(call, nativeCredential));
      scheduleMicrotask(() => coordinator.updateViewFocused(false));

      final result = await resultFuture;
      expect(result.status, PasswordVaultBiometricUnlockStatus.cancelled);
      expect(_isNativeCredentialHandleActive(nativeCredential.handle), isFalse);
    },
  );

  test('adoption timeout rejects and destroys an unadoptable handle', () async {
    final nativeCredential = _createTransferredCredential();
    final response = Completer<Object?>();
    final invoked = Completer<MethodCall>();
    messenger.setMockMethodCallHandler(_channel, (call) {
      invoked.complete(call);
      return response.future;
    });
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final service = _service(
      coordinator: coordinator,
      adoptionTimeout: const Duration(milliseconds: 100),
    );

    final resultFuture = _unlock(service);
    final call = await invoked.future;
    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.inactive);
    coordinator.updateViewFocused(false);
    response.complete(_acceptedResponse(call, nativeCredential));

    final result = await resultFuture;
    expect(result.status, PasswordVaultBiometricUnlockStatus.cancelled);
    expect(_isNativeCredentialHandleActive(nativeCredential.handle), isFalse);
  });
}
