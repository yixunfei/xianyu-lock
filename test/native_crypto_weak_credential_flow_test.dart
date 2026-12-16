import 'dart:convert';
import 'dart:ffi';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/secure_memory_consent_coordinator.dart';
import 'package:ffi/ffi.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'toolbox_steganography_service/support.dart';
import 'support/secure_input_runtime_test_support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(() {
    AppI18nCatalog.loadFromAssets();
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  });

  tearDownAll(() {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: false);
    AppI18nCatalog.resetForTesting();
  });

  _registerWeakNativeCredentialFlowTest();
}

void _registerWeakNativeCredentialFlowTest() {
  testWidgets(
    'weak native credential warns, continues, and remains valid for crypto',
    (tester) async {
      const channel = MethodChannel('test/native-weak-credential-flow');
      final messenger = tester.binding.defaultBinaryMessenger;
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      _installWeakCredentialChannel(messenger, channel);

      final secureSecretService = ToolboxSecureSecretService(channel: channel);
      installPlatformSecureInputServiceForTesting(secureSecretService);
      addTearDown(resetSecureInputRuntimeForTesting);
      final coordinator = NativeCryptoCredentialCoordinator(
        service: secureSecretService,
        memoryConsent: SecureMemoryConsentController(
          service: const _ProtectedMemoryService(),
        ),
      );
      NativeCryptoCredentialResult? result;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: Builder(
              builder: (context) => FilledButton(
                key: const ValueKey<String>('acquire_weak_credential'),
                onPressed: () async {
                  result = await coordinator.prompt(
                    context: context,
                    argon2MemoryKib: 32,
                    confirmation: false,
                    allowEmpty: false,
                    minimumUnicodeScalars: 1,
                    purpose: NativeCryptoCredentialPurpose.fileEncrypt,
                    warnIfWeak: true,
                  );
                },
                child: const Text('Acquire'),
              ),
            ),
          ),
        ),
      );

      await tester.tap(
        find.byKey(const ValueKey<String>('acquire_weak_credential')),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey<String>('crypto_weak_passphrase_dialog')),
        findsOneWidget,
      );
      expect(result, isNull, reason: 'the warning must require a decision');

      await tester.tap(
        find.byKey(const ValueKey<String>('crypto_weak_passphrase_continue')),
      );
      await tester.pumpAndSettle();

      final credential = result?.credential;
      expect(result?.accepted, isTrue);
      expect(credential, isNotNull);
      expect(credential?.unicodeScalarLength, 4);
      try {
        if (credential != null) {
          await _verifyWeakCredentialWorksForCrypto(credential);
        }
      } finally {
        result?.dispose();
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _installWeakCredentialChannel(
  TestDefaultBinaryMessenger messenger,
  MethodChannel channel,
) {
  messenger.setMockMethodCallHandler(channel, (call) async {
    switch (call.method) {
      case 'getCapabilities':
        return <String, Object?>{
          'protocolVersion': 1,
          'available': true,
          'maxUtf8Bytes': 64 * 1024,
        };
      case 'promptCredential':
        final created = _createRawCredential('weak');
        return <String, Object?>{
          'protocolVersion': 1,
          'status': 'accepted',
          'handle': created.handle,
          'utf16Length': created.utf16Length,
          'protection': created.protection,
          'nativeCode': null,
        };
      default:
        throw MissingPluginException('Unexpected method ${call.method}.');
    }
  });
}

Future<void> _verifyWeakCredentialWorksForCrypto(
  CryptoNativeCredentialHandle credential,
) async {
  final envelope = await ToolboxCryptoFileStreamService()
      .encryptBytesForTesting(
        plainBytes: Uint8List.fromList(utf8.encode('short password')),
        algorithm: ToolboxCryptoAlgorithm.xchacha20Poly1305,
        strength: ToolboxCryptoStrength.standard,
        credential: credential,
      );
  expect(envelope, isNotEmpty);
  envelope.fillRange(0, envelope.length, 0);

  final steganography = ToolboxSteganographyService();
  steganography.validateWriteCredentialPolicy(
    encryption: ToolboxCryptoAlgorithm.xchacha20Poly1305,
    strength: ToolboxCryptoStrength.standard,
    credential: credential,
    dualLayerEnabled: false,
  );
  final payload = steganography.prepareTextPayload(
    text: 'short native credential',
    encryption: ToolboxCryptoAlgorithm.xchacha20Poly1305,
    credential: credential,
  );
  expect(payload.blockBytes, isNotEmpty);
  final locator = steganography.deriveWriteLocator(
    mediaKind: ToolboxSteganographyMediaKind.image,
    credential: credential,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
  );
  final embedded = steganography.embedPreparedSingle(
    mediaKind: ToolboxSteganographyMediaKind.image,
    carrierBytes: steganographyTestMakePngCarrier(width: 224, height: 224),
    payload: payload,
    locator: locator,
    carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    allowCarrierOverwrite: true,
  );
  expect(embedded.bytes, isNotEmpty);
  embedded.bytes.fillRange(0, embedded.bytes.length, 0);
  locator.wipe();
  payload.wipe();
}

({int handle, int utf16Length, int protection}) _createRawCredential(
  String value,
) {
  final units = value.codeUnits;
  final input = calloc<Uint16>(units.length);
  final outputHandle = calloc<Uint64>();
  final outputProtection = calloc<Uint8>();
  try {
    input.asTypedList(units.length).setAll(0, units);
    final status = cvtCryptoProtectedSecretCreateUtf16(
      input,
      units.length,
      utf8.encode(value).length,
      outputHandle,
      outputProtection,
    );
    if (status != 0 || outputHandle.value == 0) {
      throw StateError('Unable to create native credential (status $status).');
    }
    return (
      handle: outputHandle.value,
      utf16Length: units.length,
      protection: outputProtection.value,
    );
  } finally {
    input.asTypedList(units.length).fillRange(0, units.length, 0);
    calloc.free(input);
    calloc.free(outputHandle);
    calloc.free(outputProtection);
  }
}

final class _ProtectedMemoryService implements ToolboxSecureMemoryService {
  const _ProtectedMemoryService();

  @override
  void authorizeDegradedProtectionForCurrentSession() {}

  @override
  ToolboxSecureMemoryRisk probeArgon2Workspace({required int memoryKib}) {
    return ToolboxSecureMemoryRisk(
      category: ToolboxSecureMemoryCategory.argon2Workspace,
      protection: CryptoNativeMemoryProtection.locked,
      requestedBytes: memoryKib * 1024,
    );
  }

  @override
  ToolboxSecureMemoryRisk probeCredentialMemory({int bytes = 4096}) {
    return ToolboxSecureMemoryRisk(
      category: ToolboxSecureMemoryCategory.credentialOrKey,
      protection: CryptoNativeMemoryProtection.locked,
      requestedBytes: bytes,
    );
  }

  @override
  void revokeDegradedProtectionForCurrentSession() {}
}
