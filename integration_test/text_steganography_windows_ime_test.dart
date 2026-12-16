import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_ports.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_application_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_carrier_admission.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_carrier_importer.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native_payload.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_security_boundary.dart';
import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_protocol_codec.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_clipboard.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show MethodChannel;
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

const String _enabledEnvironment = 'CVT_TEXT_STEGO_WINDOWS_IME_INTERACTIVE';
const String _carrierEnvironment = 'CVT_TEXT_STEGO_REAL_CARRIER';
const String _definedEnabled = String.fromEnvironment(_enabledEnvironment);
const String _definedCarrierPath = String.fromEnvironment(_carrierEnvironment);
const MethodChannel _secureSecretChannel = MethodChannel(
  toolboxSecureSecretChannelName,
);
const TextSteganographyProfileId _profile =
    TextSteganographyProfileId.chineseLongform;

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets(
    'Windows protected payload clipboard policy',
    _runNativePasteChecks,
    skip:
        !Platform.isWindows ||
        !const bool.fromEnvironment('CVT_NATIVE_PAYLOAD_PASTE_INTERACTIVE'),
    timeout: const Timeout(Duration(minutes: 6)),
  );
  final enabled = _definedEnabled == '1' || _definedEnabled == 'true';
  final carrierPath = _definedCarrierPath.isNotEmpty
      ? _definedCarrierPath
      : Platform.environment[_carrierEnvironment];

  testWidgets(
    'Windows Microsoft Pinyin payload completes a native carrier round trip',
    (tester) => _runInteractiveRoundTrip(tester, carrierPath!),
    skip: !Platform.isWindows || !enabled || carrierPath == null,
    timeout: const Timeout(Duration(minutes: 10)),
  );
}

Future<void> _runNativePasteChecks(WidgetTester tester) async {
  final clipboard = ToolboxSecureClipboardClient();
  final boundary = SecureSecurityBoundaryController(onBoundary: (_) {});
  final binding = IntegrationTestWidgetsFlutterBinding.instance;
  final propagatePointerEvents = binding.shouldPropagateDevicePointerEvents;
  binding.shouldPropagateDevicePointerEvents = true;
  final start = Completer<void>();
  SecureInputRuntime.requireNativeBoundarySynchronization();
  try {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: Center(
            child: FilledButton(
              autofocus: true,
              onPressed: () {
                if (!start.isCompleted) start.complete();
              },
              child: const Text('Start native payload paste verification'),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await start.future.timeout(const Duration(minutes: 2));
    await boundary.start(highRiskMode: true);
    final diagnostic = SecureInputRuntime.nativeBoundaryDiagnostic;
    expect(
      SecureInputRuntime.nativeSensitiveSurfaceAvailable,
      isTrue,
      reason: '${diagnostic?.reason.name} (${diagnostic?.nativeCode})',
    );
    final capabilities = await clipboard.probeCapabilities();
    expect(capabilities.nativeOrdinaryOwnedWriteAvailable, isTrue);
    for (final mode in ['shortcut', 'menu', 'button', 'disabled']) {
      final fixture = await clipboard.writeOrdinaryOwned(
        text: 'CVT 粘贴😀',
        ttl: const Duration(minutes: 3),
        requestId: clipboard.createRequestId(),
        capabilities: capabilities,
      );
      expect(fixture.wasWritten, isTrue);
      final result = decodeSecureSecretResult(
        await _secureSecretChannel.invokeMethod<Object?>(
          'promptPayloadCredential',
          {
            'protocolVersion': toolboxSecureSecretProtocolVersion,
            'title': 'CVT payload paste $mode',
            'message': 'Exercise $mode, then select Continue.',
            'confirmLabel': 'Continue',
            'cancelLabel': 'Cancel',
            'invalidLabel': 'Invalid input',
            'maxUtf8Bytes': 128,
            'allowEmpty': true,
            'pasteLabel': mode == 'disabled' ? '' : 'Paste payload',
          },
        ),
      );
      final handle = result.credential;
      try {
        expect(result.status, ToolboxSecureSecretStatus.accepted, reason: mode);
        expect(handle, isNotNull);
        expect(handle!.utf8Length, mode == 'disabled' ? 0 : 14, reason: mode);
        expect(handle.utf16Length, mode == 'disabled' ? 0 : 8, reason: mode);
      } finally {
        handle?.dispose();
        if (fixture.ownership != null) {
          await clipboard.clearOwned(fixture.ownership!);
        }
      }
    }
  } finally {
    binding.shouldPropagateDevicePointerEvents = propagatePointerEvents;
    await clipboard.dispose(clearCurrentOwned: true);
    boundary.dispose();
    SecureInputRuntime.resetForTesting();
  }
}

Future<void> _runInteractiveRoundTrip(
  WidgetTester tester,
  String carrierPath,
) async {
  await tester.pumpWidget(
    const MaterialApp(
      home: Scaffold(body: Center(child: Text('Windows IME verification'))),
    ),
  );
  await _configureSecurityBoundary();
  expect(CryptoNativeTextSteganography.isSupported, isTrue);
  final carriers = await _prepareCarriers(carrierPath);

  CryptoNativeCredentialHandle? keyCredential;
  CryptoNativeKeyHandle? key;
  TextSteganographyPayloadHandle? payload;
  TextSteganographyPayloadHandle? restored;
  TextSteganographySession? encoder;
  TextSteganographySession? decoder;
  try {
    keyCredential = await _promptCredential(
      method: 'promptCredential',
      title: 'Windows credential isolation check',
      message: 'Enter a temporary test key.',
      maximumUtf8Bytes: 128,
    );
    final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
      credential: keyCredential,
      keyFileBytes: null,
      salt: Uint8List.fromList('windows-ime-test'.codeUnits),
      context: Uint8List.fromList('text-steganography-ime-v1'.codeUnits),
      memoryKib: 32,
      iterations: 1,
      parallelism: 1,
      outputLength: 32,
    );
    key = derived.key;
    keyCredential.dispose();
    keyCredential = null;

    final payloadCredential = await _promptCredential(
      method: 'promptPayloadCredential',
      title: 'Windows Microsoft Pinyin payload check',
      message: 'Use Microsoft Pinyin to enter exactly two Chinese characters.',
      maximumUtf8Bytes: TextSteganographyBucket.small.maximumPayloadBytes,
    );
    expect(payloadCredential.utf8Length, 6);
    expect(payloadCredential.utf16Length, 2);
    expect(payloadCredential.unicodeScalarLength, 2);
    payload = NativeTextSteganographyPayloadHandle.adopt(payloadCredential);

    encoder = CryptoNativeTextSteganography.createSession(
      key,
      profile: _profile,
    );
    decoder = CryptoNativeTextSteganography.createSession(
      key,
      profile: _profile,
    );
    key.dispose();
    key = null;

    final encoded = await _encode(encoder, carriers, payload);
    restored = await _decode(decoder, encoded.carriers);
    expect(
      requireNativeTextSteganographyPayload(restored)
          .equals(requireNativeTextSteganographyPayload(payload)),
      isTrue,
    );
  } finally {
    restored?.dispose();
    decoder?.dispose();
    encoder?.dispose();
    payload?.dispose();
    key?.dispose();
    keyCredential?.dispose();
  }
}

Future<List<String>> _prepareCarriers(String carrierPath) async {
  final source = File(carrierPath);
  expect(await source.exists(), isTrue, reason: carrierPath);
  const importer = StreamingTextSteganographyCarrierImporter();
  final imported = await importer.read(
    TextSteganographyCarrierImportRequest(
      path: source.path,
      displayName: source.uri.pathSegments.last,
      declaredBytes: await source.length(),
    ),
    cancellation: TextSteganographyCancellationSignal(),
  );
  final plan =
      await const DeterministicTextSteganographyCarrierAdmissionPlanner().plan(
        imported.carriers,
        profile: _profile,
        oversizedCarrierCount: imported.oversizedCarrierCount,
        cancellation: TextSteganographyCancellationSignal(),
      );
  expect(
    plan.admittedCount,
    greaterThanOrEqualTo(TextSteganographyBucket.small.requiredCarriers),
  );
  return plan.select(imported.carriers);
}

Future<CryptoNativeCredentialHandle> _promptCredential({
  required String method,
  required String title,
  required String message,
  required int maximumUtf8Bytes,
}) async {
  final deadline = DateTime.now().add(const Duration(seconds: 90));
  while (DateTime.now().isBefore(deadline)) {
    final response = await _secureSecretChannel.invokeMethod<Object?>(method, {
      'protocolVersion': toolboxSecureSecretProtocolVersion,
      'title': title,
      'message': message,
      'confirmLabel': 'Continue',
      'cancelLabel': 'Cancel',
      'invalidLabel': 'Invalid input',
      'maxUtf8Bytes': maximumUtf8Bytes,
      'allowEmpty': false,
      if (method == 'promptPayloadCredential') 'pasteLabel': '',
    });
    final result = decodeSecureSecretResult(response);
    if (result.status == ToolboxSecureSecretStatus.accepted) {
      final credential = result.credential;
      if (credential == null) {
        throw StateError('Accepted native prompt omitted its handle.');
      }
      return credential;
    }
    if (result.status != ToolboxSecureSecretStatus.unavailable &&
        result.status != ToolboxSecureSecretStatus.busy) {
      throw StateError(
        'Native prompt ended as ${result.status.name} '
        '(code ${result.nativeCode}).',
      );
    }
    await Future<void>.delayed(const Duration(milliseconds: 250));
  }
  throw TimeoutException('Windows native prompt never became available.');
}

Future<void> _configureSecurityBoundary() async {
  final response = await _secureSecretChannel.invokeMethod<Object?>(
    'configureSecurityBoundary',
    <String, Object?>{
      'protocolVersion': toolboxSecureSecretProtocolVersion,
      'highRiskMode': false,
    },
  );
  expect(response, isA<Map<Object?, Object?>>());
}

Future<TextSteganographyEncodeResult> _encode(
  TextSteganographySession session,
  List<String> carriers,
  TextSteganographyPayloadHandle payload,
) async {
  final job = session.startEncode(
    carriers: carriers,
    payload: payload,
    bucket: TextSteganographyBucket.small,
  );
  try {
    await _waitForSuccess(job);
    return job.consume();
  } finally {
    job.dispose();
  }
}

Future<TextSteganographyPayloadHandle> _decode(
  TextSteganographySession session,
  List<String> carriers,
) async {
  final job = session.startDecode(carriers);
  try {
    await _waitForSuccess(job);
    return job.consume().payload;
  } finally {
    job.dispose();
  }
}

Future<void> _waitForSuccess(TextSteganographyJob job) async {
  final stopwatch = Stopwatch()..start();
  while (stopwatch.elapsed < const Duration(seconds: 90)) {
    final snapshot = job.poll();
    if (snapshot.status == TextSteganographyJobStatus.succeeded) {
      return;
    }
    if (snapshot.status.isTerminal) {
      throw StateError(
        'Native job ended as ${snapshot.status.name} with '
        'code ${snapshot.errorCode}.',
      );
    }
    await Future<void>.delayed(const Duration(milliseconds: 2));
  }
  job.cancel();
  throw TimeoutException('Windows IME native round trip timed out.');
}
