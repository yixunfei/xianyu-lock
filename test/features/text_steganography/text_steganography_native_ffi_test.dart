import 'dart:async';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native_payload.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native_support.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerNativeTextSteganographySessionTest();
  _registerNativeInspectionFactsTest();
  _registerNativeTextSteganographyJobRoundTripTest();
  _registerNativeTextSteganographyJobCancellationTests();
}

void _registerNativeTextSteganographySessionTest() {
  test(
    'native text session round trips through opaque key and payload handles',
    () {
      expect(CryptoNativeTextSteganography.isSupported, isTrue);
      final credential = CryptoNative.createDisplayCredential(
        'text-steganography test credential',
      );
      final payload = NativeTextSteganographyPayloadHandle.adopt(
        CryptoNative.createDisplayCredential('native payload'),
      );
      CryptoNativeKeyHandle? key;
      TextSteganographySession? encoder;
      TextSteganographySession? decoder;
      TextSteganographyPayloadHandle? restored;
      try {
        final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
          credential: credential,
          keyFileBytes: null,
          salt: Uint8List.fromList('text-stego-salt!'.codeUnits),
          context: Uint8List.fromList('text-steganography-v1'.codeUnits),
          memoryKib: 32,
          iterations: 1,
          parallelism: 1,
          outputLength: 32,
        );
        key = derived.key;
        encoder = CryptoNativeTextSteganography.createSession(key);
        decoder = CryptoNativeTextSteganography.createSession(key);
        key.dispose();
        key = null;
        credential.dispose();

        final carriers = List<String>.generate(
          TextSteganographyBucket.small.requiredCarriers,
          (index) => 'API、SDK：第$index批接口已经完成验证',
          growable: false,
        );
        final encoded = encoder.encode(carriers: carriers, payload: payload);
        expect(encoded.bucket, TextSteganographyBucket.small);
        expect(encoded.carriers, hasLength(carriers.length));
        expect(encoded.eligibleCarriers, carriers.length);

        final decoded = decoder.decode(encoded.carriers);
        restored = decoded.payload;
        expect(decoded.bucket, TextSteganographyBucket.small);
        expect(
          requireNativeTextSteganographyPayload(restored)
              .equals(requireNativeTextSteganographyPayload(payload)),
          isTrue,
        );
        expect(
          () => decoder!.decode(encoded.carriers),
          throwsA(
            isA<TextSteganographyNativeException>().having(
              (error) => error.code,
              'code',
              7,
            ),
          ),
        );
      } finally {
        restored?.dispose();
        decoder?.dispose();
        encoder?.dispose();
        key?.dispose();
        payload.dispose();
        credential.dispose();
      }
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _registerNativeInspectionFactsTest() {
  test('native inspection rejects malformed output lengths before reading', () {
    const carriers = <String>['fix(api): 修复 API解析边界逻辑'];
    for (final reportedLength in <int>[-1, 0, 2]) {
      expect(
        () => inspectTextSteganographyCarriers(
          carriers,
          TextSteganographyProfileId.technicalStatus,
          inspect: (_, _, _, _, _, outputLength) {
            outputLength.cast<Int64>().value = reportedLength;
            return 0;
          },
        ),
        throwsA(
          isA<TextSteganographyNativeException>()
              .having(
                (error) => error.operation,
                'operation',
                'text_steganography_inspect_carriers_facts',
              )
              .having((error) => error.code, 'code', 5),
        ),
        reason: 'reported length $reportedLength',
      );
    }
  });
}

void _registerNativeTextSteganographyJobRoundTripTest() {
  test(
    'native jobs round trip asynchronously and consume results once',
    () async {
      final fixture = _NativeTextSteganographyFixture.create();
      addTearDown(fixture.dispose);
      final carriers = _carriers(TextSteganographyBucket.small);

      final encodeJob = fixture.encoder.startEncode(
        carriers: carriers,
        payload: fixture.payload,
      );
      final encodeSnapshot = await _waitForTerminal(encodeJob);
      expect(encodeSnapshot.status, TextSteganographyJobStatus.succeeded);
      final encoded = encodeJob.consume();
      expect(encoded.bucket, TextSteganographyBucket.small);
      expect(
        () => encodeJob.consume(),
        throwsA(
          isA<TextSteganographyNativeException>().having(
            (error) => error.code,
            'code',
            9,
          ),
        ),
      );
      encodeJob.dispose();

      final decodeJob = fixture.decoder.startDecode(encoded.carriers);
      final decodeSnapshot = await _waitForTerminal(decodeJob);
      expect(decodeSnapshot.status, TextSteganographyJobStatus.succeeded);
      final decoded = decodeJob.consume();
      try {
        expect(decoded.bucket, TextSteganographyBucket.small);
        expect(
          requireNativeTextSteganographyPayload(decoded.payload)
              .equals(requireNativeTextSteganographyPayload(fixture.payload)),
          isTrue,
        );
        expect(
          () => decodeJob.consume(),
          throwsA(
            isA<TextSteganographyNativeException>().having(
              (error) => error.code,
              'code',
              9,
            ),
          ),
        );
      } finally {
        decoded.payload.dispose();
        decodeJob.dispose();
      }
    },
    timeout: const Timeout(Duration(seconds: 45)),
  );
}

void _registerNativeTextSteganographyJobCancellationTests() {
  test('native running job accepts cooperative cancellation', () async {
    final fixture = _NativeTextSteganographyFixture.create();
    addTearDown(fixture.dispose);
    final job = fixture.encoder.startEncode(
      carriers: _carriers(TextSteganographyBucket.large),
      payload: fixture.payload,
      bucket: TextSteganographyBucket.large,
    );
    addTearDown(job.dispose);

    final running = await _waitForStatus(
      job,
      TextSteganographyJobStatus.running,
    );
    expect(running.status, TextSteganographyJobStatus.running);
    expect(job.cancel(), isTrue);
    final terminal = await _waitForTerminal(job);

    expect(terminal.status, TextSteganographyJobStatus.cancelled);
    expect(
      () => job.consume(),
      throwsA(isA<TextSteganographyNativeException>()),
    );
  }, timeout: const Timeout(Duration(seconds: 30)));

  test('native job dispose cancels ownership and is idempotent', () {
    final fixture = _NativeTextSteganographyFixture.create();
    addTearDown(fixture.dispose);
    final job = fixture.encoder.startEncode(
      carriers: _carriers(TextSteganographyBucket.small),
      payload: fixture.payload,
    );

    job.dispose();
    job.dispose();

    expect(job.poll, throwsStateError);
    expect(job.cancel, throwsStateError);
  }, timeout: const Timeout(Duration(seconds: 15)));
}

Future<TextSteganographyJobSnapshot> _waitForTerminal(
  TextSteganographyJob job,
) async {
  final stopwatch = Stopwatch()..start();
  while (stopwatch.elapsed < const Duration(seconds: 20)) {
    final snapshot = job.poll();
    if (snapshot.status.isTerminal) {
      return snapshot;
    }
    await Future<void>.delayed(const Duration(milliseconds: 2));
  }
  throw TimeoutException('Native text-steganography job did not finish.');
}

Future<TextSteganographyJobSnapshot> _waitForStatus(
  TextSteganographyJob job,
  TextSteganographyJobStatus expected,
) async {
  final stopwatch = Stopwatch()..start();
  while (stopwatch.elapsed < const Duration(seconds: 10)) {
    final snapshot = job.poll();
    if (snapshot.status == expected) {
      return snapshot;
    }
    if (snapshot.status.isTerminal) {
      throw StateError(
        'Native job reached ${snapshot.status.name} before ${expected.name}.',
      );
    }
    await Future<void>.delayed(const Duration(milliseconds: 1));
  }
  throw TimeoutException('Native text-steganography job never ran.');
}

List<String> _carriers(TextSteganographyBucket bucket) {
  return List<String>.generate(
    bucket.requiredCarriers,
    (index) => 'API、SDK：第$index批接口已经完成验证',
    growable: false,
  );
}

final class _NativeTextSteganographyFixture {
  _NativeTextSteganographyFixture._({
    required this.encoder,
    required this.decoder,
    required this.payload,
  });

  factory _NativeTextSteganographyFixture.create() {
    final credential = CryptoNative.createDisplayCredential(
      'text-steganography job test credential',
    );
    final payload = NativeTextSteganographyPayloadHandle.adopt(
      CryptoNative.createDisplayCredential('native payload'),
    );
    CryptoNativeKeyHandle? key;
    TextSteganographySession? encoder;
    TextSteganographySession? decoder;
    try {
      final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
        credential: credential,
        keyFileBytes: null,
        salt: Uint8List.fromList('text-stego-salt!'.codeUnits),
        context: Uint8List.fromList('text-steganography-jobs-v1'.codeUnits),
        memoryKib: 32,
        iterations: 1,
        parallelism: 1,
        outputLength: 32,
      );
      key = derived.key;
      encoder = CryptoNativeTextSteganography.createSession(key);
      decoder = CryptoNativeTextSteganography.createSession(key);
      return _NativeTextSteganographyFixture._(
        encoder: encoder,
        decoder: decoder,
        payload: payload,
      );
    } catch (_) {
      decoder?.dispose();
      encoder?.dispose();
      payload.dispose();
      rethrow;
    } finally {
      key?.dispose();
      credential.dispose();
    }
  }

  final TextSteganographySession encoder;
  final TextSteganographySession decoder;
  final TextSteganographyPayloadHandle payload;
  bool _disposed = false;

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    decoder.dispose();
    encoder.dispose();
    payload.dispose();
  }
}
