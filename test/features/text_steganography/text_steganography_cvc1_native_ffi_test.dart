import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native_payload.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';

const _profile = TextSteganographyProfileId.chineseLongformCvc1;

void main() {
  test(
    'native synchronous CVC1 round trip accepts an explicit larger bucket',
    () {
      final fixture = _NativeCvc1Fixture.create('cvc1 synchronous');
      addTearDown(fixture.dispose);
      const text = 'CVC1 synchronous protected payload';
      final carriers = _carriers(3000);
      final encoded = fixture.encoder.encode(
        carriers: carriers,
        payload: fixture.payload(text),
        bucket: TextSteganographyBucket.medium,
      );

      expect(encoded.profile, _profile);
      expect(encoded.bucket, TextSteganographyBucket.medium);
      _expectCursor(encoded.requiredCarriers, text.length, carriers.length);
      expect(encoded.eligibleCarriers, greaterThanOrEqualTo(3000));
      expect(encoded.carriers, hasLength(carriers.length));

      final decoded = fixture.decoder.decode(encoded.carriers);
      try {
        _expectDecoded(decoded, fixture, text, encoded.requiredCarriers);
      } finally {
        decoded.payload.dispose();
      }
      _expectReplayRejected(() => fixture.decoder.decode(encoded.carriers));
    },
    timeout: const Timeout(Duration(seconds: 45)),
  );

  test(
    'native queued CVC1 round trip preserves cursor and protected payload',
    () async {
      final fixture = _NativeCvc1Fixture.create(
        'cvc1 queued',
        expectedBucket: TextSteganographyBucket.small,
      );
      addTearDown(fixture.dispose);
      const text = 'CVC1 queued protected payload';
      final carriers = _carriers(2000);
      final encoded = await _consumeEncode(
        fixture.encoder.startEncode(
          carriers: carriers,
          payload: fixture.payload(text),
        ),
      );

      expect(encoded.profile, _profile);
      expect(encoded.bucket, TextSteganographyBucket.small);
      _expectCursor(encoded.requiredCarriers, text.length, carriers.length);
      expect(encoded.eligibleCarriers, greaterThanOrEqualTo(2000));
      expect(encoded.carriers, hasLength(carriers.length));

      final decoded = await _consumeDecode(
        fixture.decoder.startDecode(encoded.carriers),
      );
      try {
        _expectDecoded(decoded, fixture, text, encoded.requiredCarriers);
      } finally {
        decoded.payload.dispose();
      }
      await _expectQueuedReplayRejected(fixture.decoder, encoded.carriers);
    },
    timeout: const Timeout(Duration(seconds: 45)),
  );
}

void _expectCursor(int cursor, int payloadLength, int submittedRows) {
  expect(cursor, _profile.minimumCarriersForPayload(payloadLength));
  expect(cursor, lessThan(submittedRows));
}

void _expectDecoded(
  TextSteganographyDecodeResult decoded,
  _NativeCvc1Fixture fixture,
  String text,
  int expectedCursor,
) {
  expect(decoded.profile, _profile);
  expect(decoded.bucket, fixture.expectedBucket);
  expect(decoded.requiredCarriers, expectedCursor);
  expect(decoded.payload.utf8Length, text.length);
  expect(decoded.payload.protectionCode, greaterThan(0));
  expect(
    requireNativeTextSteganographyPayload(decoded.payload)
        .equals(fixture.originalCredential),
    isTrue,
  );
}

void _expectReplayRejected(void Function() decode) {
  expect(
    decode,
    throwsA(
      isA<TextSteganographyNativeException>()
          .having((error) => error.operation, 'operation', contains('decode'))
          .having((error) => error.code, 'code', 7),
    ),
  );
}

Future<void> _expectQueuedReplayRejected(
  TextSteganographySession decoder,
  List<String> carriers,
) async {
  final job = decoder.startDecode(carriers);
  addTearDown(job.dispose);
  final snapshot = await _waitForTerminal(job);
  expect(snapshot.status, TextSteganographyJobStatus.failed);
  expect(snapshot.errorCode, 7);
  expect(() => job.consume(), throwsA(isA<TextSteganographyNativeException>()));
}

Future<TextSteganographyEncodeResult> _consumeEncode(
  TextSteganographyEncodeJob job,
) async {
  try {
    final snapshot = await _waitForTerminal(job);
    expect(snapshot.status, TextSteganographyJobStatus.succeeded);
    return job.consume();
  } finally {
    job.dispose();
  }
}

Future<TextSteganographyDecodeResult> _consumeDecode(
  TextSteganographyDecodeJob job,
) async {
  try {
    final snapshot = await _waitForTerminal(job);
    expect(snapshot.status, TextSteganographyJobStatus.succeeded);
    return job.consume();
  } finally {
    job.dispose();
  }
}

Future<TextSteganographyJobSnapshot> _waitForTerminal(
  TextSteganographyJob job,
) async {
  final stopwatch = Stopwatch()..start();
  while (stopwatch.elapsed < const Duration(seconds: 30)) {
    final snapshot = job.poll();
    if (snapshot.status.isTerminal) return snapshot;
    await Future<void>.delayed(const Duration(milliseconds: 2));
  }
  job.cancel();
  throw TimeoutException('Native CVC1 job did not finish.');
}

List<String> _carriers(int count) => List<String>.generate(
  count,
  (index) => '　这是用于容量验证的中文段落第$index行。',
  growable: false,
);

final class _NativeCvc1Fixture {
  _NativeCvc1Fixture._({
    required this.encoder,
    required this.decoder,
    required this.expectedBucket,
  });

  factory _NativeCvc1Fixture.create(
    String label, {
    TextSteganographyBucket expectedBucket = TextSteganographyBucket.medium,
  }) {
    final credential = CryptoNative.createDisplayCredential('$label key');
    CryptoNativeKeyHandle? key;
    TextSteganographySession? encoder;
    TextSteganographySession? decoder;
    try {
      final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
        credential: credential,
        keyFileBytes: null,
        salt: Uint8List.fromList('text-stego-cvc1!'.codeUnits),
        context: Uint8List.fromList('$label-v1'.codeUnits),
        memoryKib: 32,
        iterations: 1,
        parallelism: 1,
        outputLength: 32,
      );
      key = derived.key;
      expect(key.length, 32);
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
      return _NativeCvc1Fixture._(
        encoder: encoder,
        decoder: decoder,
        expectedBucket: expectedBucket,
      );
    } catch (_) {
      decoder?.dispose();
      encoder?.dispose();
      rethrow;
    } finally {
      key?.dispose();
      credential.dispose();
    }
  }

  final TextSteganographySession encoder;
  final TextSteganographySession decoder;
  TextSteganographyPayloadHandle? _payload;
  CryptoNativeCredentialHandle? _originalCredential;
  final TextSteganographyBucket expectedBucket;

  TextSteganographyPayloadHandle payload(String text) {
    _payload?.dispose();
    _originalCredential?.dispose();
    final credential = CryptoNative.createDisplayCredential(text);
    _originalCredential = credential.duplicate();
    _payload = NativeTextSteganographyPayloadHandle.adopt(credential);
    return _payload!;
  }

  CryptoNativeCredentialHandle get originalCredential => _originalCredential!;

  void dispose() {
    decoder.dispose();
    encoder.dispose();
    _payload?.dispose();
    _originalCredential?.dispose();
  }
}
