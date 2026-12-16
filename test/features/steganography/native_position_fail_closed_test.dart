import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/position_sequences.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_protocol_suite.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'image secret positions fail closed when native session creation fails',
    () {
      final failure = StateError('injected native create failure');
      var createCalls = 0;
      final protocol = SteganographyImageProtocolSuite(
        randomBytesSource: Uint8List.new,
        randomBoolSource: () => false,
        nativePositionSessionFactory:
            ({
              required key,
              required algorithmCode,
              required domain,
              required context,
              required total,
              required count,
            }) {
              createCalls += 1;
              throw failure;
            },
      );
      final sequence = protocol.positionSequence(
        locatorSecret: _TestKeyHandle(),
        purpose: 'fail-closed',
        width: 16,
        height: 16,
        locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        total: 32,
        count: 8,
      );

      expect(sequence, isA<NativePrpPositionSequence>());
      expect(() => sequence.toList(growable: false), throwsA(same(failure)));
      expect(createCalls, 1);
    },
  );

  test(
    'media secret positions fail closed when native session creation fails',
    () {
      final failure = StateError('injected native create failure');
      var createCalls = 0;
      final protocol = SteganographyMediaProtocolSuite(
        randomBytesSource: Uint8List.new,
        nativePositionSessionFactory:
            ({
              required key,
              required algorithmCode,
              required domain,
              required context,
              required total,
              required count,
            }) {
              createCalls += 1;
              throw failure;
            },
      );
      final sequence = protocol.positionSequence(
        mediaKind: ToolboxSteganographyMediaKind.video,
        locatorSecret: _TestKeyHandle(),
        purpose: 'fail-closed',
        carrierDigest: Uint8List.fromList(const <int>[1, 2, 3, 4]),
        locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        total: 32,
        count: 8,
      );

      expect(sequence, isA<NativePrpPositionSequence>());
      expect(() => sequence.toList(growable: false), throwsA(same(failure)));
      expect(createCalls, 1);
    },
  );

  test('native batch failure disposes the session without a Dart fallback', () {
    final failure = StateError('injected native read failure');
    final session = _FailingReadSession(failure);
    final sequence = NativePrpPositionSequence(
      createSession: () => session,
      length: 1,
    );

    expect(sequence.iterator.moveNext, throwsA(same(failure)));
    expect(session.readCalls, 1);
    expect(session.disposed, isTrue);
  });
}

final class _TestKeyHandle implements CryptoNativeKeyHandle {
  @override
  int get handleForNativePlatformUse => 1;

  @override
  int get length => 32;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeKeyHandle duplicate() => _TestKeyHandle();

  @override
  void dispose() {}
}

final class _FailingReadSession implements CryptoNativeStegoPositionSession {
  _FailingReadSession(this.failure);

  final Object failure;
  var readCalls = 0;
  var disposed = false;

  @override
  int get length => 1;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  Uint32List readBatch({required int start, int maximumPositions = 4096}) {
    readCalls += 1;
    throw failure;
  }

  @override
  void dispose() {
    disposed = true;
  }
}
