import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/file_crypto_stream/file_crypto_stream_models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('FileCryptoIncrementalDigest', () {
    test('disposes an unfinished native hash session exactly once', () {
      final session = _RecordingHashSession();
      final digest = FileCryptoIncrementalDigest(session: session);

      digest.update(Uint8List.fromList(<int>[1, 2, 3]));
      digest.dispose();
      digest.dispose();

      expect(session.updateCalls, 1);
      expect(session.disposeCalls, 1);
      expect(() => digest.update(Uint8List(1)), throwsA(isA<StateError>()));
    });

    test('releases the native session when finalization fails', () {
      final session = _RecordingHashSession(failFinish: true);
      final digest = FileCryptoIncrementalDigest(session: session);

      expect(digest.finish, throwsA(isA<StateError>()));
      digest.dispose();

      expect(session.finishCalls, 1);
      expect(session.disposeCalls, 1);
    });

    test('does not destroy a session consumed by successful finalization', () {
      final session = _RecordingHashSession();
      final digest = FileCryptoIncrementalDigest(session: session);

      expect(digest.finish(), <int>[7, 8, 9]);
      digest.dispose();

      expect(session.finishCalls, 1);
      expect(session.disposeCalls, 0);
    });
  });
}

final class _RecordingHashSession implements CryptoNativeHashSession {
  _RecordingHashSession({this.failFinish = false});

  final bool failFinish;
  int updateCalls = 0;
  int finishCalls = 0;
  int disposeCalls = 0;

  @override
  CryptoNativeHashAlgorithm get algorithm => CryptoNativeHashAlgorithm.sha256;

  @override
  void update(Uint8List input) {
    updateCalls += 1;
  }

  @override
  Uint8List finish() {
    finishCalls += 1;
    if (failFinish) {
      throw StateError('injected finalization failure');
    }
    return Uint8List.fromList(<int>[7, 8, 9]);
  }

  @override
  void dispose() {
    disposeCalls += 1;
  }
}
