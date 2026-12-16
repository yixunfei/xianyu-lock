import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/online_card_work.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, dynamic> _challenge({int difficulty = 18}) {
  final expires = DateTime.now().millisecondsSinceEpoch ~/ 1000 + 90;
  final raw = Uint8List(57)..fillRange(9, 57, 7);
  ByteData.sublistView(raw).setUint64(0, expires, Endian.big);
  raw[8] = difficulty;
  return {
    'challenge': base64Url.encode(raw),
    'difficulty': difficulty,
    'expires': expires,
  };
}

void main() {
  test('worker produces a verifiable 18-bit allocation proof', () async {
    final challenge = _challenge();
    final nonce = await OnlineCardWork.solve(
      challenge,
      cancelled: Completer<void>().future,
      budget: const Duration(seconds: 15),
    );
    expect(nonce, matches(RegExp(r'^[0-9a-f]{16}$')));
    final proof = ByteData(8)..setUint64(0, int.parse(nonce, radix: 16));
    final digest = sha256.convert([
      ...utf8.encode('cvt-online-work-v1\u0000'),
      ...base64Url.decode(challenge['challenge'] as String),
      ...proof.buffer.asUint8List(),
    ]).bytes;
    expect((digest[0] << 16 | digest[1] << 8 | digest[2]) >> 6, 0);
  }, timeout: const Timeout(Duration(seconds: 20)));

  test('already cancelled allocation stops its worker promptly', () async {
    final cancelled = Completer<void>()..complete();
    await expectLater(
      OnlineCardWork.solve(
        _challenge(difficulty: 21),
        cancelled: cancelled.future,
      ).timeout(const Duration(seconds: 3)),
      throwsStateError,
    );
  }, timeout: const Timeout(Duration(seconds: 5)));

  test('CPU budget terminates allocation work', () async {
    await expectLater(
      OnlineCardWork.solve(
        _challenge(difficulty: 21),
        cancelled: Completer<void>().future,
        budget: Duration.zero,
      ),
      throwsA(isA<TimeoutException>()),
    );
  }, timeout: const Timeout(Duration(seconds: 5)));

  test('unbounded difficulty and inconsistent expiry are rejected', () async {
    for (final challenge in [
      _challenge(difficulty: 22),
      {..._challenge(), 'expires': 1},
    ]) {
      await expectLater(
        OnlineCardWork.solve(challenge, cancelled: Completer<void>().future),
        throwsFormatException,
      );
    }
  });
}
