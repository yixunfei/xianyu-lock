import 'dart:async';
import 'dart:convert';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// Only public challenge bytes enter the worker. Killing it terminates work;
/// a Future timeout alone would leave the CPU operation running.
final class OnlineCardWork {
  static Future<String> solve(
    Map<String, dynamic> value, {
    required Future<void> cancelled,
    Duration budget = const Duration(seconds: 30),
  }) async {
    final challenge = value['challenge'];
    final difficulty = value['difficulty'];
    final expires = value['expires'];
    if (challenge is! String ||
        !RegExp(r'^[A-Za-z0-9_-]{76}$').hasMatch(challenge) ||
        difficulty is! int ||
        difficulty < 18 ||
        difficulty > 21 ||
        expires is! int) {
      throw const FormatException('Invalid anonymous allocation challenge.');
    }
    final raw = base64Url.decode(challenge);
    final expiry = ByteData.sublistView(raw).getUint64(0, Endian.big);
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    if (raw.length != 57 ||
        raw[8] != difficulty ||
        expiry != expires ||
        now >= expires ||
        expires > now + 120) {
      throw const FormatException('Expired anonymous allocation challenge.');
    }
    final port = ReceivePort();
    Isolate? worker;
    try {
      worker = await Isolate.spawn(_solve, [port.sendPort, raw, difficulty]);
      return await Future.any<String>([
        port.first.then((value) => value as String),
        cancelled.then((_) => throw StateError('Allocation cancelled.')),
      ]).timeout(budget);
    } finally {
      worker?.kill(priority: Isolate.immediate);
      port.close();
    }
  }

  static void _solve(List<Object> arguments) {
    final port = arguments[0] as SendPort;
    final challenge = arguments[1] as Uint8List;
    final difficulty = arguments[2] as int;
    final domain = utf8.encode('cvt-online-work-v1\u0000');
    final input = Uint8List(domain.length + challenge.length + 8)
      ..setRange(0, domain.length, domain)
      ..setRange(domain.length, domain.length + challenge.length, challenge);
    final bytes = ByteData.sublistView(input);
    for (var nonce = 0; nonce < 0x7fffffffffffffff; nonce++) {
      bytes.setUint64(input.length - 8, nonce, Endian.big);
      final digest = sha256.convert(input).bytes;
      final first = (digest[0] << 16) | (digest[1] << 8) | digest[2];
      if (first >> (24 - difficulty) == 0) {
        port.send(nonce.toRadixString(16).padLeft(16, '0'));
        return;
      }
    }
  }
}
