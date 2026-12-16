import 'dart:convert';
import 'dart:math';

import 'package:flutter/services.dart';

import '../crypto_native/crypto_native.dart';

/// A fresh Android Keystore signing operation proves local user presence.
/// This is not a reusable grant or a credential for opening encrypted data.
final class AndroidHardwareAuth {
  AndroidHardwareAuth(this.purpose, {MethodChannel? channel})
    : _channel =
          channel ??
          const MethodChannel(
            'app.vocabulary.cipher_vault_toolbox/hardware_auth',
          );

  final String purpose;
  final MethodChannel _channel;
  String? _active;

  Future<bool> authenticate(String reason) async {
    if (_active != null) return false;
    final random = Random.secure();
    final id = base64UrlEncode(List.generate(24, (_) => random.nextInt(256)));
    _active = id;
    CryptoNativeAsymmetricKey? key;
    try {
      final prepared = await _channel.invokeMethod<Object?>('prepare', {
        'id': id,
        'purpose': purpose,
      });
      if (_active != id ||
          prepared is! Map ||
          prepared.length != 2 ||
          prepared['id'] != id) {
        return false;
      }
      final publicKey = prepared['publicKey'];
      if (publicKey is! Uint8List || publicKey.length != 91) return false;
      final encoded = base64Encode(publicKey);
      key = CryptoNative.parseAsymmetricKey(
        pem: ascii.encode(
          '-----BEGIN PUBLIC KEY-----\n${encoded.substring(0, 64)}\n${encoded.substring(64)}\n-----END PUBLIC KEY-----\n',
        ),
      );
      if (key.info.isPrivate ||
          key.info.algorithm != CryptoNativeAsymmetricAlgorithm.p256) {
        return false;
      }
      final nonce = Uint8List.fromList(
        List.generate(32, (_) => random.nextInt(256)),
      );
      final proof = await _channel.invokeMethod<Object?>('prove', {
        'id': id,
        'reason': reason,
        'nonce': nonce,
      });
      if (_active != id ||
          proof is! Map ||
          proof.length != 2 ||
          proof['id'] != id) {
        return false;
      }
      final signature = proof['signature'];
      return signature is Uint8List &&
          signature.length <= 72 &&
          key.verify(
            message: Uint8List.fromList([
              ...ascii.encode('CVT/presence/v1/$purpose/$id/'),
              ...nonce,
            ]),
            signature: signature,
          );
    } on Object {
      return false;
    } finally {
      key?.dispose();
      if (_active == id) await cancel();
    }
  }

  Future<bool> cancel() async {
    final id = _active;
    _active = null;
    if (id == null) return false;
    try {
      await _channel.invokeMethod<void>('cancel', {'id': id});
      return true;
    } on Object {
      return false;
    }
  }
}
