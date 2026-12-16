import 'dart:async';
import 'dart:convert';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/android_hardware_auth.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('test/hardware_auth');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  late CryptoNativeAsymmetricKey key;
  late Uint8List publicKey;
  late AndroidHardwareAuth gate;
  setUp(() {
    key = CryptoNative.generateAsymmetricKey(
      algorithm: CryptoNativeAsymmetricAlgorithm.p256,
    );
    publicKey = base64Decode(
      const LineSplitter()
          .convert(ascii.decode(key.exportPublicKeyPem()))
          .where((line) => !line.startsWith('-----'))
          .join(),
    );
    gate = AndroidHardwareAuth('secure-input', channel: channel);
  });
  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    key.dispose();
  });

  void respond(Future<Object?> Function(String id, Uint8List nonce) sign) {
    messenger.setMockMethodCallHandler(channel, (call) async {
      final request = call.arguments as Map;
      final id = request['id'] as String;
      return switch (call.method) {
        'prepare' => {'id': id, 'publicKey': publicKey},
        'prove' => await sign(id, request['nonce'] as Uint8List),
        'cancel' => null,
        _ => throw MissingPluginException(),
      };
    });
  }

  Uint8List proof(
    String id,
    Uint8List nonce, [
    String purpose = 'secure-input',
  ]) => key.sign(
    Uint8List.fromList([
      ...ascii.encode('CVT/presence/v1/$purpose/$id/'),
      ...nonce,
    ]),
  );

  test(
    'verifies native P-256 only for the current attempt, purpose and challenge',
    () async {
      Uint8List? replay;
      respond(
        (id, nonce) async => {
          'id': id,
          'signature': replay ??= proof(id, nonce),
        },
      );
      expect(await gate.authenticate('verify'), isTrue);
      expect(await gate.authenticate('verify'), isFalse);
      respond(
        (id, nonce) async => {
          'id': id,
          'signature': proof(id, nonce, 'asymmetric'),
        },
      );
      expect(await gate.authenticate('verify'), isFalse);
      respond(
        (id, nonce) async => {'id': 'old', 'signature': proof(id, nonce)},
      );
      expect(await gate.authenticate('verify'), isFalse);
      respond((id, nonce) async => true);
      expect(await gate.authenticate('verify'), isFalse);
    },
  );

  test(
    'cancellation drops late valid signatures and parallel requests',
    () async {
      final ready = Completer<void>();
      final release = Completer<void>();
      respond((id, nonce) async {
        ready.complete();
        await release.future;
        return {'id': id, 'signature': proof(id, nonce)};
      });
      final pending = gate.authenticate('verify');
      await ready.future.timeout(const Duration(seconds: 5));
      expect(await gate.authenticate('verify'), isFalse);
      expect(await gate.cancel(), isTrue);
      release.complete();
      expect(await pending, isFalse);
    },
  );
}
