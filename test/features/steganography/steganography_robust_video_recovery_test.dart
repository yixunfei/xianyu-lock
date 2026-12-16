import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_robust_video_recovery.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('stale recovery handles fail before invoking the verifier', () {
    var invoked = false;

    expect(
      () => CryptoNativeRobustVideoRecovery.consume<int>(1, (_) {
        invoked = true;
        return 0;
      }),
      throwsA(
        isA<CryptoNativeException>().having((error) => error.code, 'code', 9),
      ),
    );
    expect(invoked, isFalse);
  });
}
