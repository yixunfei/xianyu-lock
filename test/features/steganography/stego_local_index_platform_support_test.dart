import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/local_index/stego_local_index_base.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('local steganography index supports the four approved platforms', () {
    expect(
      stegoIndexPlatformFlagsAreSupported(
        isAndroid: true,
        isIOS: false,
        isMacOS: false,
        isWindows: false,
      ),
      isTrue,
    );
    expect(
      stegoIndexPlatformFlagsAreSupported(
        isAndroid: false,
        isIOS: true,
        isMacOS: false,
        isWindows: false,
      ),
      isTrue,
    );
    expect(
      stegoIndexPlatformFlagsAreSupported(
        isAndroid: false,
        isIOS: false,
        isMacOS: true,
        isWindows: false,
      ),
      isTrue,
    );
    expect(
      stegoIndexPlatformFlagsAreSupported(
        isAndroid: false,
        isIOS: false,
        isMacOS: false,
        isWindows: true,
      ),
      isTrue,
    );
  });

  test('local steganography index rejects unsupported platform flags', () {
    expect(
      stegoIndexPlatformFlagsAreSupported(
        isAndroid: false,
        isIOS: false,
        isMacOS: false,
        isWindows: false,
      ),
      isFalse,
    );
  });
}
