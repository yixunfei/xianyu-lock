import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_media_picker_policy.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Android steganography images use SAF with a bounded format filter', () {
    final policy = resolveSteganographyImagePickerPolicy(
      isAndroid: true,
      isWeb: false,
    );

    expect(policy.type, FileType.custom);
    expect(
      policy.allowedExtensions,
      orderedEquals(<String>['png', 'jpg', 'jpeg', 'webp', 'gif']),
    );
  });

  test('non-Android steganography images retain the native image picker', () {
    for (final platform in <({bool isAndroid, bool isWeb})>[
      (isAndroid: false, isWeb: false),
      (isAndroid: false, isWeb: true),
      (isAndroid: true, isWeb: true),
    ]) {
      final policy = resolveSteganographyImagePickerPolicy(
        isAndroid: platform.isAndroid,
        isWeb: platform.isWeb,
      );

      expect(policy.type, FileType.image);
      expect(policy.allowedExtensions, isNull);
    }
  });
}
