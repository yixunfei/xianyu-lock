@Tags(<String>['slow'])
library;

import 'toolbox_steganography_test_dependencies.dart';
import 'toolbox_steganography_hardening/credential_image_format_tests.dart';
import 'toolbox_steganography_hardening/image_metadata_tests.dart';
import 'toolbox_steganography_hardening/wav_tests.dart';
import 'toolbox_steganography_hardening/iso_media_tests.dart';
import 'toolbox_steganography_hardening/malformed_resource_tests.dart';

void main() {
  setUpAll(() {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  });

  group('ToolboxSteganographyService hardening', () {
    registerSteganographyCredentialImageFormatTests();
    registerSteganographyImageMetadataTests();
    registerSteganographyWavHardeningTests();
    registerSteganographyIsoMediaHardeningTests();
    registerSteganographyMalformedResourceTests();
  });
}
