@Tags(<String>['slow'])
library;

import 'toolbox_steganography_test_dependencies.dart';
import 'toolbox_steganography_service/permutation_preparation_tests.dart';
import 'toolbox_steganography_service/staged_image_tests.dart';
import 'toolbox_steganography_service/image_integrity_tests.dart';
import 'toolbox_steganography_service/media_carrier_tests.dart';
import 'toolbox_steganography_service/layered_strip_tests.dart';
import 'toolbox_steganography_service/file_resource_tests.dart';

void main() {
  setUpAll(() {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  });

  group('ToolboxSteganographyService', () {
    final service = ToolboxSteganographyService();
    registerSteganographyPermutationPreparationTests(service);
    registerSteganographyStagedImageTests(service);
    registerSteganographyImageIntegrityTests(service);
    registerSteganographyMediaCarrierTests(service);
    registerSteganographyLayeredStripTests(service);
    registerSteganographyFileResourceTests(service);
  });
}
