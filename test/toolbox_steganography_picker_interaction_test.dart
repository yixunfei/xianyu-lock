@Tags(<String>['slow'])
library;

import 'toolbox_steganography_picker_interaction/dependencies.dart';
import 'toolbox_steganography_picker_interaction/media_text_picker_tests.dart';
import 'toolbox_steganography_picker_interaction/file_selection_tests.dart';
import 'toolbox_steganography_picker_interaction/race_keyfile_tests.dart';

void main() {
  setUp(() {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'cipher_vault.ui.key_file_s.83f8e7cf6c':
            'KEY_FILES:{count}:{names}{suffix}',
        'toolbox.crypto.stego.delete_source_failed': 'SOURCE_DELETE_FAILED',
        'toolbox.crypto.stego.delete_source_indeterminate':
            'SOURCE_DELETE_INDETERMINATE',
      },
    });
  });
  tearDown(AppI18nCatalog.resetForTesting);
  registerSteganographyMediaTextPickerTests();
  registerSteganographyFileSelectionTests();
  registerSteganographyRaceKeyfileTests();
}
