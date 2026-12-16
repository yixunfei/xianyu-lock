import 'package:flutter_test/flutter_test.dart';

import 'package:cipher_vault_toolbox/src/core/io/document_source_failure.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_ios_attachment_source.dart';

void main() {
  test('Apple attachment source parser binds id and bounded length', () {
    final selected =
        SecureCommunicationIosAttachmentSourcePicker.parseSelectedResponse(
          <Object?, Object?>{
            'id': 'apple-source-1',
            'status': 'selected',
            'path': '/private/var/tmp/cvt-source',
            'length': 2048,
          },
          id: 'apple-source-1',
          maxBytes: 4096,
        );

    expect(selected?.path, '/private/var/tmp/cvt-source');
    expect(selected?.length, 2048);
  });

  test('Apple attachment source parser rejects an unbound response', () {
    expect(
      () => SecureCommunicationIosAttachmentSourcePicker.parseSelectedResponse(
        <Object?, Object?>{
          'id': 'other-source',
          'status': 'selected',
          'path': '/private/var/tmp/cvt-source',
          'length': 1,
        },
        id: 'apple-source-1',
        maxBytes: 4096,
      ),
      throwsFormatException,
    );
  });

  test('Apple attachment source parser preserves cancellation and failures', () {
    final result =
        SecureCommunicationIosAttachmentSourcePicker.parseSelectedResponse(
          <Object?, Object?>{
            'id': 'apple-source-1',
            'status': 'cancelled',
            'path': null,
            'length': null,
          },
          id: 'apple-source-1',
          maxBytes: 4096,
        );

    expect(result, isNull);
    for (final (status, failure) in [
      ('busy', DocumentSourceFailure.pickerBusy),
      ('unavailable', DocumentSourceFailure.pickerUnavailable),
      ('invalid', DocumentSourceFailure.invalidSelection),
      ('empty', DocumentSourceFailure.empty),
      ('tooLarge', DocumentSourceFailure.tooLarge),
    ]) {
      expect(
        () =>
            SecureCommunicationIosAttachmentSourcePicker.parseSelectedResponse(
              {'id': 'apple-source-1', 'status': status},
              id: 'apple-source-1',
              maxBytes: 4096,
            ),
        throwsA(same(failure)),
      );
    }
  });
}
