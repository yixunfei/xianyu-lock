import 'package:cipher_vault_toolbox/src/core/io/document_source_failure.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/secure_communication_limits.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_android_attachment_source.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_ios_attachment_source.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const id = 'source-operation-1';
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(
    () => messenger.setMockMethodCallHandler(
      SecureCommunicationAndroidAttachmentSourcePicker.channel,
      null,
    ),
  );

  _registerSourceParsing();
  _registerSourceFailureParsing();
  _registerInvalidSourceParsing();
  _registerIosSourceParsing();

  test('native source release is idempotent', () async {
    var releases = 0;
    messenger.setMockMethodCallHandler(
      SecureCommunicationAndroidAttachmentSourcePicker.channel,
      (call) async {
        if (call.method == 'release') releases += 1;
        final args = call.arguments as Map;
        return {'id': args['id'], 'status': 'released'};
      },
    );
    final source = SecureCommunicationAndroidAttachmentSource.forTesting(
      id: id,
      path: '/private/source',
      length: 7,
    );
    await source.release();
    await source.release();
    expect(releases, 1);
  });
}

void _registerSourceParsing() {
  const id = 'source-operation-1';
  test('parses only a selected bounded native source response', () {
    final selected =
        SecureCommunicationAndroidAttachmentSourcePicker.parseSelectedResponse(
          {
            'id': id,
            'status': 'selected',
            'path': r'C:\private\source',
            'length': 42,
          },
          id: id,
          maxBytes: 100,
        );

    expect(selected?.path, r'C:\private\source');
    expect(selected?.length, 42);
  });
}

void _registerSourceFailureParsing() {
  const id = 'source-operation-1';
  test('distinguishes cancellation from native source failures', () {
    expect(
      SecureCommunicationAndroidAttachmentSourcePicker.parseSelectedResponse(
        {'id': id, 'status': 'cancelled'},
        id: id,
        maxBytes: 100,
      ),
      isNull,
    );
    for (final (status, failure) in [
      ('permissionDenied', DocumentSourceFailure.documentAccessDenied),
      ('unavailable', DocumentSourceFailure.pickerUnavailable),
      ('busy', DocumentSourceFailure.pickerBusy),
      ('readFailed', DocumentSourceFailure.readFailed),
      ('cacheUnavailable', DocumentSourceFailure.cacheUnavailable),
      ('invalid', DocumentSourceFailure.invalidSelection),
      ('empty', DocumentSourceFailure.empty),
      ('tooLarge', DocumentSourceFailure.tooLarge),
    ]) {
      expect(
        () =>
            SecureCommunicationAndroidAttachmentSourcePicker.parseSelectedResponse(
              {'id': id, 'status': status},
              id: id,
              maxBytes: 100,
            ),
        throwsA(same(failure)),
      );
    }
  });
}

void _registerInvalidSourceParsing() {
  const id = 'source-operation-1';
  test('rejects unbound, missing, oversized, and unsafe source responses', () {
    expect(
      () =>
          SecureCommunicationAndroidAttachmentSourcePicker.parseSelectedResponse(
            {
              'id': 'other',
              'status': 'selected',
              'path': '/private/source',
              'length': 1,
            },
            id: id,
            maxBytes: 100,
          ),
      throwsFormatException,
    );
    for (final response in [
      {'id': id, 'status': 'selected', 'path': '', 'length': 1},
      {'id': id, 'status': 'selected', 'path': '/private/source'},
      {'id': id, 'status': 'selected', 'path': '/private/source', 'length': 0},
      {
        'id': id,
        'status': 'selected',
        'path': '/private/source',
        'length': 101,
      },
    ]) {
      expect(
        () =>
            SecureCommunicationAndroidAttachmentSourcePicker.parseSelectedResponse(
              response,
              id: id,
              maxBytes: 100,
            ),
        throwsFormatException,
      );
    }
    expect(
      () =>
          SecureCommunicationAndroidAttachmentSourcePicker.parseSelectedResponse(
            {
              'id': id,
              'status': 'selected',
              'path': '/private/source',
              'length': 1,
            },
            id: id,
            maxBytes: SecureCommunicationLimits.maxAttachmentBytes + 1,
          ),
      throwsFormatException,
    );
  });
}

void _registerIosSourceParsing() {
  const id = 'source-operation-1';
  test('iOS source parser uses the same bounded response contract', () {
    final selected =
        SecureCommunicationIosAttachmentSourcePicker.parseSelectedResponse(
          {
            'id': id,
            'status': 'selected',
            'path': '/private/caches/source',
            'length': 7,
          },
          id: id,
          maxBytes: 10,
        );
    expect(selected, (path: '/private/caches/source', length: 7));
    expect(
      () => SecureCommunicationIosAttachmentSourcePicker.parseSelectedResponse(
        {'id': 'wrong', 'status': 'selected'},
        id: id,
        maxBytes: 10,
      ),
      throwsFormatException,
    );
  });
}
