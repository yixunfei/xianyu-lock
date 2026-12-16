import 'dart:async';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/file_crypto/infrastructure/file_crypto_temp_files.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_android_content_uri.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_android_document_picker.dart';
import 'package:cipher_vault_toolbox/src/core/io/document_source_failure.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _channel = MethodChannel(fileCryptoAndroidContentUriChannelName);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  late Directory temporaryDirectory;

  setUp(() async {
    temporaryDirectory = await Directory.systemTemp.createTemp(
      'cvt-source-failure-',
    );
    await configureFileCryptoTempSessionForTesting(
      temporaryDirectoryProvider: () async => temporaryDirectory,
    );
  });

  tearDown(() async {
    messenger.setMockMethodCallHandler(_channel, null);
    await configureFileCryptoTempSessionForTesting();
    if (await temporaryDirectory.exists()) {
      await temporaryDirectory.delete(recursive: true);
    }
  });

  test(
    'Android picker preserves permission, picker, and file-type failures',
    () async {
      for (final (status, failure) in <(String, DocumentSourceFailure)>[
        ('permissionDenied', DocumentSourceFailure.documentAccessDenied),
        ('unavailable', DocumentSourceFailure.pickerUnavailable),
        ('busy', DocumentSourceFailure.pickerBusy),
        ('wrongType', DocumentSourceFailure.wrongType),
        ('readFailed', DocumentSourceFailure.readFailed),
        ('invalid', DocumentSourceFailure.invalidSelection),
      ]) {
        messenger.setMockMethodCallHandler(_channel, (call) async {
          final arguments = call.arguments as Map<Object?, Object?>;
          return _pickerResponse(arguments['requestId']! as int, status);
        });

        await expectLater(
          FileCryptoAndroidDocumentPicker(channel: _channel).pick(
            allowedExtensions: const ['vsc'],
            isCancelled: () => false,
            whenCancelled: Completer<void>().future,
          ),
          throwsA(same(failure)),
        );
      }
    },
  );

  test('Android materializer preserves provider and cache failures', () async {
    for (final (status, failure) in <(String, DocumentSourceFailure)>[
      ('permissionDenied', DocumentSourceFailure.documentAccessDenied),
      ('readFailed', DocumentSourceFailure.readFailed),
      ('cacheUnavailable', DocumentSourceFailure.cacheUnavailable),
      ('empty', DocumentSourceFailure.empty),
      ('tooLarge', DocumentSourceFailure.tooLarge),
      ('changed', DocumentSourceFailure.changed),
    ]) {
      messenger.setMockMethodCallHandler(_channel, (call) async {
        final arguments = call.arguments as Map<Object?, Object?>;
        return _materializeResponse(arguments['requestId']! as int, status);
      });

      await expectLater(
        FileCryptoAndroidContentUriMaterializer(channel: _channel).materialize(
          uri: 'content://cloud.provider/document/42',
          declaredBytes: 4,
          maximumBytes: 1024,
          isCancelled: () => false,
          whenCancelled: Completer<void>().future,
        ),
        throwsA(same(failure)),
      );
    }
  });

  test('Android materializer preserves native cancellation', () async {
    messenger.setMockMethodCallHandler(_channel, (call) async {
      final arguments = call.arguments as Map<Object?, Object?>;
      return _materializeResponse(arguments['requestId']! as int, 'cancelled');
    });
    await expectLater(
      FileCryptoAndroidContentUriMaterializer(channel: _channel).materialize(
        uri: 'content://cloud.provider/document/42',
        declaredBytes: 4,
        maximumBytes: 1024,
        isCancelled: () => false,
        whenCancelled: Completer<void>().future,
      ),
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
  });
}

Map<String, Object?> _pickerResponse(int requestId, String status) => {
  'protocolVersion': 1,
  'requestId': requestId,
  'status': status,
  'uri': null,
  'name': null,
  'length': null,
};

Map<String, Object?> _materializeResponse(int requestId, String status) => {
  'protocolVersion': 1,
  'requestId': requestId,
  'status': status,
  'path': null,
  'length': null,
};
