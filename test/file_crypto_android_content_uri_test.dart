import 'dart:async';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/file_crypto/infrastructure/file_crypto_temp_files.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_android_content_uri.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_android_document_picker.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_source_io.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _channel = MethodChannel(fileCryptoAndroidContentUriChannelName);
late TestDefaultBinaryMessenger _messenger;
late Directory _temporaryDirectory;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  _messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  setUp(() async {
    _temporaryDirectory = await Directory.systemTemp.createTemp(
      'cvt-file-crypto-content-uri-',
    );
    await configureFileCryptoTempSessionForTesting(
      temporaryDirectoryProvider: () async => _temporaryDirectory,
    );
  });

  tearDown(() async {
    _messenger.setMockMethodCallHandler(_channel, null);
    await configureFileCryptoTempSessionForTesting();
    if (await _temporaryDirectory.exists()) {
      await _temporaryDirectory.delete(recursive: true);
    }
  });

  test(
    'early native cancellation releases the materialization deadline',
    () async {
      final timers = <Timer>[];
      _messenger.setMockMethodCallHandler(
        _channel,
        (call) async => _response(
          requestId: (call.arguments as Map)['requestId'] as int,
          status: 'cancelled',
        ),
      );
      await runZoned(
        () async {
          await expectLater(
            FileCryptoAndroidContentUriMaterializer(channel: _channel)
                .materialize(
                  uri: 'content://cloud.provider/document/42',
                  declaredBytes: 3,
                  maximumBytes: 1024,
                  isCancelled: () => false,
                  whenCancelled: Completer<void>().future,
                ),
            throwsA(isA<ToolboxSecurityWorkCancelledException>()),
          );
        },
        zoneSpecification: ZoneSpecification(
          createTimer: (self, parent, zone, duration, callback) {
            final timer = parent.createTimer(zone, duration, callback);
            if (duration == const Duration(minutes: 2)) timers.add(timer);
            return timer;
          },
        ),
      );
      expect(timers.where((timer) => timer.isActive), isEmpty);
    },
  );
  _registerContentUriMaterializationTest();
  _registerContentUriCancellationTest();
  _registerContentUriDeadlineTests();
  _registerAndroidDocumentPickerTests();
}

void _registerContentUriMaterializationTest() {
  test('adopts and later deletes a bounded native content URI copy', () async {
    const sourceBytes = <int>[1, 2, 3, 4, 5];
    Map<Object?, Object?>? materializeArguments;
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      expect(call.method, 'materialize');
      materializeArguments = Map<Object?, Object?>.from(call.arguments as Map);
      final targetPath = materializeArguments!['targetPath']! as String;
      await File(targetPath).writeAsBytes(sourceBytes, flush: true);
      return _response(
        requestId: materializeArguments!['requestId']! as int,
        status: 'selected',
        path: targetPath,
        length: sourceBytes.length,
      );
    });

    final source =
        await FileCryptoAndroidContentUriMaterializer(channel: _channel)
            .materialize(
              uri: 'content://cloud.provider/document/42',
              declaredBytes: sourceBytes.length,
              maximumBytes: 1024,
              isCancelled: () => false,
              whenCancelled: Completer<void>().future,
            );

    expect(await File(source.path).readAsBytes(), sourceBytes);
    expect(materializeArguments!['expectedBytes'], sourceBytes.length);
    expect(materializeArguments!['maxBytes'], 1024);
    await source.dispose();
    expect(await File(source.path).exists(), isFalse);
  });
}

void _registerContentUriCancellationTest() {
  test(
    'cancellation reaches the native request and leaves no target',
    () async {
      final cancellation = Completer<void>();
      final materializeStarted = Completer<void>();
      final materializeReply = Completer<Map<String, Object?>>();
      var cancelCalls = 0;
      _messenger.setMockMethodCallHandler(_channel, (call) async {
        final arguments = Map<Object?, Object?>.from(call.arguments as Map);
        final requestId = arguments['requestId']! as int;
        if (call.method == 'materialize') {
          materializeStarted.complete();
          return materializeReply.future;
        }
        expect(call.method, 'cancel');
        cancelCalls += 1;
        final response = _response(requestId: requestId, status: 'cancelled');
        if (!materializeReply.isCompleted) {
          materializeReply.complete(response);
        }
        return response;
      });
      var cancelled = false;
      final materialize =
          FileCryptoAndroidContentUriMaterializer(channel: _channel)
              .materialize(
                uri: 'content://cloud.provider/document/slow',
                declaredBytes: 32,
                maximumBytes: 1024,
                isCancelled: () => cancelled,
                whenCancelled: cancellation.future,
              );
      await materializeStarted.future.timeout(const Duration(seconds: 2));

      cancelled = true;
      cancellation.complete();

      await expectLater(
        materialize.timeout(const Duration(seconds: 2)),
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      expect(cancelCalls, 1);
    },
  );
}

void _registerContentUriDeadlineTests() {
  test('transfer deadlines scale with size and remain hard bounded', () {
    expect(
      fileCryptoContentUriTimeoutForBytes(1024),
      const Duration(minutes: 2),
    );
    expect(
      fileCryptoContentUriTimeoutForBytes(1024 * 1024 * 1024),
      const Duration(minutes: 45),
    );
    expect(
      fileCryptoProviderStreamTimeoutForBytes(1024),
      const Duration(seconds: 90),
    );
    expect(
      fileCryptoProviderStreamTimeoutForBytes(1024 * 1024 * 1024),
      const Duration(minutes: 10),
    );
  });
}

void _registerAndroidDocumentPickerTests() {
  test(
    'native Android picker returns the original URI without a cache path',
    () async {
      Map<Object?, Object?>? arguments;
      _messenger.setMockMethodCallHandler(_channel, (call) async {
        expect(call.method, 'pick');
        arguments = Map<Object?, Object?>.from(call.arguments as Map);
        return _pickerResponse(
          requestId: arguments!['requestId']! as int,
          status: 'selected',
          uri: 'content://cloud.provider/document/42',
          name: 'archive.vsc',
          length: 4096,
        );
      });

      final picked = await FileCryptoAndroidDocumentPicker(channel: _channel)
          .pick(
            allowedExtensions: const <String>['vsc'],
            isCancelled: () => false,
            whenCancelled: Completer<void>().future,
          );

      expect(picked?.uri, 'content://cloud.provider/document/42');
      expect(picked?.name, 'archive.vsc');
      expect(picked?.declaredBytes, 4096);
      expect(arguments!['allowedExtensions'], const <String>['vsc']);
    },
  );

  test('picker cancellation reaches the native activity request', () async {
    final cancellation = Completer<void>();
    final pickStarted = Completer<void>();
    final pickReply = Completer<Map<String, Object?>>();
    var cancelCalls = 0;
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      final arguments = Map<Object?, Object?>.from(call.arguments as Map);
      final requestId = arguments['requestId']! as int;
      if (call.method == 'pick') {
        pickStarted.complete();
        return pickReply.future;
      }
      expect(call.method, 'cancel');
      cancelCalls += 1;
      final response = _pickerResponse(
        requestId: requestId,
        status: 'cancelled',
      );
      if (!pickReply.isCompleted) pickReply.complete(response);
      return response;
    });
    var cancelled = false;
    final pick = FileCryptoAndroidDocumentPicker(channel: _channel).pick(
      allowedExtensions: null,
      isCancelled: () => cancelled,
      whenCancelled: cancellation.future,
    );
    await pickStarted.future.timeout(const Duration(seconds: 2));

    cancelled = true;
    cancellation.complete();

    await expectLater(
      pick.timeout(const Duration(seconds: 2)),
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    expect(cancelCalls, 1);
  });
}

Map<String, Object?> _response({
  required int requestId,
  required String status,
  String? path,
  int? length,
}) => <String, Object?>{
  'protocolVersion': 1,
  'requestId': requestId,
  'status': status,
  'path': path,
  'length': length,
};

Map<String, Object?> _pickerResponse({
  required int requestId,
  required String status,
  String? uri,
  String? name,
  int? length,
}) => <String, Object?>{
  'protocolVersion': 1,
  'requestId': requestId,
  'status': status,
  'uri': uri,
  'name': name,
  'length': length,
};
