import 'dart:async';

import 'package:cipher_vault_toolbox/src/core/io/document_source_failure.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/attachment_source_cleanup.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/secure_communication_limits.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_android_attachment_source.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_ios_attachment_source.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_attachment_panel.dart';
import 'package:flutter/material.dart';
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
  _registerReaderLifetime(messenger, id);
  _registerRelease(messenger, id);
  _registerCleanupWarning(messenger, id);
}

void _registerReaderLifetime(TestDefaultBinaryMessenger messenger, String id) {
  for (final confirmed in [true, false]) {
    _registerPendingSend(messenger, id, confirmed);
  }

  test(
    'local originals are borrowed once and failed readers release their copy',
    () async {
      final original = AttachmentSourceLease('/original');
      await original.read((path) async => expect(path, '/original'));
      await expectLater(original.read((_) async {}), throwsStateError);
      var releases = 0;
      final temp = AttachmentSourceLease(
        '/copy',
        release: () async => ++releases == 1,
      );
      await expectLater(
        temp.read((_) async => throw StateError('cancel')),
        throwsStateError,
      );
      expect(releases, 1);
      expect(await temp.close(), isTrue);
    },
  );
}

void _registerPendingSend(
  TestDefaultBinaryMessenger messenger,
  String id,
  bool confirmed,
) {
  test(
    'source is revoked before a pending manifest send, confirmed=$confirmed',
    () async {
      var attempts = 0;
      var reads = 0;
      var sends = 0;
      messenger.setMockMethodCallHandler(
        SecureCommunicationAndroidAttachmentSourcePicker.channel,
        (call) async {
          expect(call.arguments, {'id': id});
          return {
            'id': id,
            'status': ++attempts > 3 && confirmed
                ? 'released'
                : 'cleanup_pending',
          };
        },
      );
      final source = SecureCommunicationAndroidAttachmentSource.forTesting(
        id: id,
        path: '/temporary',
        length: 3,
      );
      final lease = AttachmentSourceLease(source.path, release: source.release);
      final sending = Completer<void>();
      final sent = Completer<void>();
      Future<void> prepareAndSend() async {
        await lease.read((path) async {
          expect(path, source.path);
          reads++;
        });
        sends++;
        sending.complete();
        await sent.future;
      }

      final operation = prepareAndSend();
      await sending.future;
      expect(() => source.path, throwsStateError);
      expect(await lease.close(), confirmed);
      expect(await lease.close(), confirmed);
      expect(attempts, confirmed ? 4 : 6);
      sent.complete();
      await operation;
      expect([reads, sends], [1, 1]);
    },
  );
}

void _registerCleanupWarning(TestDefaultBinaryMessenger messenger, String id) {
  for (final (confirmed, interrupted) in [
    (true, false),
    (false, false),
    (false, true),
  ]) {
    testWidgets('cleanup notice is independent of the operation error, '
        'confirmed=$confirmed, interrupted=$interrupted', (tester) async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      addTearDown(coordinator.dispose);
      var attempts = 0;
      var sends = 0;
      messenger.setMockMethodCallHandler(
        SecureCommunicationAndroidAttachmentSourcePicker.channel,
        (call) async => {
          'id': id,
          'status': ++attempts > 3 && confirmed
              ? 'released'
              : 'cleanup_pending',
        },
      );
      final source = SecureCommunicationAndroidAttachmentSource.forTesting(
        id: id,
        path: '/private/source',
        length: 7,
      );
      var picked = false;
      var active = true;
      var generation = 0;
      int? operation;
      Widget page(String session) => MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: SecureCommunicationAttachmentPanel(
              storageRoot: '/unused',
              sessionKey: session,
              coordinator: coordinator,
              enabled: active,
              isCurrent: () =>
                  active && (operation == null || operation == generation),
              runExclusive: (action) async {
                operation = generation;
                try {
                  await action();
                } on CommunicationOperationIssue {
                  // Like the owning session, consume the operation failure.
                } finally {
                  operation = null;
                }
              },
              pickSource: (_) async {
                picked = true;
                return AttachmentSourceLease(
                  source.path,
                  release: source.release,
                );
              },
              revalidate: () async {
                if (picked) {
                  throw CommunicationOperationIssue.transportUnavailable;
                }
              },
              sendManifest: (_) async => sends++,
            ),
          ),
        ),
      );

      await tester.pumpWidget(page('first'));
      await tester.tap(find.text('Choose attachment and send manifest'));
      await tester.pump();
      expect(attempts, 1);
      if (interrupted) {
        active = false;
        generation++;
        await tester.pumpWidget(page('first'));
        await tester.pump(const Duration(milliseconds: 120));
        active = true;
        await tester.pumpWidget(page('first'));
      }
      await tester.pumpAndSettle();
      expect(operation, isNull);
      expect(attempts, confirmed ? 4 : 6);
      expect(() => source.path, throwsStateError);
      expect(sends, 0);
      final warning = find.textContaining('temporary unencrypted copy');
      expect(warning, confirmed ? findsNothing : findsOneWidget);
      expect(
        find.textContaining('No secure transport is available'),
        interrupted ? findsNothing : findsOneWidget,
      );
      expect(find.textContaining('/private/source'), findsNothing);
      await tester.pumpWidget(page('other'));
      expect(warning, findsNothing);
    });
  }
}

void _registerRelease(TestDefaultBinaryMessenger messenger, String id) {
  test('failed cleanup retries with access already revoked', () async {
    var attempts = 0;
    messenger.setMockMethodCallHandler(
      SecureCommunicationAndroidAttachmentSourcePicker.channel,
      (call) async => {
        'id': id,
        'status': ++attempts == 1 ? 'cleanup_pending' : 'released',
      },
    );
    final source = SecureCommunicationAndroidAttachmentSource.forTesting(
      id: id,
      path: '/temporary',
      length: 3,
    );
    final cleanup = source.release();
    expect(() => source.path, throwsStateError);
    expect(await cleanup, isTrue);
    expect(await source.release(), isTrue);
    expect(attempts, 2);
  });

  test(
    'unconfirmed release remains retryable after the retry budget',
    () async {
      var attempts = 0;
      messenger.setMockMethodCallHandler(
        SecureCommunicationAndroidAttachmentSourcePicker.channel,
        (call) async => {
          'id': id,
          'status': ++attempts <= 3 ? 'cleanup_pending' : 'released',
        },
      );
      final source = SecureCommunicationAndroidAttachmentSource.forTesting(
        id: id,
        path: '/temporary',
        length: 3,
      );
      expect(await source.release(), isFalse);
      expect(() => source.path, throwsStateError);
      expect(await source.release(), isTrue);
      expect(attempts, 4);
    },
  );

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
