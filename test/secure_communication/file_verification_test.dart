import 'file_send_record_store.dart';

import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_provider_file_save.dart';

import 'channel_session_support.dart';
import 'provider_file_send_support.dart';
import 'send_record_support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  _saveReadback();
  _historyReadback();
  _staleHistory();
}

void _saveReadback() {
  for (final outcome in ['exact', 'truncated', 'changed', 'unreadable']) {
    test(
      'provider $outcome destination is checked by real file readback',
      () async {
        final directory = await Directory.systemTemp.createTemp(
          'cvt-file-readback-',
        );
        addTearDown(() => directory.delete(recursive: true));
        final file = File('${directory.path}/message.cvtcomm');
        final coordinator = ToolboxPickerInteractionCoordinator();
        addTearDown(coordinator.dispose);
        final operation = SecureCommunicationProviderFileSave.withPicker(
          coordinator: coordinator,
          kind: 'message',
          title: 'Save',
          platformWritesBytes: true,
          picker:
              ({
                required dialogTitle,
                required fileName,
                required extension,
                required bytes,
              }) async {
                final saved = Uint8List.fromList(bytes!);
                if (outcome == 'changed') saved[0] ^= 1;
                if (outcome != 'unreadable') {
                  await file.writeAsBytes(
                    outcome == 'truncated' ? saved.sublist(1) : saved,
                    flush: true,
                  );
                }
                return file.path;
              },
        );
        final store = ProviderRecordStore();
        final session = channelSession(sendRecordStore: store);
        addTearDown(session.dispose);
        final saved = session.saveProviderFile(
          artifact: channelArtifact(),
          operation: operation,
        );
        if (outcome == 'exact') {
          expect((await saved).outcome, ToolboxPickerSaveOutcome.committed);
        } else {
          await expectLater(saved, throwsA(isA<Exception>()));
        }
        expect(
          (await store.list()).single.status,
          outcome == 'exact'
              ? SecureCommunicationSendRecordStatus.accepted
              : SecureCommunicationSendRecordStatus.indeterminate,
        );
      },
    );
  }
}

void _historyReadback() {
  for (final matches in [true, false]) {
    test(
      'reopened uncertain file record ${matches ? 'matches' : 'differs'} without settling or resending',
      () async {
        final directory = await Directory.systemTemp.createTemp(
          'cvt-file-reopen-',
        );
        addTearDown(() => directory.delete(recursive: true));
        final path = '${directory.path}/sends.json';
        final store = FileSecureCommunicationSendRecordStore(path);
        final pending = recordFixture(selection: channelFileSelection);
        await store.write(pending);
        final bound = pending.bindTransport('file-operation');
        await store.write(bound);
        await store.write(
          bound.settle(SecureCommunicationSendRecordStatus.indeterminate),
        );
        final before = await File(path).readAsBytes();
        final original = File('${directory.path}/message.cvtcomm');
        await original.writeAsBytes(pending.capsule, flush: true);
        final reopened = FileSecureCommunicationSendRecordStore(path);
        final session = channelSession(sendRecordStore: reopened);
        addTearDown(session.dispose);
        final record = (await reopened.list()).single;
        final equal = await session.verifySavedFile(
          record: record,
          pick: () async {
            final bytes = await original.readAsBytes();
            if (!matches) bytes[0] ^= 1;
            return bytes;
          },
        );
        expect(equal, matches);
        expect(session.phase, SecureCommunicationChannelPhase.idle);
        expect(await File(path).readAsBytes(), before);
        expect((await reopened.list()).single.canRetry, isFalse);
      },
    );
  }
}

void _staleHistory() {
  test(
    'changed record during file selection cannot produce a verification result',
    () async {
      final store = ProviderRecordStore();
      final pending = recordFixture(selection: channelFileSelection);
      await store.write(pending);
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      await expectLater(
        session.verifySavedFile(
          record: pending,
          pick: () async {
            await store.write(
              pending.settle(SecureCommunicationSendRecordStatus.failed),
            );
            return pending.capsule;
          },
        ),
        throwsStateError,
      );
      expect(
        (await store.list()).single.status,
        SecureCommunicationSendRecordStatus.failed,
      );
    },
  );

  test('cancelled file verification preserves the pending record', () async {
    final store = ProviderRecordStore();
    final pending = recordFixture(selection: channelFileSelection);
    await store.write(pending);
    final session = channelSession(sendRecordStore: store);
    addTearDown(session.dispose);
    await expectLater(
      session.verifySavedFile(record: pending, pick: () async => null),
      throwsA(isA<Exception>()),
    );
    expect((await store.list()).single, same(pending));
  });
}
