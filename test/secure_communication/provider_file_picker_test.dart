import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
// The plugin exposes its platform test seam from this library in version 11.
// ignore: implementation_imports
import 'package:file_picker/src/platform/file_picker_platform_interface.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_artifact_io.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_provider_file_save.dart';

import 'channel_session_support.dart';
import 'provider_file_send_support.dart';
import 'send_origin_support.dart';
import 'send_record_support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  _fallback();
  _mobile();
  _ownedCancellation();
  for (final fallback in [false, true]) {
    _retry(fallback);
  }
}

void _retry(bool fallback) {
  test(
    'file retry via ${fallback ? 'provider fallback' : 'desktop target'} and copy preserve the original bytes',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt-file-retry-',
      );
      addTearDown(() => directory.delete(recursive: true));
      final destination = File('${directory.path}/message.cvtcomm');
      final store = ProviderRecordStore();
      final bytes = Uint8List.fromList(
        utf8.encode(' ${utf8.decode(channelArtifact().encode())}\n'),
      );
      final origin = originFixture(wire: channelArtifact().bytes);
      final pending = recordFixture(
        capsule: OpaqueDeliveryCapsule(bytes),
        origin: origin,
      );
      await store.write(pending);
      final failed = pending.settle(SecureCommunicationSendRecordStatus.failed);
      await store.write(failed);
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final coordinator = ToolboxPickerInteractionCoordinator();
      addTearDown(coordinator.dispose);
      _installPicker(_Picker(() async => null));
      var picks = 0;
      _installPicker(
        _Picker(() async {
          if (++picks == 1 && fallback) throw UnimplementedError();
          return destination.path;
        }),
      );
      final io = SecureCommunicationArtifactIo(
        coordinator: coordinator,
        isCurrent: () => true,
        retryFile: (id, target) => session.resumeSend(
          id,
          selection: channelFileSelection,
          fileTarget: target,
        ),
        retryProvider: (id, operation) => session.resumeProviderFile(
          logicalOperationId: id,
          operation: operation,
        ),
      );
      expect(
        (await io.retry(failed, title: 'Retry')).outcome,
        ToolboxPickerSaveOutcome.committed,
      );
      expect(await destination.readAsBytes(), bytes);
      final accepted = (await store.list()).single;
      expect(accepted.attemptNumber, 2);
      expect(accepted.nativeOrigin!.bytes, origin.bytes);
      expect(accepted.logicalOperationId, pending.logicalOperationId);
      await io.saveExactCopy(bytes, title: 'Copy', kind: 'message');
      expect(await destination.readAsBytes(), bytes);
      expect((await store.list()).single.attemptId, accepted.attemptId);
      expect(
        (await store.list()).single.status,
        SecureCommunicationSendRecordStatus.accepted,
      );
    },
  );
}

void _fallback() {
  test(
    'unimplemented desktop path picker enters the recorded provider fallback',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt-provider-file-',
      );
      addTearDown(() => directory.delete(recursive: true));
      final destination = File('${directory.path}/message.cvtcomm');
      final store = ProviderRecordStore();
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final coordinator = ToolboxPickerInteractionCoordinator();
      addTearDown(coordinator.dispose);
      _installPicker(_Picker(() async => null));
      var picks = 0;
      _installPicker(
        _Picker(() async {
          if (++picks == 1) throw UnimplementedError();
          final record = (await store.list()).single;
          expect(record.status, SecureCommunicationSendRecordStatus.pending);
          expect(record.transportOperationId, isNotNull);
          return destination.path;
        }),
      );
      final io = SecureCommunicationArtifactIo(
        coordinator: coordinator,
        isCurrent: () => true,
        deliver: (_, _) async =>
            throw StateError('Unexpected path-only delivery'),
        deliverProvider: (artifact, operation) =>
            session.saveProviderFile(artifact: artifact, operation: operation),
      );
      final result = await io.save(channelArtifact(), title: 'Save');
      expect(result.outcome, ToolboxPickerSaveOutcome.committed);
      expect(await destination.readAsBytes(), channelArtifact().encode());
      expect(
        (await store.list()).single.status,
        SecureCommunicationSendRecordStatus.accepted,
      );
      expect(picks, 2);
    },
  );
}

void _mobile() {
  for (final returnsPath in [true, false]) {
    test(
      'mobile provider ${returnsPath ? 'acceptance' : 'null result'} is persisted with matching certainty',
      () async {
        final store = ProviderRecordStore();
        final session = channelSession(sendRecordStore: store);
        addTearDown(session.dispose);
        final coordinator = ToolboxPickerInteractionCoordinator();
        addTearDown(coordinator.dispose);
        final operation = SecureCommunicationProviderFileSave.withPicker(
          coordinator: coordinator,
          title: 'Save',
          kind: 'message',
          platformWritesBytes: true,
          verifyProvider: (_, expected, current) async =>
              current() && expected.length == channelArtifact().encode().length,
          picker:
              ({
                required dialogTitle,
                required fileName,
                required extension,
                required bytes,
              }) async {
                final record = (await store.list()).single;
                expect(record.transportOperationId, isNotNull);
                expect(bytes, record.capsule);
                return returnsPath
                    ? 'content://provider/documents/message.cvtcomm'
                    : null;
              },
        );
        final saving = session.saveProviderFile(
          artifact: channelArtifact(),
          operation: operation,
        );
        if (returnsPath) {
          expect((await saving).displayedName, 'message.cvtcomm');
        } else {
          await expectLater(
            saving,
            throwsA(isA<SecureTransportIndeterminateException>()),
          );
        }
        final record = (await store.list()).single;
        expect(
          record.status,
          returnsPath
              ? SecureCommunicationSendRecordStatus.accepted
              : SecureCommunicationSendRecordStatus.indeterminate,
        );
        expect(record.toJson().toString(), isNot(contains('content://')));
      },
    );
  }
}

void _ownedCancellation() {
  test('cancelling a replaced file picker cannot cancel its replacement or save a late path', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final latePath = Completer<String?>();
    final operation = SecureCommunicationProviderFileSave.withPicker(
      coordinator: coordinator,
      title: 'Save',
      kind: 'message',
      platformWritesBytes: false,
      picker: ({
        required dialogTitle,
        required fileName,
        required extension,
        required bytes,
      }) => latePath.future,
    );
    final saving = operation.save(
      channelArtifact().encode(),
      isCurrent: () => true,
    );
    final replacement = coordinator.begin(purpose: 'another-tool');
    await operation.cancel();
    expect(replacement.isCancelled, isFalse);
    expect(
      (await saving).outcome,
      ToolboxPickerSaveOutcome.cancelledBeforeCommit,
    );
    latePath.complete('unused-late-path.cvtcomm');
    await Future<void>.delayed(Duration.zero);
    expect(coordinator.active, same(replacement));
    coordinator.cancel(replacement);
  });

  test(
    'mobile provider picker timeout stays uncertain after a late path',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      addTearDown(coordinator.dispose);
      final store = ProviderRecordStore();
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final latePath = Completer<String?>();
      final operation = SecureCommunicationProviderFileSave.withPicker(
        coordinator: coordinator,
        title: 'Save',
        kind: 'message',
        platformWritesBytes: true,
        pickerTimeout: const Duration(milliseconds: 20),
        picker: ({
          required dialogTitle,
          required fileName,
          required extension,
          required bytes,
        }) => latePath.future,
      );
      await expectLater(
        session.saveProviderFile(
          artifact: channelArtifact(),
          operation: operation,
        ),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      latePath.complete('content://provider/message.cvtcomm');
      await Future<void>.delayed(Duration.zero);
      expect(
        (await store.list()).single.status,
        SecureCommunicationSendRecordStatus.indeterminate,
      );
      expect(coordinator.active, isNull);
    },
  );
}

void _installPicker(FilePickerPlatform picker) {
  late final FilePickerPlatform previous;
  try {
    previous = FilePickerPlatform.instance;
  } catch (_) {
    previous = _NoopPicker();
  }
  FilePickerPlatform.instance = picker;
  addTearDown(() => FilePickerPlatform.instance = previous);
}

final class _NoopPicker extends FilePickerPlatform {}

final class _Picker extends FilePickerPlatform {
  _Picker(this.pick);
  final Future<String?> Function() pick;
  @override
  Future<String?> saveFile({
    String? dialogTitle,
    String? fileName,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    Uint8List? bytes,
    bool lockParentWindow = false,
  }) => pick();
}
