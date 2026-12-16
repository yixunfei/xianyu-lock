import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
// The plugin exposes its platform test seam from this library in version 11.
// ignore: implementation_imports
import 'package:file_picker/src/platform/file_picker_platform_interface.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_file_transport.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_artifact_io.dart';

import 'channel_session_support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test(
    'desktop export adopts the selected path then runs the exact file channel',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt-picker-channel-',
      );
      addTearDown(() => directory.delete(recursive: true));
      final destination = File('${directory.path}/message.cvtcomm');
      _installPicker(_ChannelPicker(() async => destination.path));
      final coordinator = ToolboxPickerInteractionCoordinator();
      addTearDown(coordinator.dispose);
      final session = channelSession();
      addTearDown(session.dispose);
      SecureFileDeliveryTarget? adopted;
      final io = SecureCommunicationArtifactIo(
        coordinator: coordinator,
        isCurrent: () => true,
        deliver: (artifact, target) {
          adopted = target;
          return session.send(
            artifact: artifact,
            selection: channelFileSelection,
            fileTarget: target,
          );
        },
      );
      final artifact = channelArtifact();
      final result = await io.save(artifact, title: 'Export');
      expect(result.outcome, ToolboxPickerSaveOutcome.committed);
      expect(result.displayedName, 'message.cvtcomm');
      expect(adopted, isNotNull);
      expect(await destination.readAsBytes(), orderedEquals(artifact.encode()));
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );

  test('cancelled desktop picker never invokes the file sender', () async {
    _installPicker(_ChannelPicker(() async => null));
    final coordinator = ToolboxPickerInteractionCoordinator();
    addTearDown(coordinator.dispose);
    var writes = 0;
    final io = SecureCommunicationArtifactIo(
      coordinator: coordinator,
      isCurrent: () => true,
      deliver: (_, _) async {
        writes++;
        throw StateError('Cancelled picker reached file sender');
      },
    );
    final result = await io.save(channelArtifact(), title: 'Export');
    expect(result.outcome, ToolboxPickerSaveOutcome.cancelledBeforeCommit);
    expect(writes, 0);
  });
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

final class _ChannelPicker extends FilePickerPlatform {
  _ChannelPicker(this.select);
  final Future<String?> Function() select;
  @override
  Future<String?> saveFile({
    String? dialogTitle,
    String? fileName,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    Uint8List? bytes,
    bool lockParentWindow = false,
  }) {
    expect(bytes, isNull);
    return select();
  }
}
