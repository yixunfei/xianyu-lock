import 'dart:io';

import 'package:file_picker/file_picker.dart';

import '../../../features/public_space/public_space.dart';
import 'public_space_upload_source_models.dart';

Future<ToolboxPublicSpaceUploadSource> createPublicSpaceUploadSource(
  PlatformFile picked,
) async {
  final rawPath = picked.path?.trim() ?? '';
  if (rawPath.isEmpty) {
    throw _invalidSource('The selected file path is unavailable.');
  }
  final file = File(rawPath).absolute;
  if (await FileSystemEntity.type(file.path, followLinks: false) !=
      FileSystemEntityType.file) {
    throw _invalidSource('The selected upload is not a regular file.');
  }
  final stat = await file.stat();
  if (stat.size <= 0 || stat.size != picked.size) {
    throw _changedSource();
  }
  return _IoPublicSpaceUploadSource(
    file: file,
    fileName: picked.name,
    initialStat: stat,
  );
}

final class _IoPublicSpaceUploadSource
    implements ToolboxPublicSpaceUploadSource {
  const _IoPublicSpaceUploadSource({
    required this.file,
    required this.fileName,
    required this.initialStat,
  });

  final File file;

  @override
  final String fileName;

  final FileStat initialStat;

  @override
  int get sizeBytes => initialStat.size;

  @override
  ToolboxPublicSharePayload createPayload() => ToolboxPublicSharePayload.stream(
    fileName: fileName,
    sizeBytes: sizeBytes,
    stream: _openValidated,
  );

  Stream<List<int>> _openValidated() async* {
    await _validateCurrentFile();
    await for (final chunk in file.openRead()) {
      yield chunk;
    }
    await _validateCurrentFile();
  }

  Future<void> _validateCurrentFile() async {
    if (await FileSystemEntity.type(file.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw _changedSource();
    }
    final current = await file.stat();
    if (current.size != initialStat.size ||
        current.modified != initialStat.modified ||
        current.changed != initialStat.changed) {
      throw _changedSource();
    }
  }
}

ToolboxPublicShareException _invalidSource(String message) =>
    ToolboxPublicShareException(
      message,
      kind: ToolboxPublicShareFailureKind.invalidPayload,
    );

ToolboxPublicShareException _changedSource() =>
    const ToolboxPublicShareException(
      'The selected file changed before or during upload.',
      kind: ToolboxPublicShareFailureKind.sourceChanged,
    );
