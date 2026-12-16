import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';

import '../../../features/public_space/public_space.dart';
import 'public_space_upload_source_models.dart';

Future<ToolboxPublicSpaceUploadSource> createPublicSpaceUploadSource(
  PlatformFile picked,
) async {
  if (picked.size <= 0 || (picked.readStream == null && picked.bytes == null)) {
    throw const ToolboxPublicShareException(
      'The selected browser file is unavailable.',
      kind: ToolboxPublicShareFailureKind.invalidPayload,
    );
  }
  return _WebPublicSpaceUploadSource(picked);
}

final class _WebPublicSpaceUploadSource
    implements ToolboxPublicSpaceUploadSource {
  _WebPublicSpaceUploadSource(this.file);

  final PlatformFile file;
  var _streamConsumed = false;

  @override
  String get fileName => file.name;

  @override
  int get sizeBytes => file.size;

  @override
  ToolboxPublicSharePayload createPayload() {
    final bytes = file.bytes;
    if (bytes != null) {
      return ToolboxPublicSharePayload.bytes(
        fileName: fileName,
        sizeBytes: sizeBytes,
        bytes: bytes,
      );
    }
    return ToolboxPublicSharePayload.stream(
      fileName: fileName,
      sizeBytes: sizeBytes,
      stream: _takeStream,
    );
  }

  Stream<List<int>> _takeStream() async* {
    if (_streamConsumed) {
      throw const ToolboxPublicShareException(
        'The browser file stream has already been used. Select it again.',
        kind: ToolboxPublicShareFailureKind.sourceChanged,
      );
    }
    _streamConsumed = true;
    final stream = file.readStream;
    if (stream == null) {
      throw const ToolboxPublicShareException(
        'The selected browser file is unavailable.',
        kind: ToolboxPublicShareFailureKind.invalidPayload,
      );
    }
    await for (final List<int> chunk in stream) {
      yield chunk is Uint8List ? chunk : Uint8List.fromList(chunk);
    }
  }
}
