import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../domain/steganography_limits.dart';
import '../domain/steganography_models.dart';
import 'steganography_security_work.dart';

const int _steganographyFileReadChunkBytes = 1024 * 1024;

bool isSteganographyWavExtension(String? extension) {
  final normalized = extension?.trim().toLowerCase();
  return normalized == 'wav' || normalized == 'wave';
}

Future<bool> looksLikeSteganographyWavFile(String filePath) async {
  final handle = await File(filePath).open(mode: FileMode.read);
  try {
    final header = await handle.read(12);
    return header.length == 12 &&
        header[0] == 0x52 &&
        header[1] == 0x49 &&
        header[2] == 0x46 &&
        header[3] == 0x46 &&
        header[8] == 0x57 &&
        header[9] == 0x41 &&
        header[10] == 0x56 &&
        header[11] == 0x45;
  } finally {
    await handle.close();
  }
}

typedef SteganographyBoundedFileStageRunner = Future<Uint8List> Function(
  ToolboxSecurityWorkSpec spec,
  Future<Uint8List> Function() body,
);

Future<Uint8List> readAdmittedSteganographyFileExactBounded({
  required ToolboxSecurityWorkAdmissionController controller,
  required String operationId,
  required String path,
  required int expectedBytes,
  required int maximumBytes,
  required SteganographyBoundedFileStageRunner stageRunner,
  required void Function() checkCancellation,
}) {
  final spec = buildStegoWorkSpec(
    operationId: operationId,
    stage: StegoSecurityWorkStage.inspectCarrier,
    inputBytes: 0,
    outputBytes: 0,
    carrierBytes: expectedBytes,
    decodedPixelBytes: 0,
    keyFileBytes: 0,
    kdfMemoryBytes: 0,
    retainedWebKdfBytes: 0,
  );
  validateStegoPermanentFit(controller, <ToolboxSecurityWorkSpec>[spec]);
  return stageRunner(
    spec,
    () => readSteganographyFileExactBounded(
      path: path,
      expectedBytes: expectedBytes,
      maximumBytes: maximumBytes,
      checkCancellation: checkCancellation,
    ),
  );
}

Future<Uint8List> readSteganographyFileExactBounded({
  required String path,
  required int expectedBytes,
  required int maximumBytes,
  void Function()? checkCancellation,
}) async {
  if (expectedBytes <= 0 ||
      maximumBytes <= 0 ||
      expectedBytes > maximumBytes ||
      maximumBytes > SteganographyLimits.maxTailCarrierBytes) {
    throw const ToolboxSteganographyException(
      'WAV carrier exceeds the resource limit.',
      code: ToolboxSteganographyErrorCode.resourceLimit,
    );
  }

  RandomAccessFile? handle;
  Uint8List? output;
  try {
    checkCancellation?.call();
    handle = await File(path).open(mode: FileMode.read);
    final openedLength = await handle.length();
    _validateSteganographyFileLength(
      openedLength,
      expectedBytes: expectedBytes,
      maximumBytes: maximumBytes,
    );

    final buffer = Uint8List(expectedBytes);
    output = buffer;
    var offset = 0;
    while (offset < buffer.length) {
      checkCancellation?.call();
      final end = math.min(
        offset + _steganographyFileReadChunkBytes,
        buffer.length,
      );
      final read = await handle.readInto(buffer, offset, end);
      if (read <= 0) {
        _throwSteganographyFileChanged();
      }
      offset += read;
    }

    checkCancellation?.call();
    final trailing = await handle.read(1);
    try {
      if (trailing.isNotEmpty || await handle.length() != expectedBytes) {
        _throwSteganographyFileChanged();
      }
    } finally {
      wipeSensitiveListBestEffort(trailing);
    }
    await handle.close();
    handle = null;
    output = null;
    return buffer;
  } finally {
    wipeSensitiveBytes(output);
    try {
      await handle?.close();
    } on Object {
      // Preserve the primary read, length-drift, or cancellation failure.
    }
  }
}

void _validateSteganographyFileLength(
  int actualBytes, {
  required int expectedBytes,
  required int maximumBytes,
}) {
  if (actualBytes <= 0 || actualBytes > maximumBytes) {
    throw const ToolboxSteganographyException(
      'WAV carrier exceeds the resource limit.',
      code: ToolboxSteganographyErrorCode.resourceLimit,
    );
  }
  if (actualBytes != expectedBytes) {
    _throwSteganographyFileChanged();
  }
}

Never _throwSteganographyFileChanged() {
  throw const ToolboxSteganographyException(
    'WAV carrier changed while it was being read.',
    code: ToolboxSteganographyErrorCode.invalidFormat,
  );
}
