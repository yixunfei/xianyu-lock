import 'dart:typed_data';

enum ToolboxSecureFileHandleSupport { supported, unsupportedPlatform }

enum ToolboxSecureFileRenameOutcome { renamedDurable, renamedIndeterminate }

enum ToolboxSecureFileUnlinkOutcome { unlinkedDurable, unlinkedIndeterminate }

enum ToolboxSecureFileHandleError {
  invalidInput,
  conflict,
  unavailable,
  writeFailed,
  closed,
}

final class ToolboxSecureFileHandleException implements Exception {
  const ToolboxSecureFileHandleException(this.code, this.message);

  final ToolboxSecureFileHandleError code;
  final String message;

  @override
  String toString() => 'ToolboxSecureFileHandleException: $message';
}

abstract interface class ToolboxSecureFileHandleProvider {
  Future<ToolboxSecureFileHandleSupport> support();

  Future<ToolboxSecureFileHandleWriter> createExclusive({
    required String absolutePath,
    required int maximumBytes,
  });

  Future<ToolboxSecureFileRenameOutcome> renameFinalizedNoReplace({
    required ToolboxSecureFileHandleWriter writer,
    required String targetAbsolutePath,
  });

  Future<void> releaseFinalized(ToolboxSecureFileHandleWriter writer);

  Future<ToolboxSecureFileCapture> captureExisting({
    required String absolutePath,
    required int expectedLength,
    required String expectedSha256Hex,
  });

  Future<ToolboxSecureFileCapture> captureExistingMetadata({
    required String absolutePath,
    required int expectedLength,
  });

  Future<ToolboxSecureFileRenameOutcome> renameCapturedNoReplace({
    required ToolboxSecureFileCapture capture,
    required String targetAbsolutePath,
  });

  Future<ToolboxSecureFileUnlinkOutcome> unlinkCaptured({
    required ToolboxSecureFileCapture capture,
  });

  Future<void> releaseCaptured(ToolboxSecureFileCapture capture);
}

abstract interface class ToolboxSecureFileHandleWriter {
  String get absolutePath;
  int get offset;
  bool get isClosed;

  Future<void> write(Uint8List bytes, {int start = 0, int? end});

  Future<void> finalize({required int expectedLength});

  Future<void> abort();
}

abstract interface class ToolboxSecureFileCapture {
  String get absolutePath;
  int get length;
  String? get sha256Hex;
  bool get isClosed;
}
