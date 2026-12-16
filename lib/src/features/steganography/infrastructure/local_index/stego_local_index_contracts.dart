import 'dart:async';
import 'dart:io';

typedef ToolboxStegoApplicationSupportDirectoryProvider =
    Future<Directory> Function();
typedef ToolboxStegoIndexPendingWriteHook = FutureOr<void> Function(File file);

enum ToolboxStegoLocalIndexError {
  invalidInput,
  corrupt,
  resourceLimit,
  unavailable,
  writeFailed,
}

class ToolboxStegoLocalIndexException implements Exception {
  const ToolboxStegoLocalIndexException(this.code, this.message);

  final ToolboxStegoLocalIndexError code;
  final String message;

  @override
  String toString() => 'ToolboxStegoLocalIndexException: $message';
}
