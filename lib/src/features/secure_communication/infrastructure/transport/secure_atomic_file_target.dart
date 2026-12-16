import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:path/path.dart' as path;

import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';
import 'secure_file_transport.dart';

/// Stages and verifies exact bytes beside the user-selected destination.
/// Rename is the publication boundary. Cancellation during/after rename keeps
/// the destination and reports uncertainty instead of deleting a final file.
final class AtomicSecureFileDeliveryTarget implements SecureFileDeliveryTarget {
  AtomicSecureFileDeliveryTarget({required String destinationPath})
    : _destination = File(_validatePath(destinationPath));

  final File _destination;
  _FileWrite? _active;
  String? _publicationOperation;
  String? _failedCleanupOperation;
  bool _unavailable = false;

  @override
  Future<void> writeExact(
    Uint8List bytes,
    String operationId, {
    required void Function(int) onProgress,
  }) async {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId) ||
        bytes.isEmpty ||
        bytes.length > SecureCommunicationLimits.maxCapsuleBytes) {
      throw ArgumentError('Invalid file transport input.');
    }
    if (_active != null || _unavailable) {
      throw StateError('File target is busy or requires reopening.');
    }
    final task = _active = _FileWrite(operationId);
    try {
      await _stageAndPublish(task, bytes, onProgress);
    } finally {
      if (task.cleanupFailed) {
        _failedCleanupOperation = task.id;
        _unavailable = true;
      }
      _active = null;
      task.done.complete();
    }
  }

  Future<void> _stageAndPublish(
    _FileWrite task,
    Uint8List bytes,
    void Function(int) onProgress,
  ) async {
    Directory? staging;
    try {
      await _destination.parent.create(recursive: true);
      task.checkActive();
      staging = await _destination.parent.createTemp('.cvt-delivery-');
      task.checkActive();
      final temporary = File(path.join(staging.path, 'capsule.tmp'));
      await _writeChunks(task, temporary, bytes, onProgress);
      await _verify(task, temporary, bytes);
      task.checkActive();
      task.publishing = true;
      _publicationOperation = task.id;
      await temporary.rename(_destination.path);
      if (task.cancelled) throw const SecureTransportIndeterminateException();
    } finally {
      if (staging != null) {
        try {
          await staging.delete(recursive: true);
        } on Object {
          task.cleanupFailed = true;
          _unavailable = true;
          rethrow;
        }
      }
    }
  }

  static Future<void> _writeChunks(
    _FileWrite task,
    File file,
    Uint8List bytes,
    void Function(int) onProgress,
  ) async {
    await file.create(exclusive: true);
    final handle = await file.open(mode: FileMode.append);
    try {
      for (var offset = 0; offset < bytes.length;) {
        task.checkActive();
        final end = min(offset + 16 * 1024, bytes.length);
        await handle.writeFrom(bytes, offset, end);
        task.checkActive();
        offset = end;
        onProgress(offset);
      }
      await handle.flush();
      task.checkActive();
    } finally {
      await _closeHandle(task, handle);
    }
  }

  static Future<void> _verify(
    _FileWrite task,
    File file,
    Uint8List expected,
  ) async {
    final handle = await file.open();
    try {
      if (await handle.length() != expected.length) {
        throw StateError('File transport readback length mismatch.');
      }
      var offset = 0;
      while (offset < expected.length) {
        task.checkActive();
        final chunk = await handle.read(
          min(16 * 1024, expected.length - offset),
        );
        try {
          if (chunk.isEmpty) {
            throw StateError('File transport readback truncated.');
          }
          for (var index = 0; index < chunk.length; index++) {
            if (chunk[index] != expected[offset + index]) {
              throw StateError('File transport readback mismatch.');
            }
          }
          offset += chunk.length;
        } finally {
          wipeSensitiveListBestEffort(chunk);
        }
      }
      task.checkActive();
    } finally {
      await _closeHandle(task, handle);
    }
  }

  @override
  Future<void> cancelWrite(String operationId) async {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId)) {
      throw ArgumentError.value(operationId, 'operationId');
    }
    final task = _active;
    if (task?.id == operationId) {
      task!.cancelled = true;
      await task.done.future;
      if (task.publishing || _unavailable) {
        throw const SecureTransportIndeterminateException();
      }
    } else if (_publicationOperation == operationId ||
        _failedCleanupOperation == operationId) {
      throw const SecureTransportIndeterminateException();
    }
  }

  static Future<void> _closeHandle(
    _FileWrite task,
    RandomAccessFile handle,
  ) async {
    try {
      await handle.close();
    } on Object {
      task.cleanupFailed = true;
      rethrow;
    }
  }

  static String _validatePath(String value) {
    if (value.isEmpty || value.length > 4096 || value.contains('\u0000')) {
      throw ArgumentError.value(value, 'destinationPath');
    }
    return value;
  }
}

final class _FileWrite {
  _FileWrite(this.id);
  final String id;
  final done = Completer<void>();
  bool cancelled = false;
  bool publishing = false;
  bool cleanupFailed = false;

  void checkActive() {
    if (cancelled) throw const SecureTransportCancelledException();
  }
}
