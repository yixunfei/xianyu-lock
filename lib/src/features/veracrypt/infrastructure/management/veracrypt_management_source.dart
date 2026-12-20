import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;

import '../service/veracrypt_contracts.dart';
import '../service/veracrypt_policy.dart';
import 'veracrypt_management_diagnostics.dart';

final class ToolboxVeraCryptImportSource {
  ToolboxVeraCryptImportSource._({
    required this._handle,
    required this.name,
    required this.relativeParentSegments,
    required this.size,
    required this.expectedSha256,
    required this.trace,
    required this.sourceIndex,
  });
  static const int maximumFileBytes = veracryptMaxFat32ReadBytes;

  static bool validComponent(String value) {
    if (value.length > veracryptMaxCreateFileNameUtf8Bytes ||
        value != value.trim() ||
        value.endsWith('.') ||
        value.contains(RegExp(r'[<>:"|?*\uffff]'))) {
      return false;
    }
    try {
      veracryptValidateCreateFileNameResource(value);
      return true;
    } on ArgumentError {
      return false;
    }
  }

  static const int hashChunkBytes = 256 * 1024;
  static final ToolboxVeraCryptManagementTrace _fallbackTrace =
      ToolboxVeraCryptManagementDiagnostics.disabled().start('source-bind');
  final RandomAccessFile _handle;
  final String name;
  final List<String> relativeParentSegments;
  final int size;
  final String expectedSha256;
  final ToolboxVeraCryptManagementTrace trace;
  final int sourceIndex;
  Future<void> _ioTail = Future<void>.value();
  bool _closed = false;
  bool _streamStarted = false;
  int _maximumReadEnd = 0;
  int _nextReadProgressPercent = 10;
  static Future<ToolboxVeraCryptImportSource> bind({
    required File file,
    required String name,
    List<String> relativeParentSegments = const <String>[],
    ToolboxVeraCryptCancellationToken? cancellationToken,
    ToolboxVeraCryptManagementTrace? trace,
    int sourceIndex = 0,
  }) async {
    _validateDisplayComponents(name, relativeParentSegments);
    final sourceTrace = trace ?? _fallbackTrace;
    final handle = await _openValidatedSourceHandle(
      file: file,
      trace: sourceTrace,
      sourceIndex: sourceIndex,
    );
    var transferred = false;
    try {
      final size = await handle.length();
      if (size < 0 || size > maximumFileBytes) {
        throw const FileSystemException(
          'VeraCrypt import source exceeds the FAT file-size limit.',
        );
      }
      sourceTrace.event(
        phase: 'source_handle',
        status: 'opened',
        data: <String, Object?>{
          'sourceIndex': sourceIndex,
          'sourceBytes': size,
        },
      );
      sourceTrace.event(
        phase: 'source_hash',
        status: 'started',
        data: <String, Object?>{
          'sourceIndex': sourceIndex,
          'sourceBytes': size,
        },
      );
      final digest = await _hashHandle(
        handle,
        size,
        cancellationToken: cancellationToken,
        onProgress: (processed, percent) => sourceTrace.event(
          phase: 'source_hash',
          status: 'progress',
          data: <String, Object?>{
            'sourceIndex': sourceIndex,
            'processedBytes': processed,
            'totalBytes': size,
            'percent': percent,
          },
        ),
      );
      sourceTrace.event(
        phase: 'source_hash',
        status: 'completed',
        data: <String, Object?>{
          'sourceIndex': sourceIndex,
          'processedBytes': size,
        },
      );
      await handle.setPosition(0);
      final source = ToolboxVeraCryptImportSource._(
        handle: handle,
        name: name,
        relativeParentSegments: List<String>.unmodifiable(
          relativeParentSegments,
        ),
        size: size,
        expectedSha256: digest,
        trace: sourceTrace,
        sourceIndex: sourceIndex,
      );
      sourceTrace.event(
        phase: 'source_bind',
        status: 'completed',
        data: <String, Object?>{'sourceIndex': sourceIndex},
      );
      transferred = true;
      return source;
    } on Object catch (error) {
      sourceTrace.error('source_bind', error);
      rethrow;
    } finally {
      if (!transferred) {
        await handle.close();
        sourceTrace.event(
          phase: 'source_handle',
          status: 'closed_after_bind_failure',
          data: <String, Object?>{'sourceIndex': sourceIndex},
        );
      }
    }
  }

  Future<Uint8List> readChunk(int offset, int length) {
    if (_closed) {
      throw StateError('The VeraCrypt import source is closed.');
    }
    if (offset < 0 || length < 0 || offset > size || length > size - offset) {
      throw RangeError('The VeraCrypt import source range is invalid.');
    }
    return _serialize(() async {
      if (!_streamStarted) {
        _streamStarted = true;
        trace.event(
          phase: 'source_stream',
          status: 'started',
          data: <String, Object?>{
            'sourceIndex': sourceIndex,
            'totalBytes': size,
          },
        );
      }
      await _handle.setPosition(offset);
      final bytes = await _handle.read(length);
      if (bytes.length != length) {
        wipeSensitiveListBestEffort(bytes);
        throw const FileSystemException(
          'VeraCrypt import source changed while being read.',
        );
      }
      _reportReadProgress(offset + bytes.length);
      return bytes;
    });
  }

  Future<void> close() {
    if (_closed) {
      return _ioTail;
    }
    _closed = true;
    return _serializeAllowClosed(() async {
      await _handle.close();
      if (!_streamStarted) {
        trace.event(
          phase: 'source_stream',
          status: size == 0 ? 'completed' : 'not_consumed',
          data: <String, Object?>{
            'sourceIndex': sourceIndex,
            'totalBytes': size,
          },
        );
      }
      trace.event(
        phase: 'source_handle',
        status: 'closed',
        data: <String, Object?>{
          'sourceIndex': sourceIndex,
          'maximumReadBytes': _maximumReadEnd,
        },
      );
    });
  }

  Future<T> _serialize<T>(Future<T> Function() operation) {
    if (_closed) {
      throw StateError('The VeraCrypt import source is closed.');
    }
    return _enqueue(operation);
  }

  Future<void> _serializeAllowClosed(Future<void> Function() operation) =>
      _enqueue(operation);
  Future<T> _enqueue<T>(Future<T> Function() operation) {
    final previous = _ioTail;
    final complete = Completer<void>();
    _ioTail = complete.future;
    return (() async {
      await previous;
      try {
        return await operation();
      } finally {
        complete.complete();
      }
    })();
  }

  void _reportReadProgress(int readEnd) {
    if (readEnd <= _maximumReadEnd) return;
    _maximumReadEnd = readEnd;
    final percent = size == 0 ? 100 : (_maximumReadEnd * 100 ~/ size);
    if (percent < _nextReadProgressPercent && _maximumReadEnd < size) return;
    trace.event(
      phase: 'source_stream',
      status: _maximumReadEnd >= size ? 'completed' : 'progress',
      data: <String, Object?>{
        'sourceIndex': sourceIndex,
        'processedBytes': _maximumReadEnd,
        'totalBytes': size,
        'percent': percent.clamp(0, 100),
      },
    );
    while (_nextReadProgressPercent <= percent) {
      _nextReadProgressPercent += 10;
    }
  }
}

Future<RandomAccessFile> _openValidatedSourceHandle({
  required File file,
  required ToolboxVeraCryptManagementTrace trace,
  required int sourceIndex,
}) async {
  try {
    trace.event(
      phase: 'source_metadata_validation',
      status: 'started',
      data: <String, Object?>{'sourceIndex': sourceIndex},
    );
    final type = await FileSystemEntity.type(
      file.absolute.path,
      followLinks: false,
    );
    if (type != FileSystemEntityType.file) {
      throw const FileSystemException(
        'VeraCrypt import source is not a regular file.',
      );
    }
    trace.event(
      phase: 'source_metadata_validation',
      status: 'completed',
      data: <String, Object?>{'sourceIndex': sourceIndex},
    );
    trace.event(
      phase: 'source_handle',
      status: 'opening',
      data: <String, Object?>{'sourceIndex': sourceIndex},
    );
    return await file.open(mode: FileMode.read);
  } on Object catch (error) {
    trace.error('source_metadata_validation', error);
    rethrow;
  }
}

Future<String> _hashHandle(
  RandomAccessFile handle,
  int length, {
  required ToolboxVeraCryptCancellationToken? cancellationToken,
  required void Function(int processedBytes, int percent) onProgress,
}) async {
  final sink = _DigestSink();
  final digestInput = crypto.sha256.startChunkedConversion(sink);
  var offset = 0;
  var nextProgressPercent = 10;
  try {
    while (offset < length) {
      cancellationToken?.throwIfCancelled();
      final bytes = await handle.read(
        (length - offset).clamp(0, ToolboxVeraCryptImportSource.hashChunkBytes),
      );
      if (bytes.isEmpty) {
        throw const FileSystemException(
          'VeraCrypt import source ended while being hashed.',
        );
      }
      try {
        digestInput.add(bytes);
      } finally {
        wipeSensitiveListBestEffort(bytes);
      }
      offset += bytes.length;
      final percent = length == 0 ? 100 : (offset * 100 ~/ length);
      if (percent >= nextProgressPercent || offset >= length) {
        onProgress(offset, percent.clamp(0, 100));
        while (nextProgressPercent <= percent) {
          nextProgressPercent += 10;
        }
      }
    }
    if (await handle.length() != length) {
      throw const FileSystemException(
        'VeraCrypt import source length changed while being hashed.',
      );
    }
  } finally {
    digestInput.close();
  }
  return sink.digest.toString();
}

void _validateDisplayComponents(String name, List<String> parents) {
  final values = <String>[...parents, name];
  if (values.any(
    (value) => !ToolboxVeraCryptImportSource.validComponent(value),
  )) {
    throw const FormatException('VeraCrypt import source name is invalid.');
  }
}

final class _DigestSink implements Sink<crypto.Digest> {
  crypto.Digest? _value;
  crypto.Digest get digest {
    final value = _value;
    if (value == null) {
      throw StateError('VeraCrypt import digest is unavailable.');
    }
    return value;
  }

  @override
  void add(crypto.Digest data) => _value = data;
  @override
  void close() {}
}
