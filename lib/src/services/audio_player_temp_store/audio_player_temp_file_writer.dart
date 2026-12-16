import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:path/path.dart' as p;

import 'audio_player_temp_file_system.dart';
import 'audio_player_temp_naming.dart';

final class AudioPlayerTempFileWriter {
  const AudioPlayerTempFileWriter(
    this._sessionDirectory,
    this._nameGenerator,
    this._fileSystem, {
    this.beforePartialOpenForTesting,
  });

  static const int _randomNameBytes = 16;
  static const int _writeChunkBytes = 64 * 1024;

  final Directory? Function() _sessionDirectory;
  final AudioPlayerTempNameGenerator _nameGenerator;
  final AudioPlayerTempFileSystem _fileSystem;
  final FutureOr<void> Function(File partialFile)? beforePartialOpenForTesting;

  Future<String> write(Uint8List bytes, String extension) async {
    final session = _sessionDirectory();
    if (session == null) {
      throw const FileSystemException(
        'Audio preview temporary session is unavailable.',
      );
    }
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final stem = _nameGenerator.randomHex(_randomNameBytes);
      final candidate = AudioPlayerTempWriteCandidate(
        output: File(p.join(session.path, '$stem$extension')),
        partial: File(p.join(session.path, '.$stem.partial')),
      );
      try {
        final result = await _writeCandidate(session, candidate, bytes);
        if (result != null) {
          return result;
        }
      } catch (error, stackTrace) {
        if (attempt == 7) {
          Error.throwWithStackTrace(error, stackTrace);
        }
      }
    }
    throw const FileSystemException(
      'Unable to allocate an audio preview temporary file.',
    );
  }

  Future<String?> _writeCandidate(
    Directory session,
    AudioPlayerTempWriteCandidate candidate,
    Uint8List bytes,
  ) async {
    try {
      if (!await _createPartial(session, candidate)) {
        return null;
      }
      candidate.handle = await _openVerifiedPartial(candidate.partial);
      await _writePayload(candidate.handle!, candidate.partial, bytes);
      await candidate.handle!.close();
      candidate.handle = null;
      await _publishPartial(session, candidate, bytes.length);
      return candidate.output.path;
    } catch (error, stackTrace) {
      await _cleanFailedCandidate(candidate);
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  Future<bool> _createPartial(
    Directory session,
    AudioPlayerTempWriteCandidate candidate,
  ) async {
    await _fileSystem.verifyRealDirectory(
      session,
      'Audio preview temporary session is not a real directory.',
    );
    final outputType = await FileSystemEntity.type(
      candidate.output.path,
      followLinks: false,
    );
    final partialType = await FileSystemEntity.type(
      candidate.partial.path,
      followLinks: false,
    );
    if (outputType != FileSystemEntityType.notFound ||
        partialType != FileSystemEntityType.notFound) {
      return false;
    }
    await candidate.partial.create(exclusive: true);
    candidate.createdPartial = true;
    await _fileSystem.verifyRegularFilePathLength(
      candidate.partial,
      expectedLength: 0,
      failureMessage:
          'Audio preview temporary partial creation verification failed.',
    );
    final beforeOpen = beforePartialOpenForTesting;
    if (beforeOpen != null) {
      await beforeOpen(candidate.partial);
    }
    return true;
  }

  Future<RandomAccessFile> _openVerifiedPartial(File partial) async {
    RandomAccessFile? handle;
    try {
      // Reopening in append mode cannot truncate a substituted victim.
      handle = await partial.open(mode: FileMode.append);
      await _fileSystem.verifyHandleLengthAndPosition(
        handle,
        expectedLength: 0,
        path: partial.path,
        failureMessage:
            'Audio preview temporary partial open verification failed.',
      );
      await _fileSystem.verifyRegularFilePathLength(
        partial,
        expectedLength: 0,
        failureMessage:
            'Audio preview temporary partial path verification failed.',
      );
      return handle;
    } catch (error, stackTrace) {
      if (handle != null) {
        await _fileSystem.closeHandleBestEffort(handle);
      }
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  Future<void> _writePayload(
    RandomAccessFile handle,
    File partial,
    Uint8List bytes,
  ) async {
    // Fixed-size writes avoid an additional whole-payload copy.
    var offset = 0;
    while (offset < bytes.length) {
      final end = min(offset + _writeChunkBytes, bytes.length);
      await handle.writeFrom(bytes, offset, end);
      offset = end;
    }
    await handle.flush();
    await _fileSystem.verifyHandleLengthAndPosition(
      handle,
      expectedLength: bytes.length,
      path: partial.path,
      failureMessage:
          'Audio preview temporary write length verification failed.',
    );
    await _fileSystem.verifyRegularFilePathLength(
      partial,
      expectedLength: bytes.length,
      failureMessage:
          'Audio preview temporary partial path verification failed.',
    );
  }

  Future<void> _publishPartial(
    Directory session,
    AudioPlayerTempWriteCandidate candidate,
    int expectedLength,
  ) async {
    await _fileSystem.verifyRegularFilePathLength(
      candidate.partial,
      expectedLength: expectedLength,
      failureMessage:
          'Audio preview temporary partial close verification failed.',
    );
    await _fileSystem.verifyRealDirectory(
      session,
      'Audio preview temporary session is not a real directory.',
    );
    final outputType = await FileSystemEntity.type(
      candidate.output.path,
      followLinks: false,
    );
    if (outputType != FileSystemEntityType.notFound) {
      throw FileSystemException(
        'Audio preview temporary output appeared before rename.',
        candidate.output.path,
      );
    }
    await candidate.partial.rename(candidate.output.path);
    candidate.renamedPartial = true;
    await _fileSystem.verifyRegularFilePathLength(
      candidate.output,
      expectedLength: expectedLength,
      failureMessage: 'Audio preview temporary output verification failed.',
    );
    final oldPartialType = await FileSystemEntity.type(
      candidate.partial.path,
      followLinks: false,
    );
    if (oldPartialType != FileSystemEntityType.notFound) {
      throw FileSystemException(
        'Audio preview temporary partial remained after rename.',
        candidate.partial.path,
      );
    }
  }

  Future<void> _cleanFailedCandidate(
    AudioPlayerTempWriteCandidate candidate,
  ) async {
    final handle = candidate.handle;
    if (handle != null) {
      await _fileSystem.closeHandleBestEffort(handle);
    }
    if (candidate.createdPartial && !candidate.renamedPartial) {
      await _fileSystem.deleteFileBestEffort(candidate.partial.path);
    }
    if (candidate.renamedPartial) {
      await _fileSystem.deleteFileBestEffort(candidate.output.path);
    }
  }
}

final class AudioPlayerTempWriteCandidate {
  AudioPlayerTempWriteCandidate({required this.output, required this.partial});

  final File output;
  final File partial;
  RandomAccessFile? handle;
  bool createdPartial = false;
  bool renamedPartial = false;
}
