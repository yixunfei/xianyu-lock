import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';

import 'audio_player_source_deadline_policy.dart';
import 'audio_player_source_deadline_runner.dart';

typedef AudioPlayerLocalStreamFactory = Stream<List<int>> Function(
  File file,
  int endExclusive,
);

final class AudioPlayerLocalFileReader {
  const AudioPlayerLocalFileReader(
    this._deadlineRunner, {
    required this.maximumAllowedBytes,
  });

  final int maximumAllowedBytes;
  final AudioPlayerSourceDeadlineRunner _deadlineRunner;

  Future<int> inspectLength(
    File file, {
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
  }) async {
    final metadata = await _inspect(file, deadlinePolicy: deadlinePolicy);
    return metadata.length;
  }

  Future<Uint8List> read(
    File file, {
    required int maximumBytes,
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
    FutureOr<void> Function(File file)? afterInitialMetadata,
    AudioPlayerLocalStreamFactory? streamFactory,
    void Function(Uint8List chunk)? onOwnedChunkWiped,
    AudioPlayerOperationCancellation? cancellation,
  }) async {
    if (maximumBytes <= 0 || maximumBytes > maximumAllowedBytes) {
      throw ArgumentError.value(
        maximumBytes,
        'maximumBytes',
        'Must be between 1 and $maximumAllowedBytes.',
      );
    }
    validateAudioPlayerSourceDeadlinePolicy(deadlinePolicy);
    cancellation?.throwIfCancelled();
    final initial = await _inspect(file, deadlinePolicy: deadlinePolicy);
    cancellation?.throwIfCancelled();
    if (initial.length > maximumBytes) {
      throw FileSystemException(
        'Audio source exceeds the in-memory fallback limit.',
        file.path,
      );
    }
    if (afterInitialMetadata != null) {
      await afterInitialMetadata(file);
    }
    cancellation?.throwIfCancelled();
    await _inspect(
      file,
      deadlinePolicy: deadlinePolicy,
      expectedLength: initial.length,
    );
    cancellation?.throwIfCancelled();

    Uint8List? output;
    try {
      output = await AudioPlayerExactStreamReader(
        _deadlineRunner,
        file: file,
        expectedLength: initial.length,
        deadlinePolicy: deadlinePolicy,
        streamFactory:
            streamFactory ??
            (source, endExclusive) => source.openRead(0, endExclusive),
        onOwnedChunkWiped: onOwnedChunkWiped,
        cancellation: cancellation,
      ).read();
      cancellation?.throwIfCancelled();
      await _inspect(
        file,
        deadlinePolicy: deadlinePolicy,
        expectedLength: initial.length,
      );
      return output;
    } catch (error, stackTrace) {
      wipeSensitiveListBestEffort(output);
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  Future<AudioPlayerLocalFileMetadata> _inspect(
    File file, {
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
    int? expectedLength,
  }) async {
    validateAudioPlayerSourceDeadlinePolicy(deadlinePolicy);
    final budget = AudioPlayerDeadlineBudget(
      deadlinePolicy.metadataTotalTimeout,
    );
    final typeBefore = await _deadlineRunner.runFuture<FileSystemEntityType>(
      operation: () => FileSystemEntity.type(file.path, followLinks: false),
      idleTimeout: deadlinePolicy.metadataIdleTimeout,
      budget: budget,
      operationLabel: 'audio file type check',
    );
    if (typeBefore != FileSystemEntityType.file) {
      throw FileSystemException(
        'Audio source must be a no-follow regular file.',
        file.path,
      );
    }
    final stat = await _deadlineRunner.runFuture<FileStat>(
      operation: file.stat,
      idleTimeout: deadlinePolicy.metadataIdleTimeout,
      budget: budget,
      operationLabel: 'audio file metadata read',
    );
    final typeAfter = await _deadlineRunner.runFuture<FileSystemEntityType>(
      operation: () => FileSystemEntity.type(file.path, followLinks: false),
      idleTimeout: deadlinePolicy.metadataIdleTimeout,
      budget: budget,
      operationLabel: 'audio file type recheck',
    );
    if (typeAfter != FileSystemEntityType.file ||
        stat.type != FileSystemEntityType.file ||
        stat.size <= 0) {
      throw FileSystemException(
        'Audio source file missing, empty, or replaced.',
        file.path,
      );
    }
    if (expectedLength != null && stat.size != expectedLength) {
      throw FileSystemException(
        'Audio source declared length changed during read.',
        file.path,
      );
    }
    return AudioPlayerLocalFileMetadata(length: stat.size);
  }
}

final class AudioPlayerLocalFileMetadata {
  const AudioPlayerLocalFileMetadata({required this.length});

  final int length;
}

final class AudioPlayerExactStreamReader {
  AudioPlayerExactStreamReader(
    this._deadlineRunner, {
    required this.file,
    required this.expectedLength,
    required this.deadlinePolicy,
    required this.streamFactory,
    this.onOwnedChunkWiped,
    this.cancellation,
  }) : _output = Uint8List(expectedLength),
       _budget = AudioPlayerDeadlineBudget(deadlinePolicy.fileReadTotalTimeout);

  final File file;
  final int expectedLength;
  final AudioPlayerSourceDeadlinePolicy deadlinePolicy;
  final AudioPlayerLocalStreamFactory streamFactory;
  final void Function(Uint8List chunk)? onOwnedChunkWiped;
  final AudioPlayerOperationCancellation? cancellation;
  final AudioPlayerSourceDeadlineRunner _deadlineRunner;
  final Uint8List _output;
  final AudioPlayerDeadlineBudget _budget;
  final Completer<Uint8List> _completer = Completer<Uint8List>();

  StreamSubscription<List<int>>? _subscription;
  Timer? _deadlineTimer;
  int _offset = 0;
  bool _finished = false;
  bool _cancelRequested = false;

  Future<Uint8List> read() {
    final operationCancellation = cancellation;
    if (operationCancellation != null) {
      unawaited(
        operationCancellation.whenCancelled.then<void>((_) {
          _fail(
            const AudioPlayerOperationCancelledException(
              'Audio file stream read was cancelled.',
            ),
            StackTrace.current,
          );
        }),
      );
    }
    _scheduleDeadline();
    if (!_finished) {
      _listen();
    }
    return _completer.future;
  }

  void _listen() {
    try {
      final stream = streamFactory(file, expectedLength + 1);
      _subscription = stream.listen(
        _onChunk,
        onError: _fail,
        onDone: _onDone,
        cancelOnError: true,
      );
      if (_cancelRequested) {
        _cancelSubscription();
      }
    } catch (error, stackTrace) {
      _fail(error, stackTrace);
    }
  }

  void _onChunk(List<int> chunk) {
    if (_finished || chunk.isEmpty) {
      return;
    }
    Uint8List? ownedChunk;
    try {
      if (chunk.length > expectedLength - _offset) {
        throw FileSystemException(
          'Audio source actual length exceeds its declaration.',
          file.path,
        );
      }
      ownedChunk = Uint8List.fromList(chunk);
      _output.setRange(_offset, _offset + ownedChunk.length, ownedChunk);
      _offset += ownedChunk.length;
    } catch (error, stackTrace) {
      _fail(error, stackTrace);
    } finally {
      if (ownedChunk != null) {
        wipeSensitiveListBestEffort(ownedChunk);
        onOwnedChunkWiped?.call(ownedChunk);
      }
    }
    if (!_finished) {
      _scheduleDeadline();
    }
  }

  void _onDone() {
    if (_finished) {
      return;
    }
    if (_offset != expectedLength) {
      _fail(
        FileSystemException(
          'Audio source actual length differs from its declaration.',
          file.path,
        ),
        StackTrace.current,
      );
      return;
    }
    _finished = true;
    _deadlineTimer?.cancel();
    _completer.complete(_output);
  }

  void _scheduleDeadline() {
    _deadlineTimer?.cancel();
    final remaining = _budget.remaining;
    if (remaining <= Duration.zero) {
      _failDeadline(totalDeadline: true, duration: Duration.zero);
      return;
    }
    final totalDeadline = remaining <= deadlinePolicy.fileReadIdleTimeout;
    final effectiveTimeout = totalDeadline
        ? remaining
        : deadlinePolicy.fileReadIdleTimeout;
    _deadlineTimer = Timer(
      effectiveTimeout,
      () => _failDeadline(
        totalDeadline: totalDeadline,
        duration: effectiveTimeout,
      ),
    );
  }

  void _failDeadline({
    required bool totalDeadline,
    required Duration duration,
  }) {
    _fail(
      AudioPlayerSourceDeadlineException(
        operationLabel: 'audio file stream read',
        totalDeadline: totalDeadline,
        duration: duration,
        cancellationStarted: true,
      ),
      StackTrace.current,
    );
  }

  void _fail(Object error, StackTrace stackTrace) {
    if (_finished) {
      return;
    }
    _finished = true;
    _deadlineTimer?.cancel();
    wipeSensitiveListBestEffort(_output);
    _cancelSubscription();
    _completer.completeError(error, stackTrace);
  }

  void _cancelSubscription() {
    _cancelRequested = true;
    final current = _subscription;
    if (current != null) {
      _deadlineRunner.startBestEffortCancellation(current.cancel);
    }
  }
}
