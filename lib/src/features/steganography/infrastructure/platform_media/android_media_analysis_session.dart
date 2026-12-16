import 'dart:async';

import '../../application/steganography_media_session_ports.dart';
import '../../domain/steganography_android_media_models.dart';
import '../../domain/steganography_media_session_models.dart';

abstract interface class SteganographyAndroidMediaSessionChannel {
  Future<SteganographyAndroidMediaSessionSnapshot> pollSession(
    String sessionId,
  );

  Future<void> cancelSession(String sessionId);

  Future<void> closeSession(String sessionId);
}

final class SteganographyAndroidMediaPollingSession<TReport>
    implements SteganographyMediaOperationSession<TReport> {
  SteganographyAndroidMediaPollingSession(
    this._channel, {
    required SteganographyAndroidMediaSessionSnapshot initial,
    required Duration pollInterval,
    required this.terminalResult,
  }) : _snapshot = initial,
       _pollInterval = pollInterval {
    if (initial.state == SteganographyMediaSessionState.closed ||
        pollInterval <= Duration.zero) {
      throw ArgumentError('Android media analysis session is invalid.');
    }
    _driveFuture = _drive();
  }

  final SteganographyAndroidMediaSessionChannel _channel;
  final Duration _pollInterval;
  final TReport Function(SteganographyAndroidMediaSessionSnapshot)
  terminalResult;
  final StreamController<SteganographyMediaProgress> _progressController =
      StreamController<SteganographyMediaProgress>.broadcast();
  final Completer<TReport> _completion = Completer<TReport>();
  late final Future<void> _driveFuture;
  SteganographyAndroidMediaSessionSnapshot _snapshot;
  Future<void>? _cancelFuture;
  Future<void>? _closeFuture;
  bool _progressClosed = false;

  @override
  SteganographyMediaSessionState get state => _snapshot.state;

  @override
  Stream<SteganographyMediaProgress> get progress => _progressController.stream;

  @override
  Future<TReport> get completion => _completion.future;

  @override
  Future<void> cancel() {
    if (_snapshot.isTerminal) return Future<void>.value();
    return _cancelFuture ??= _requestCancellation();
  }

  @override
  Future<void> close() {
    return _closeFuture ??= _close();
  }

  Future<void> _requestCancellation() async {
    await _channel.cancelSession(_snapshot.sessionId);
  }

  Future<void> _close() async {
    if (!_snapshot.isTerminal) {
      await cancel();
    }
    await _driveFuture;
    await _channel.closeSession(_snapshot.sessionId);
    _snapshot = SteganographyAndroidMediaSessionSnapshot(
      sessionId: _snapshot.sessionId,
      state: SteganographyMediaSessionState.closed,
      sequence: _snapshot.sequence,
      decodedFrames: _snapshot.decodedFrames,
      processedBytes: _snapshot.processedBytes,
      sourceBytes: _snapshot.sourceBytes,
      detailCode: 'android-media-session-closed',
      maximumObservedFrameBytes: _snapshot.maximumObservedFrameBytes,
      durationMicros: _snapshot.durationMicros,
      recoveredTransportHandle: null,
    );
    await _closeProgress();
  }

  Future<void> _drive() async {
    try {
      _emitProgress(_snapshot);
      while (!_snapshot.isTerminal) {
        await Future<void>.delayed(_pollInterval);
        final next = await _channel.pollSession(_snapshot.sessionId);
        if (next.sessionId != _snapshot.sessionId ||
            next.sequence < _snapshot.sequence ||
            next.decodedFrames < _snapshot.decodedFrames ||
            next.processedBytes < _snapshot.processedBytes ||
            next.sourceBytes != _snapshot.sourceBytes ||
            _observedFrameBytesDecreased(next)) {
          throw const SteganographyAndroidMediaException(
            'android-media-session-protocol-error',
          );
        }
        if (next.sequence > _snapshot.sequence) {
          _emitProgress(next);
        }
        _snapshot = next;
      }
      _completeFromTerminalSnapshot();
    } on Object catch (error, stackTrace) {
      if (!_completion.isCompleted) {
        _completion.completeError(error, stackTrace);
      }
    } finally {
      await _closeProgress();
    }
  }

  bool _observedFrameBytesDecreased(
    SteganographyAndroidMediaSessionSnapshot next,
  ) {
    final previousBytes = _snapshot.maximumObservedFrameBytes;
    final nextBytes = next.maximumObservedFrameBytes;
    return previousBytes != null &&
        (nextBytes == null || nextBytes < previousBytes);
  }

  void _emitProgress(SteganographyAndroidMediaSessionSnapshot snapshot) {
    if (_progressClosed) return;
    _progressController.add(
      SteganographyMediaProgress(
        sequence: snapshot.sequence,
        phase: SteganographyMediaProgressPhase.decoding,
        completedUnits: snapshot.decodedFrames,
        processedBytes: snapshot.processedBytes,
        estimatedTotalBytes: snapshot.sourceBytes,
        detailCode: snapshot.detailCode,
      ),
    );
  }

  void _completeFromTerminalSnapshot() {
    if (_completion.isCompleted) return;
    switch (_snapshot.state) {
      case SteganographyMediaSessionState.succeeded:
        _completion.complete(terminalResult(_snapshot));
      case SteganographyMediaSessionState.cancelled:
      case SteganographyMediaSessionState.cancelling:
        _completion.completeError(
          SteganographyMediaSessionCancelledException(
            detailCode: _snapshot.detailCode == 'android-media-deadline-expired'
                ? 'media-session-deadline-expired'
                : 'media-session-cancelled',
          ),
        );
      case SteganographyMediaSessionState.failed:
      case SteganographyMediaSessionState.closed:
        _completion.completeError(
          SteganographyAndroidMediaException(_snapshot.detailCode),
        );
      case SteganographyMediaSessionState.running:
        throw StateError('Android media session is not terminal.');
    }
  }

  Future<void> _closeProgress() async {
    if (_progressClosed) return;
    _progressClosed = true;
    await _progressController.close();
  }
}
