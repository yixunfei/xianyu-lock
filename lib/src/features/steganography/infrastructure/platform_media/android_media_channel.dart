import 'dart:async';
import 'dart:math';

import 'package:flutter/services.dart';

import '../../application/steganography_android_media_ports.dart';
import '../../application/steganography_media_session_ports.dart';
import '../../domain/steganography_android_media_models.dart';
import 'android_media_analysis_session.dart';
import 'android_media_channel_protocol.dart';

final class SteganographyAndroidMediaChannel
    implements
        SteganographyAndroidMediaPort,
        SteganographyAndroidMediaSessionChannel {
  SteganographyAndroidMediaChannel({
    MethodChannel? channel,
    Duration pollInterval = const Duration(milliseconds: 25),
    String Function()? requestIdFactory,
  }) : _channel =
           channel ??
           const MethodChannel(SteganographyAndroidMediaProtocol.channelName),
       _pollInterval = pollInterval,
       _requestIdFactory = requestIdFactory ?? _secureRequestId {
    if (pollInterval <= Duration.zero) {
      throw ArgumentError.value(pollInterval, 'pollInterval');
    }
  }

  final MethodChannel _channel;
  final Duration _pollInterval;
  final String Function() _requestIdFactory;

  @override
  Future<SteganographyAndroidMediaCapabilities> inspectCapabilities({
    int? deadlineEpochMicros,
  }) async {
    try {
      final value = await _channel.invokeMethod<Object?>(
        'getCapabilities',
        _baseRequest(deadlineEpochMicros: deadlineEpochMicros),
      );
      return decodeAndroidMediaCapabilities(value);
    } on MissingPluginException {
      return SteganographyAndroidMediaCapabilities.unavailable(
        'android-media-plugin-unavailable',
      );
    } on PlatformException {
      return SteganographyAndroidMediaCapabilities.unavailable(
        'android-media-platform-channel-failed',
      );
    }
  }

  @override
  Future<SteganographyAndroidMediaProbeResult> probe(
    SteganographyAndroidMediaSource source,
  ) async {
    try {
      final value = await _channel.invokeMethod<Object?>(
        'probe',
        _sourceRequest(source),
      );
      return decodeAndroidMediaProbe(value);
    } on MissingPluginException {
      return _unavailableProbe('android-media-plugin-unavailable');
    } on PlatformException {
      return _unavailableProbe('android-media-platform-channel-failed');
    }
  }

  @override
  Future<
    SteganographyMediaOperationSession<SteganographyAndroidMediaStreamReport>
  >
  openAnalysis(
    SteganographyAndroidMediaSource source, {
    required SteganographyMediaCancellationToken cancellation,
  }) async {
    cancellation.throwIfCancellationRequested();
    final value = await _invokeRequired(
      'startAnalysis',
      _sourceRequest(source),
    );
    return _createSession(value, cancellation);
  }

  @override
  Future<
    SteganographyMediaOperationSession<SteganographyAndroidMediaStreamReport>
  >
  openEmbed(
    SteganographyAndroidMediaSource source,
    SteganographyAndroidMediaEmbedInput input, {
    required SteganographyMediaCancellationToken cancellation,
  }) async {
    cancellation.throwIfCancellationRequested();
    final value = await _invokeRequired('startEmbed', <String, Object?>{
      ..._sourceRequest(source),
      'sinkUri': input.sinkUri.toString(),
      'maximumOutputBytes': source.budget.maxOutputBytes,
      'locatorKeyHandle': input.locatorKeyHandle,
      'robustSessionId': input.robustSessionId,
      'locatorDescriptor': input.locatorDescriptor,
      'transportBlock': input.transportBlock,
    });
    return _createSession(value, cancellation);
  }

  @override
  Future<
    SteganographyMediaOperationSession<SteganographyAndroidMediaRevealReport>
  >
  openReveal(
    SteganographyAndroidMediaSource source,
    SteganographyAndroidMediaRevealInput input, {
    required SteganographyMediaCancellationToken cancellation,
  }) async {
    cancellation.throwIfCancellationRequested();
    final value = await _invokeRequired('startReveal', <String, Object?>{
      ..._sourceRequest(source),
      'locatorKeyHandle': input.locatorKeyHandle,
    });
    return _createRevealSession(value, cancellation);
  }

  SteganographyAndroidMediaPollingSession<SteganographyAndroidMediaStreamReport>
  _createSession(
    Object? value,
    SteganographyMediaCancellationToken cancellation,
  ) {
    final initial = decodeAndroidMediaSession(value);
    final session = SteganographyAndroidMediaPollingSession(
      this,
      initial: initial,
      pollInterval: _pollInterval,
      terminalResult: (snapshot) => snapshot.toReport(),
    );
    _bindCancellation(session, cancellation);
    return session;
  }

  SteganographyAndroidMediaPollingSession<SteganographyAndroidMediaRevealReport>
  _createRevealSession(
    Object? value,
    SteganographyMediaCancellationToken cancellation,
  ) {
    final initial = decodeAndroidMediaSession(value);
    final session = SteganographyAndroidMediaPollingSession(
      this,
      initial: initial,
      pollInterval: _pollInterval,
      terminalResult: (snapshot) => snapshot.toRevealReport(),
    );
    _bindCancellation(session, cancellation);
    return session;
  }

  void _bindCancellation<T>(
    SteganographyAndroidMediaPollingSession<T> session,
    SteganographyMediaCancellationToken cancellation,
  ) {
    final detach = cancellation.addListener(() {
      unawaited(session.cancel());
    });
    unawaited(
      session.completion.then<void>(
        (_) => detach(),
        onError: (Object _, StackTrace _) => detach(),
      ),
    );
  }

  @override
  Future<SteganographyAndroidMediaSessionSnapshot> pollSession(
    String sessionId,
  ) async {
    final value = await _invokeRequired(
      'pollSession',
      _sessionRequest(sessionId),
    );
    return decodeAndroidMediaSession(value);
  }

  @override
  Future<void> cancelSession(String sessionId) async {
    final value = await _invokeRequired(
      'cancelSession',
      _sessionRequest(sessionId),
    );
    validateAndroidMediaAcknowledgement(
      value,
      sessionId: sessionId,
      allowedStatuses: const <String>{'cancelling', 'cancelled', 'terminal'},
    );
  }

  @override
  Future<void> closeSession(String sessionId) async {
    final value = await _invokeRequired(
      'closeSession',
      _sessionRequest(sessionId),
    );
    validateAndroidMediaAcknowledgement(
      value,
      sessionId: sessionId,
      allowedStatuses: const <String>{'closed', 'alreadyClosed'},
    );
  }

  Map<String, Object?> _baseRequest({int? deadlineEpochMicros}) {
    return <String, Object?>{
      'protocolVersion': SteganographyAndroidMediaProtocol.version,
      'requestId': _requestIdFactory(),
      'deadlineEpochMicros': deadlineEpochMicros,
    };
  }

  Map<String, Object?> _sourceRequest(SteganographyAndroidMediaSource source) {
    return <String, Object?>{
      ..._baseRequest(deadlineEpochMicros: source.budget.deadlineEpochMicros),
      'sourceUri': source.uri.toString(),
      'maximumSourceBytes': source.budget.maxSourceBytes,
      'maximumStructureEntries': source.budget.maxStructureEntries,
      'maximumDecodedFrameBytes': source.budget.maxDecodedFrameBytes,
      'maximumInFlightFrames': source.budget.maxInFlightFrames,
    };
  }

  Map<String, Object?> _sessionRequest(String sessionId) {
    if (sessionId.isEmpty || sessionId.length > 96) {
      throw ArgumentError.value(sessionId, 'sessionId');
    }
    return <String, Object?>{
      'protocolVersion': SteganographyAndroidMediaProtocol.version,
      'requestId': _requestIdFactory(),
      'sessionId': sessionId,
    };
  }

  Future<Object?> _invokeRequired(
    String method,
    Map<String, Object?> arguments,
  ) async {
    try {
      return await _channel.invokeMethod<Object?>(method, arguments);
    } on MissingPluginException {
      throw const SteganographyAndroidMediaException(
        'android-media-plugin-unavailable',
      );
    } on PlatformException {
      throw const SteganographyAndroidMediaException(
        'android-media-platform-channel-failed',
      );
    }
  }
}

SteganographyAndroidMediaProbeResult _unavailableProbe(String detailCode) {
  return SteganographyAndroidMediaProbeResult(
    status: SteganographyAndroidMediaProbeStatus.unavailable,
    detailCode: detailCode,
    facts: null,
  );
}

String _secureRequestId() {
  final random = Random.secure();
  final bytes = List<int>.generate(16, (_) => random.nextInt(256));
  return bytes.map((value) => value.toRadixString(16).padLeft(2, '0')).join();
}
