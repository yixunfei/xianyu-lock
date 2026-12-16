import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/platform_media/android_media_capability_reporter.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const channel = MethodChannel('test/steganography-android-media');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  _registerCapabilityAndProbeTests(channel, messenger);
  _registerAnalysisSessionTests(channel, messenger);
  _registerEmbedSessionTest(channel, messenger);
  _registerRevealSessionTest(channel, messenger);
}

void _registerCapabilityAndProbeTests(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  test('reports only implemented robust-video operations', () async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'getCapabilities');
      _expectBaseRequest(call.arguments);
      return _capabilities();
    });
    final client = _client(channel);

    final capabilities = await client.inspectCapabilities();
    final reported =
        await SteganographyAndroidMediaCapabilityReporter(channel: client)
            .inspect(
              SteganographyPlatformCapabilityRequest(
                platform: SteganographyRuntimePlatform.android,
              ),
            );

    expect(capabilities.supportsInputDecode, isTrue);
    expect(capabilities.supportsOutputStack, isTrue);
    expect(reported.codecId, SteganographyCarrierCodecId.robustMp4LumaQimV1);
    expect(reported.supports(SteganographyCarrierOperation.capacity), isTrue);
    expect(reported.supports(SteganographyCarrierOperation.embed), isTrue);
    expect(reported.supports(SteganographyCarrierOperation.reveal), isFalse);
    expect(reported.supports(SteganographyCarrierOperation.sanitize), isFalse);
    expect(reported.maximumPayloadBytes, 64 * 1024);
    expect(reported.outputProfileIds.single.value, 'mp4-h264-yuv420-aac-v1');
  });

  test('probes by URI and forwards every streaming budget', () async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'probe');
      final arguments = call.arguments! as Map<Object?, Object?>;
      _expectSourceRequest(arguments);
      return _admittedProbe();
    });

    final result = await _client(channel).probe(_source());

    expect(result.isAdmitted, isTrue);
    expect(result.facts!.videoMime, 'video/avc');
    expect(result.facts!.sourceBytes, 4096);
    expect(result.facts!.outputStackAvailable, isTrue);
  });

  test('rejects extra or malformed native response fields', () async {
    messenger.setMockMethodCallHandler(channel, (_) async {
      return <String, Object?>{..._capabilities(), 'unexpected': true};
    });

    await expectLater(
      _client(channel).inspectCapabilities(),
      throwsA(
        isA<SteganographyAndroidMediaException>().having(
          (error) => error.detailCode,
          'detailCode',
          'android-media-protocol-error',
        ),
      ),
    );
  });

  test('rejects internally inconsistent capability claims', () async {
    messenger.setMockMethodCallHandler(channel, (_) async {
      return <String, Object?>{..._capabilities(), 'available': false};
    });

    await expectLater(
      _client(channel).inspectCapabilities(),
      throwsA(
        isA<SteganographyAndroidMediaException>().having(
          (error) => error.detailCode,
          'detailCode',
          'android-media-protocol-error',
        ),
      ),
    );
  });
}

void _registerEmbedSessionTest(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  test('starts robust embed with bounded opaque native inputs', () async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      final arguments = call.arguments! as Map<Object?, Object?>;
      switch (call.method) {
        case 'startEmbed':
          _expectEmbedRequest(arguments);
          return _session(
            state: 'succeeded',
            sequence: 1,
            decodedFrames: 240,
            processedBytes: 4096,
            maximumObservedFrameBytes: 460800,
            durationMicros: 10_000_000,
            detailCode: 'android-media-embed-complete',
          );
        case 'closeSession':
          return _acknowledgement('closed');
      }
      throw MissingPluginException();
    });
    final cancellation = SteganographyMediaCancellationController();
    final session = await _client(channel).openEmbed(
      _source(),
      SteganographyAndroidMediaEmbedInput(
        sinkUri: Uri.parse('content://test/output.mp4'),
        locatorKeyHandle: 17,
        robustSessionId: Uint8List.fromList(List<int>.filled(16, 3)),
        locatorDescriptor: Uint8List.fromList(List<int>.filled(23, 5)),
        transportBlock: Uint8List.fromList(<int>[7, 11, 13]),
      ),
      cancellation: cancellation.token,
    );

    expect((await session.completion).decodedFrames, 240);
    await session.close();
  });
}

void _registerRevealSessionTest(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  test(
    'returns only an opaque recovered handle for native verification',
    () async {
      messenger.setMockMethodCallHandler(channel, (call) async {
        final arguments = call.arguments! as Map<Object?, Object?>;
        switch (call.method) {
          case 'startReveal':
            _expectRevealRequest(arguments);
            return _session(
              state: 'succeeded',
              sequence: 1,
              decodedFrames: 240,
              processedBytes: 4096,
              maximumObservedFrameBytes: 460800,
              durationMicros: 10_000_000,
              detailCode: 'android-media-reveal-recovered',
              recoveredTransportHandle: 23,
            );
          case 'closeSession':
            return _acknowledgement('closed');
        }
        throw MissingPluginException();
      });
      final cancellation = SteganographyMediaCancellationController();
      final session = await _client(channel).openReveal(
        _source(),
        SteganographyAndroidMediaRevealInput(locatorKeyHandle: 17),
        cancellation: cancellation.token,
      );

      final report = await session.completion;
      expect(report.recoveredTransportHandle, 23);
      await session.close();
    },
  );
}

void _registerAnalysisSessionTests(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  _registerSuccessfulAnalysisSessionTest(channel, messenger);
  _registerCancelledAnalysisSessionTest(channel, messenger);
  _registerDeadlineAnalysisSessionTest(channel, messenger);
  _registerAnalysisChannelFailureTest(channel, messenger);
}

void _registerSuccessfulAnalysisSessionTest(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  test(
    'streams monotonic progress and closes after successful decode',
    () async {
      var polls = 0;
      var closes = 0;
      messenger.setMockMethodCallHandler(channel, (call) async {
        final arguments = call.arguments! as Map<Object?, Object?>;
        switch (call.method) {
          case 'startAnalysis':
            _expectSourceRequest(arguments);
            return _session(state: 'running', sequence: 0);
          case 'pollSession':
            _expectSessionRequest(arguments);
            polls += 1;
            return polls == 1
                ? _session(
                    state: 'running',
                    sequence: 2,
                    decodedFrames: 1,
                    processedBytes: 100,
                  )
                : _session(
                    state: 'succeeded',
                    sequence: 4,
                    decodedFrames: 2,
                    processedBytes: 200,
                    maximumObservedFrameBytes: 460800,
                    durationMicros: 10_000_000,
                    detailCode: 'android-media-analysis-complete',
                  );
          case 'closeSession':
            _expectSessionRequest(arguments);
            closes += 1;
            return _acknowledgement('closed');
        }
        throw MissingPluginException();
      });
      final cancellation = SteganographyMediaCancellationController();
      final session = await _client(channel)
          .openAnalysis(_source(), cancellation: cancellation.token);
      final observed = <SteganographyMediaProgress>[];
      final subscription = session.progress.listen(observed.add);

      final report = await session.completion;
      await session.close();
      await session.close();
      await subscription.cancel();

      expect(report.decodedFrames, 2);
      expect(report.maximumObservedFrameBytes, 460800);
      expect(observed.map((item) => item.sequence), <int>[2, 4]);
      expect(observed.last.completedUnits, 2);
      expect(closes, 1);
      expect(session.state, SteganographyMediaSessionState.closed);
    },
  );
}

void _registerCancelledAnalysisSessionTest(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  test('propagates cooperative cancellation and closes native state', () async {
    var cancelled = false;
    messenger.setMockMethodCallHandler(channel, (call) async {
      final arguments = call.arguments! as Map<Object?, Object?>;
      switch (call.method) {
        case 'startAnalysis':
          return _session(state: 'running', sequence: 0);
        case 'cancelSession':
          _expectSessionRequest(arguments);
          cancelled = true;
          return _acknowledgement('cancelling');
        case 'pollSession':
          return _session(
            state: cancelled ? 'cancelled' : 'running',
            sequence: cancelled ? 2 : 1,
            detailCode: cancelled
                ? 'android-media-session-cancelled'
                : 'android-media-decoding',
          );
        case 'closeSession':
          return _acknowledgement('closed');
      }
      throw MissingPluginException();
    });
    final cancellation = SteganographyMediaCancellationController();
    final session = await _client(channel)
        .openAnalysis(_source(), cancellation: cancellation.token);

    cancellation.cancel();
    await expectLater(
      session.completion,
      throwsA(isA<SteganographyMediaSessionCancelledException>()),
    );
    await session.close();
    expect(cancelled, isTrue);
  });
}

void _registerDeadlineAnalysisSessionTest(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  test(
    'accepts a native session that reaches deadline before response',
    () async {
      messenger.setMockMethodCallHandler(channel, (call) async {
        switch (call.method) {
          case 'startAnalysis':
            return _session(
              state: 'cancelled',
              sequence: 1,
              detailCode: 'android-media-deadline-expired',
            );
          case 'closeSession':
            return _acknowledgement('closed');
        }
        throw MissingPluginException();
      });
      final cancellation = SteganographyMediaCancellationController();
      final session = await _client(channel)
          .openAnalysis(_source(), cancellation: cancellation.token);

      await expectLater(
        session.completion,
        throwsA(
          isA<SteganographyMediaSessionCancelledException>().having(
            (error) => error.detailCode,
            'detailCode',
            'media-session-deadline-expired',
          ),
        ),
      );
      await session.close();
    },
  );
}

void _registerAnalysisChannelFailureTest(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  test('maps required channel failures to a stable media exception', () async {
    messenger.setMockMethodCallHandler(channel, (_) async {
      throw PlatformException(code: 'source_unavailable');
    });
    final cancellation = SteganographyMediaCancellationController();

    await expectLater(
      _client(channel)
          .openAnalysis(_source(), cancellation: cancellation.token),
      throwsA(
        isA<SteganographyAndroidMediaException>().having(
          (error) => error.detailCode,
          'detailCode',
          'android-media-platform-channel-failed',
        ),
      ),
    );
  });
}

SteganographyAndroidMediaChannel _client(MethodChannel channel) {
  return SteganographyAndroidMediaChannel(
    channel: channel,
    pollInterval: const Duration(milliseconds: 1),
    requestIdFactory: () => '0123456789abcdef',
  );
}

SteganographyAndroidMediaSource _source() {
  return SteganographyAndroidMediaSource(
    uri: Uri.parse('content://test/video.mp4'),
    budget: SteganographyMediaSessionBudget(
      maxSourceBytes: 8192,
      maxOutputBytes: 8192,
      maxTemporaryBytes: 16384,
      maxDecodedFrameBytes: 1024 * 1024,
      maxInFlightFrames: 1,
      maxStructureEntries: 16,
      deadlineEpochMicros: 99_000_000,
    ),
  );
}

void _expectBaseRequest(Object? value) {
  final arguments = value! as Map<Object?, Object?>;
  expect(arguments.keys, <Object?>{
    'protocolVersion',
    'requestId',
    'deadlineEpochMicros',
  });
  expect(arguments['protocolVersion'], 1);
  expect(arguments['requestId'], '0123456789abcdef');
}

void _expectEmbedRequest(Map<Object?, Object?> arguments) {
  expect(arguments.keys, <Object?>{
    'protocolVersion',
    'requestId',
    'deadlineEpochMicros',
    'sourceUri',
    'maximumSourceBytes',
    'maximumStructureEntries',
    'maximumDecodedFrameBytes',
    'maximumInFlightFrames',
    'sinkUri',
    'maximumOutputBytes',
    'locatorKeyHandle',
    'robustSessionId',
    'locatorDescriptor',
    'transportBlock',
  });
  expect(arguments['sinkUri'], 'content://test/output.mp4');
  expect(arguments['maximumOutputBytes'], 8192);
  expect(arguments['locatorKeyHandle'], 17);
  expect((arguments['robustSessionId']! as Uint8List).length, 16);
  expect((arguments['locatorDescriptor']! as Uint8List).length, 23);
  expect(arguments['transportBlock'], Uint8List.fromList(<int>[7, 11, 13]));
}

void _expectRevealRequest(Map<Object?, Object?> arguments) {
  expect(arguments.keys, <Object?>{
    'protocolVersion',
    'requestId',
    'deadlineEpochMicros',
    'sourceUri',
    'maximumSourceBytes',
    'maximumStructureEntries',
    'maximumDecodedFrameBytes',
    'maximumInFlightFrames',
    'locatorKeyHandle',
  });
  expect(arguments['locatorKeyHandle'], 17);
}

void _expectSourceRequest(Map<Object?, Object?> arguments) {
  expect(arguments.keys, <Object?>{
    'protocolVersion',
    'requestId',
    'deadlineEpochMicros',
    'sourceUri',
    'maximumSourceBytes',
    'maximumStructureEntries',
    'maximumDecodedFrameBytes',
    'maximumInFlightFrames',
  });
  expect(arguments['sourceUri'], 'content://test/video.mp4');
  expect(arguments['maximumSourceBytes'], 8192);
  expect(arguments['maximumStructureEntries'], 16);
  expect(arguments['maximumDecodedFrameBytes'], 1024 * 1024);
  expect(arguments['maximumInFlightFrames'], 1);
}

void _expectSessionRequest(Map<Object?, Object?> arguments) {
  expect(arguments.keys, <Object?>{
    'protocolVersion',
    'requestId',
    'sessionId',
  });
  expect(arguments['sessionId'], 'session-01234567');
}

Map<String, Object?> _capabilities() => <String, Object?>{
  'protocolVersion': 1,
  'available': true,
  'extractorAvailable': true,
  'h264DecoderAvailable': true,
  'hevcDecoderAvailable': true,
  'h264EncoderAvailable': true,
  'aacEncoderAvailable': true,
  'mp4MuxerAvailable': true,
  'rustSignalAvailable': true,
  'maximumConcurrentSessions': 1,
  'maximumSourceBytes': 8 * 1024 * 1024 * 1024,
  'maximumDecodedFrameBytes': 24 * 1024 * 1024,
  'detailCode': 'android-media-stack-ready',
};

Map<String, Object?> _admittedProbe() => <String, Object?>{
  'protocolVersion': 1,
  'status': 'admitted',
  'detailCode': 'android-media-probe-admitted',
  'sourceBytes': 4096,
  'width': 640,
  'height': 480,
  'durationMicros': 10_000_000,
  'rotationDegrees': 0,
  'videoMime': 'video/avc',
  'audioMime': 'audio/mp4a-latm',
  'videoTrackIndex': 0,
  'audioTrackIndex': 1,
  'frameRate': 30,
  'inspectedStructureEntries': 3,
  'decoderAvailable': true,
  'outputStackAvailable': true,
};

Map<String, Object?> _session({
  required String state,
  required int sequence,
  int decodedFrames = 0,
  int processedBytes = 0,
  int? maximumObservedFrameBytes,
  int? durationMicros,
  String detailCode = 'android-media-decoding',
  int? recoveredTransportHandle,
}) => <String, Object?>{
  'protocolVersion': 1,
  'sessionId': 'session-01234567',
  'state': state,
  'sequence': sequence,
  'decodedFrames': decodedFrames,
  'processedBytes': processedBytes,
  'sourceBytes': 4096,
  'detailCode': detailCode,
  'maximumObservedFrameBytes': maximumObservedFrameBytes,
  'durationMicros': durationMicros,
  'recoveredTransportHandle': recoveredTransportHandle,
};

Map<String, Object?> _acknowledgement(String status) => <String, Object?>{
  'protocolVersion': 1,
  'sessionId': 'session-01234567',
  'status': status,
};
