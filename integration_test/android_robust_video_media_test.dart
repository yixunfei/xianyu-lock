import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/steganography/application/steganography_media_session_ports.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_android_media_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_media_session_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/platform_media/android_media_channel.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_robust_video_recovery.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('Android MediaCodec robust-video fixture round trip', (_) async {
    final input = File('${Directory.systemTemp.path}/cvt_robust_input.mp4');
    final output = File('${Directory.systemTemp.path}/cvt_robust_output.mp4');
    await _downloadFixture(input);
    if (await output.exists()) await output.delete();

    final transport = Uint8List(32)..fillRange(0, 32, 0xa7);
    final root = _deriveFixtureRoot('android-robust-video-key-v1');
    final locatorKey = CryptoNativeProtectedKey.deriveHkdfSha256Key(
      key: root.key,
      salt: Uint8List(0),
      info: Uint8List.fromList('android-robust-locator/v1'.codeUnits),
      outputLength: 32,
    );
    try {
      final channel = SteganographyAndroidMediaChannel();
      final source = await _source(input);
      final probe = await channel.probe(source);
      expect(probe.isAdmitted, isTrue, reason: probe.detailCode);

      await _embedFixture(channel, source, output, locatorKey, transport);
      expect(await output.length(), greaterThan(0));

      final revealSource = await _source(output);
      final reveal = await _revealFixture(
        channel,
        revealSource,
        locatorKey,
        transport,
      );
      expect(reveal.stats.authenticatedBytes, transport.length);
      expect(reveal.stats.inputFrames, greaterThanOrEqualTo(240));
      expect(reveal.stats.payloadObservedSymbols, greaterThan(0));

      await _expectWrongKeyFailure(channel, revealSource);
    } finally {
      transport.fillRange(0, transport.length, 0);
      locatorKey.dispose();
      root.key.dispose();
    }
  }, timeout: const Timeout(Duration(minutes: 12)));
}

const _fixtureUrl = String.fromEnvironment(
  'CVT_ANDROID_ROBUST_FIXTURE_URL',
  defaultValue: 'http://10.0.2.2:8765/input_h264_aac.mp4',
);
const _maximumFixtureBytes = 16 * 1024 * 1024;

Future<void> _downloadFixture(File destination) async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 15);
  IOSink? sink;
  try {
    final request = await client.getUrl(Uri.parse(_fixtureUrl));
    final response = await request.close().timeout(const Duration(seconds: 30));
    if (response.statusCode != HttpStatus.ok) {
      throw HttpException(
        'Fixture download returned HTTP ${response.statusCode}.',
        uri: Uri.parse(_fixtureUrl),
      );
    }
    if (response.contentLength > _maximumFixtureBytes) {
      throw StateError('Fixture exceeds $_maximumFixtureBytes bytes.');
    }

    if (await destination.exists()) await destination.delete();
    sink = destination.openWrite();
    var receivedBytes = 0;
    await for (final chunk in response) {
      receivedBytes += chunk.length;
      if (receivedBytes > _maximumFixtureBytes) {
        throw StateError('Fixture exceeds $_maximumFixtureBytes bytes.');
      }
      sink.add(chunk);
    }
    await sink.flush();
    await sink.close();
    sink = null;
    expect(receivedBytes, greaterThan(0), reason: destination.path);
  } finally {
    await sink?.close();
    client.close(force: true);
  }
}

CryptoNativeArgon2idKeyResult _deriveFixtureRoot(String label) {
  final keyFile = Uint8List.fromList(label.codeUnits);
  return CryptoNativeProtectedKey.deriveCryptoRootKey(
    credential: null,
    keyFileBytes: keyFile,
    salt: Uint8List.fromList('android-robust-salt'.codeUnits),
    context: Uint8List.fromList('android-robust-root/v1'.codeUnits),
    memoryKib: 32,
    iterations: 1,
    parallelism: 1,
    outputLength: 64,
  );
}

Future<SteganographyAndroidMediaSource> _source(File file) async {
  final length = await file.length();
  final deadline = DateTime.now()
      .add(const Duration(minutes: 10))
      .microsecondsSinceEpoch;
  return SteganographyAndroidMediaSource(
    uri: file.uri,
    budget: SteganographyMediaSessionBudget(
      maxSourceBytes: length + 1024,
      maxOutputBytes: 128 * 1024 * 1024,
      maxTemporaryBytes: 256 * 1024 * 1024,
      maxDecodedFrameBytes: 2 * 1024 * 1024,
      maxInFlightFrames: 1,
      maxStructureEntries: 16,
      deadlineEpochMicros: deadline,
    ),
  );
}

Future<void> _embedFixture(
  SteganographyAndroidMediaChannel channel,
  SteganographyAndroidMediaSource source,
  File output,
  CryptoNativeKeyHandle locatorKey,
  Uint8List transport,
) async {
  final cancellation = SteganographyMediaCancellationController();
  final session = await channel.openEmbed(
    source,
    SteganographyAndroidMediaEmbedInput(
      sinkUri: output.uri,
      locatorKeyHandle: locatorKey.handleForNativePlatformUse,
      robustSessionId: Uint8List(16)..fillRange(0, 16, 0x31),
      locatorDescriptor: Uint8List(23)..fillRange(0, 23, 0x42),
      transportBlock: transport,
    ),
    cancellation: cancellation.token,
  );
  try {
    final report = await session.completion.timeout(const Duration(minutes: 6));
    expect(report.decodedFrames, greaterThanOrEqualTo(240));
  } finally {
    await session.close();
  }
}

Future<CryptoNativeRobustVideoVerifiedResult<int>> _revealFixture(
  SteganographyAndroidMediaChannel channel,
  SteganographyAndroidMediaSource source,
  CryptoNativeKeyHandle locatorKey,
  Uint8List expectedTransport,
) async {
  final cancellation = SteganographyMediaCancellationController();
  final session = await channel.openReveal(
    source,
    SteganographyAndroidMediaRevealInput(
      locatorKeyHandle: locatorKey.handleForNativePlatformUse,
    ),
    cancellation: cancellation.token,
  );
  try {
    final report = await session.completion.timeout(const Duration(minutes: 6));
    return CryptoNativeRobustVideoRecovery.consume<int>(
      report.recoveredTransportHandle,
      (borrowedTransport) {
        if (!_constantTimeEquals(borrowedTransport, expectedTransport)) {
          throw StateError('Fixture transport verification failed.');
        }
        return borrowedTransport.length;
      },
    );
  } finally {
    await session.close();
  }
}

Future<void> _expectWrongKeyFailure(
  SteganographyAndroidMediaChannel channel,
  SteganographyAndroidMediaSource source,
) async {
  final wrongRoot = _deriveFixtureRoot('android-robust-video-wrong-key');
  final wrongKey = CryptoNativeProtectedKey.deriveHkdfSha256Key(
    key: wrongRoot.key,
    salt: Uint8List(0),
    info: Uint8List.fromList('android-robust-locator/v1'.codeUnits),
    outputLength: 32,
  );
  final cancellation = SteganographyMediaCancellationController();
  final session = await channel.openReveal(
    source,
    SteganographyAndroidMediaRevealInput(
      locatorKeyHandle: wrongKey.handleForNativePlatformUse,
    ),
    cancellation: cancellation.token,
  );
  try {
    await expectLater(
      session.completion,
      throwsA(
        isA<SteganographyAndroidMediaException>().having(
          (error) => error.detailCode,
          'detailCode',
          'android-media-payload-unavailable',
        ),
      ),
    );
  } finally {
    await session.close();
    wrongKey.dispose();
    wrongRoot.key.dispose();
  }
}

bool _constantTimeEquals(Uint8List left, Uint8List right) {
  var difference = left.length ^ right.length;
  final maximum = left.length > right.length ? left.length : right.length;
  for (var index = 0; index < maximum; index++) {
    final leftByte = index < left.length ? left[index] : 0;
    final rightByte = index < right.length ? right[index] : 0;
    difference |= leftByte ^ rightByte;
  }
  return difference == 0;
}
