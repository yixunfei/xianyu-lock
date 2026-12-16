import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/toolbox_secure_clipboard.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const channel = MethodChannel(
  'app.vocabulary.cipher_vault_toolbox/secure_clipboard_test',
);
late final TestDefaultBinaryMessenger messenger;
final clients = <ToolboxSecureClipboardClient>[];

ToolboxSecureClipboardClient createClient({
  ToolboxClipboardOrdinaryWriter? ordinaryWriter,
  ToolboxClipboardOrdinaryReader? ordinaryReader,
  Duration methodTimeout = const Duration(milliseconds: 100),
  Duration clearTimeout = const Duration(milliseconds: 100),
  Duration cancellationBarrier = const Duration(milliseconds: 20),
}) {
  final client = ToolboxSecureClipboardClient(
    channel: channel,
    ordinaryWriter: ordinaryWriter,
    ordinaryReader: ordinaryReader,
    methodTimeout: methodTimeout,
    clearTimeout: clearTimeout,
    cancellationBarrier: cancellationBarrier,
  );
  clients.add(client);
  return client;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() async {
    messenger.setMockMethodCallHandler(channel, null);
    for (final client in clients) {
      await client.dispose();
    }
    clients.clear();
  });

  _registerStrictUTF8PreflightCountsScalarsAndRejectsMalformedText();

  _registerRequestIDsAreRejectedBeforeTextReachesAnyWriter();

  _registerMissingOrMalformedCapabilityProtocolIsOrdinaryOnly();

  _registerSupportedSensitiveWriteNeverInvokesOrdinaryWriter();

  _registerNativeFailureAfterTextSubmissionIsIndeterminateWithNoRetry();

  _registerMalformedNativeWriteResponseIsIndeterminateWithNoRetry();

  _registerNativeIndeterminateCommitRetainsOwnershipForBoundedCleanup();

  _registerNewerNativeGenerationWinsAndStaleOwnershipIsQuarantined();

  _registerOrdinaryFallbackWritesOnlyThroughTheExplicitOrdinaryMethod();

  _registerOrdinaryFallbackTimeoutIsBoundedAndQuarantinesLateSuccess();

  _registerNewerOrdinaryGenerationWinsAndLateOlderCompletionIsQuarantined();

  _registerOrdinaryOwnershipReadAndClearWaitsAreBounded();

  _registerOrdinaryReadsStayBehindTheServiceBoundary();

  _registerInvalidTTLAndOversizedTextPerformZeroPlatformWork();

  _registerNativeClearSendsRequestIdentityAndParsesDedicatedResult();

  _registerTimedOutCapabilityProbeIsBoundedAndStaysOrdinaryOnly();
}

void _registerStrictUTF8PreflightCountsScalarsAndRejectsMalformedText() {
  test('strict UTF-8 preflight counts scalars and rejects malformed text', () {
    expect(validateClipboardTextResourceForTesting('Aé🔒'), 7);
    expect(
      () =>
          validateClipboardTextResourceForTesting(String.fromCharCode(0xd800)),
      throwsA(
        isA<ToolboxSecureClipboardException>().having(
          (error) => error.code,
          'code',
          ToolboxSecureClipboardErrorCode.malformedUnicode,
        ),
      ),
    );
    expect(
      () =>
          validateClipboardTextResourceForTesting('12345', maximumUtf8Bytes: 4),
      throwsA(
        isA<ToolboxSecureClipboardException>().having(
          (error) => error.code,
          'code',
          ToolboxSecureClipboardErrorCode.textTooLarge,
        ),
      ),
    );
  });
}

void _registerRequestIDsAreRejectedBeforeTextReachesAnyWriter() {
  test('request IDs are rejected before text reaches any writer', () async {
    var nativeCalls = 0;
    var ordinaryWrites = 0;
    messenger.setMockMethodCallHandler(channel, (_) async {
      nativeCalls += 1;
      return _writeResult('writtenWithPlatformHints');
    });
    final client = createClient(
      ordinaryWriter: (_) async => ordinaryWrites += 1,
    );
    const nativeCapabilities = ToolboxSecureClipboardCapabilities(
      platformHintsAvailable: true,
      nativeOrdinaryOwnedWriteAvailable: true,
      maximumTtlSeconds: 600,
      maximumUtf8Bytes: 256 * 1024,
    );
    const fallbackCapabilities =
        ToolboxSecureClipboardCapabilities.ordinaryFallback();
    final invalidIds = <String>[
      '',
      List<String>.filled(15, 'a').join(),
      List<String>.filled(129, 'a').join(),
      '${List<String>.filled(15, 'a').join()}!',
      List<String>.filled(16, 'é').join(),
    ];

    for (final requestId in invalidIds) {
      final sensitiveResult = await client.writeWithPlatformHints(
        text: 'must-not-cross-the-channel',
        ttl: const Duration(seconds: 30),
        requestId: requestId,
        capabilities: nativeCapabilities,
      );
      final ordinaryResult = await client.writeOrdinaryOwned(
        text: 'must-not-reach-the-writer',
        ttl: const Duration(seconds: 30),
        requestId: requestId,
        capabilities: fallbackCapabilities,
      );
      expect(
        sensitiveResult.status,
        ToolboxClipboardWriteStatus.knownNotWritten,
      );
      expect(
        ordinaryResult.status,
        ToolboxClipboardWriteStatus.knownNotWritten,
      );
    }
    expect(nativeCalls, 0);
    expect(ordinaryWrites, 0);

    final generated = client.createRequestId();
    expect(
      generated.length,
      inInclusiveRange(
        toolboxSecureClipboardMinimumRequestIdLength,
        toolboxSecureClipboardMaximumRequestIdLength,
      ),
    );
    expect(generated, matches(RegExp(r'^[A-Za-z0-9_-]+$')));
  });
}

void _registerMissingOrMalformedCapabilityProtocolIsOrdinaryOnly() {
  test('missing or malformed capability protocol is ordinary-only', () async {
    final missingClient = createClient();
    final missing = await missingClient.probeCapabilities();
    expect(missing.platformHintsAvailable, isFalse);
    expect(missing.nativeOrdinaryOwnedWriteAvailable, isFalse);

    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'getCapabilities');
      return <String, Object?>{
        'protocolVersion': 99,
        'sensitiveWriteAvailable': true,
        'ordinaryOwnedWriteAvailable': true,
        'maximumTtlSeconds': 600,
        'maximumUtf8Bytes': 256 * 1024,
      };
    });
    final malformedClient = createClient();
    final malformed = await malformedClient.probeCapabilities();
    expect(malformed.platformHintsAvailable, isFalse);
    expect(malformed.nativeOrdinaryOwnedWriteAvailable, isFalse);
  });
}

void _registerSupportedSensitiveWriteNeverInvokesOrdinaryWriter() {
  test('supported sensitive write never invokes ordinary writer', () async {
    var ordinaryWrites = 0;
    final calls = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      if (call.method == 'getCapabilities') {
        expect(
          Map<Object?, Object?>.from(call.arguments! as Map),
          <Object?, Object?>{'protocolVersion': 1},
        );
        return _capabilities(sensitive: true, nativeOrdinary: true);
      }
      if (call.method == 'copySensitive') {
        final arguments = Map<Object?, Object?>.from(call.arguments! as Map);
        expect(arguments.keys.toSet(), <Object?>{
          'protocolVersion',
          'requestId',
          'text',
          'ttlSeconds',
        });
        expect(arguments['text'], 'sensitive-value');
        return _writeResult('writtenWithPlatformHints');
      }
      fail('Unexpected method ${call.method}');
    });
    final client = createClient(
      ordinaryWriter: (_) async => ordinaryWrites += 1,
    );
    final capabilities = await client.probeCapabilities();
    final result = await client.writeWithPlatformHints(
      text: 'sensitive-value',
      ttl: const Duration(seconds: 30),
      requestId: client.createRequestId(),
      capabilities: capabilities,
    );

    expect(result.status, ToolboxClipboardWriteStatus.writtenWithPlatformHints);
    expect(result.ownership, isNotNull);
    expect(ordinaryWrites, 0);
    expect(calls, <String>['getCapabilities', 'copySensitive']);
  });
}

void _registerNativeFailureAfterTextSubmissionIsIndeterminateWithNoRetry() {
  test(
    'native failure after text submission is indeterminate with no retry',
    () async {
      var ordinaryWrites = 0;
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'copySensitive') {
          throw PlatformException(code: 'reply_lost');
        }
        return _capabilities(sensitive: true, nativeOrdinary: true);
      });
      final client = createClient(
        ordinaryWriter: (_) async => ordinaryWrites += 1,
      );
      final capabilities = await client.probeCapabilities();
      final result = await client.writeWithPlatformHints(
        text: 'do-not-retry',
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities: capabilities,
      );

      expect(result.status, ToolboxClipboardWriteStatus.indeterminate);
      expect(result.ownership, isNull);
      expect(ordinaryWrites, 0);
    },
  );
}

void _registerMalformedNativeWriteResponseIsIndeterminateWithNoRetry() {
  test(
    'malformed native write response is indeterminate with no retry',
    () async {
      var ordinaryWrites = 0;
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'copySensitive') {
          return <String, Object?>{
            'protocolVersion': 1,
            'status': 'writtenWithPlatformHints',
            'ownershipId': 'short',
            'cleanupScheduled': true,
          };
        }
        return _capabilities(sensitive: true, nativeOrdinary: true);
      });
      final client = createClient(
        ordinaryWriter: (_) async => ordinaryWrites += 1,
      );
      final capabilities = await client.probeCapabilities();
      final result = await client.writeWithPlatformHints(
        text: 'malformed-reply',
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities: capabilities,
      );

      expect(result.status, ToolboxClipboardWriteStatus.indeterminate);
      expect(ordinaryWrites, 0);
    },
  );
}

void _registerNativeIndeterminateCommitRetainsOwnershipForBoundedCleanup() {
  test(
    'native indeterminate commit retains ownership for bounded cleanup',
    () async {
      final calls = <MethodCall>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        if (call.method == 'copySensitive') {
          return _writeResult('indeterminate');
        }
        if (call.method == 'clearOwned') {
          final arguments = Map<Object?, Object?>.from(call.arguments! as Map);
          return <String, Object?>{
            'protocolVersion': 1,
            'status': 'cleared',
            'ownershipId': arguments['ownershipId']!,
          };
        }
        return _capabilities(sensitive: true, nativeOrdinary: true);
      });
      final client = createClient();
      final result = await client.writeWithPlatformHints(
        text: 'ambiguous-native-commit',
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities: const ToolboxSecureClipboardCapabilities(
          platformHintsAvailable: true,
          nativeOrdinaryOwnedWriteAvailable: true,
          maximumTtlSeconds: 600,
          maximumUtf8Bytes: 256 * 1024,
        ),
      );

      expect(result.status, ToolboxClipboardWriteStatus.indeterminate);
      expect(result.ownership, isNotNull);
      expect(result.cleanupScheduled, isTrue);
      await client.clearOwned(result.ownership!);
      expect(calls.map((call) => call.method), contains('clearOwned'));
    },
  );
}

void _registerNewerNativeGenerationWinsAndStaleOwnershipIsQuarantined() {
  test(
    'newer native generation wins and stale ownership is quarantined',
    () async {
      final firstReply = Completer<Object?>();
      final clearOwnershipIds = <String>[];
      var copyCalls = 0;
      final firstOwnershipId = List<String>.filled(43, 'a').join();
      final secondOwnershipId = List<String>.filled(43, 'b').join();
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'copySensitive') {
          copyCalls += 1;
          if (copyCalls == 1) {
            return firstReply.future;
          }
          return _writeResult(
            'writtenWithPlatformHints',
            ownershipId: secondOwnershipId,
          );
        }
        if (call.method == 'clearOwned') {
          final arguments = Map<Object?, Object?>.from(call.arguments! as Map);
          final ownershipId = arguments['ownershipId']! as String;
          clearOwnershipIds.add(ownershipId);
          return <String, Object?>{
            'protocolVersion': 1,
            'status': 'cleared',
            'ownershipId': ownershipId,
          };
        }
        return _capabilities(sensitive: true, nativeOrdinary: true);
      });
      final client = createClient();
      const capabilities = ToolboxSecureClipboardCapabilities(
        platformHintsAvailable: true,
        nativeOrdinaryOwnedWriteAvailable: true,
        maximumTtlSeconds: 600,
        maximumUtf8Bytes: 256 * 1024,
      );

      final older = client.writeWithPlatformHints(
        text: 'older-native',
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities: capabilities,
      );
      await Future<void>.delayed(Duration.zero);
      final newer = client.writeWithPlatformHints(
        text: 'newer-native',
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities: capabilities,
      );
      final newerResult = await newer;
      expect(
        newerResult.status,
        ToolboxClipboardWriteStatus.writtenWithPlatformHints,
      );

      firstReply.complete(
        _writeResult('writtenWithPlatformHints', ownershipId: firstOwnershipId),
      );
      final olderResult = await older;
      expect(olderResult.status, ToolboxClipboardWriteStatus.indeterminate);
      await _pumpEventQueue();
      expect(clearOwnershipIds, contains(firstOwnershipId));
      expect(clearOwnershipIds, isNot(contains(secondOwnershipId)));
    },
  );
}

void _registerOrdinaryFallbackWritesOnlyThroughTheExplicitOrdinaryMethod() {
  test(
    'ordinary fallback writes only through the explicit ordinary method',
    () async {
      final writes = <String>[];
      String? clipboardText;
      final client = createClient(
        ordinaryWriter: (text) async {
          writes.add(text);
          clipboardText = text;
        },
        ordinaryReader: () async => clipboardText,
      );
      final result = await client.writeOrdinaryOwned(
        text: 'explicit-fallback',
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities:
            const ToolboxSecureClipboardCapabilities.ordinaryFallback(),
      );

      expect(result.status, ToolboxClipboardWriteStatus.writtenOrdinary);
      expect(writes, <String>['explicit-fallback']);
      await client.clearOwned(result.ownership!);
      expect(writes, <String>['explicit-fallback', '']);
    },
  );
}

void _registerOrdinaryFallbackTimeoutIsBoundedAndQuarantinesLateSuccess() {
  test(
    'ordinary fallback timeout is bounded and quarantines late success',
    () async {
      final pendingWrite = Completer<void>();
      String? clipboardText;
      final writes = <String>[];
      final client = createClient(
        methodTimeout: const Duration(milliseconds: 20),
        clearTimeout: const Duration(milliseconds: 20),
        cancellationBarrier: const Duration(milliseconds: 20),
        ordinaryWriter: (text) async {
          writes.add(text);
          if (text.isEmpty) {
            clipboardText = '';
            return;
          }
          await pendingWrite.future;
          clipboardText = text;
        },
        ordinaryReader: () async => clipboardText,
      );

      final result = await client.writeOrdinaryOwned(
        text: 'late-sensitive-value',
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities:
            const ToolboxSecureClipboardCapabilities.ordinaryFallback(),
      );
      expect(result.status, ToolboxClipboardWriteStatus.indeterminate);
      expect(clipboardText, isNull);

      pendingWrite.complete();
      await _pumpEventQueue();
      expect(clipboardText, '');
      expect(writes, <String>['late-sensitive-value', '']);
    },
  );
}

void _registerNewerOrdinaryGenerationWinsAndLateOlderCompletionIsQuarantined() {
  test(
    'newer ordinary generation wins and late older completion is quarantined',
    () async {
      final firstWrite = Completer<void>();
      final secondWrite = Completer<void>();
      String? clipboardText;
      final client = createClient(
        ordinaryWriter: (text) async {
          if (text == 'first') {
            await firstWrite.future;
          } else if (text == 'second') {
            await secondWrite.future;
          }
          clipboardText = text;
        },
        ordinaryReader: () async => clipboardText,
      );
      const capabilities =
          ToolboxSecureClipboardCapabilities.ordinaryFallback();

      final older = client.writeOrdinaryOwned(
        text: 'first',
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities: capabilities,
      );
      await Future<void>.delayed(Duration.zero);
      final newer = client.writeOrdinaryOwned(
        text: 'second',
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities: capabilities,
      );
      secondWrite.complete();
      final newerResult = await newer;
      expect(newerResult.status, ToolboxClipboardWriteStatus.writtenOrdinary);
      expect(clipboardText, 'second');

      firstWrite.complete();
      final olderResult = await older;
      expect(olderResult.status, ToolboxClipboardWriteStatus.indeterminate);
      await _pumpEventQueue();
      expect(clipboardText, '');
    },
  );
}

void _registerOrdinaryOwnershipReadAndClearWaitsAreBounded() {
  test('ordinary ownership read and clear waits are bounded', () async {
    final neverRead = Completer<String?>();
    final readClient = createClient(
      clearTimeout: const Duration(milliseconds: 20),
      ordinaryWriter: (_) async {},
      ordinaryReader: () => neverRead.future,
    );
    final readResult = await readClient.writeOrdinaryOwned(
      text: 'read-timeout',
      ttl: const Duration(seconds: 30),
      requestId: readClient.createRequestId(),
      capabilities: const ToolboxSecureClipboardCapabilities.ordinaryFallback(),
    );
    await readClient.clearOwned(readResult.ownership!);

    final neverClear = Completer<void>();
    String? clipboardText;
    final clearClient = createClient(
      clearTimeout: const Duration(milliseconds: 20),
      ordinaryWriter: (text) async {
        if (text.isEmpty) {
          await neverClear.future;
        } else {
          clipboardText = text;
        }
      },
      ordinaryReader: () async => clipboardText,
    );
    final clearResult = await clearClient.writeOrdinaryOwned(
      text: 'clear-timeout',
      ttl: const Duration(seconds: 30),
      requestId: clearClient.createRequestId(),
      capabilities: const ToolboxSecureClipboardCapabilities.ordinaryFallback(),
    );
    await clearClient.clearOwned(clearResult.ownership!);
  });
}

void _registerOrdinaryReadsStayBehindTheServiceBoundary() {
  test('ordinary reads stay behind the service boundary', () async {
    var reads = 0;
    final client = createClient(
      ordinaryReader: () async {
        reads += 1;
        return 'artifact';
      },
    );
    expect(await client.readOrdinary(), 'artifact');
    expect(reads, 1);

    final timeoutClient = createClient(
      ordinaryReader: () => Future<String?>.delayed(
        const Duration(milliseconds: 50),
        () => 'late',
      ),
      methodTimeout: const Duration(milliseconds: 1),
    );
    await expectLater(
      timeoutClient.readOrdinary(),
      throwsA(isA<TimeoutException>()),
    );
  });
}

void _registerInvalidTTLAndOversizedTextPerformZeroPlatformWork() {
  test('invalid TTL and oversized text perform zero platform work', () async {
    var nativeCalls = 0;
    var ordinaryWrites = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      nativeCalls += 1;
      return _writeResult('writtenWithPlatformHints');
    });
    final client = createClient(
      ordinaryWriter: (_) async => ordinaryWrites += 1,
    );
    const capabilities = ToolboxSecureClipboardCapabilities(
      platformHintsAvailable: true,
      nativeOrdinaryOwnedWriteAvailable: true,
      maximumTtlSeconds: 600,
      maximumUtf8Bytes: 256 * 1024,
    );

    await expectLater(
      client.writeWithPlatformHints(
        text: 'value',
        ttl: const Duration(milliseconds: 1500),
        requestId: client.createRequestId(),
        capabilities: capabilities,
      ),
      throwsA(isA<ToolboxSecureClipboardException>()),
    );
    await expectLater(
      client.writeWithPlatformHints(
        text: List<String>.filled(256 * 1024 + 1, 'x').join(),
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities: capabilities,
      ),
      throwsA(isA<ToolboxSecureClipboardException>()),
    );
    expect(nativeCalls, 0);
    expect(ordinaryWrites, 0);
  });
}

void _registerNativeClearSendsRequestIdentityAndParsesDedicatedResult() {
  test(
    'native clear sends request identity and parses dedicated result',
    () async {
      Map<Object?, Object?>? clearArguments;
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'copySensitive') {
          return _writeResult('writtenWithPlatformHints');
        }
        if (call.method == 'clearOwned') {
          clearArguments = Map<Object?, Object?>.from(call.arguments! as Map);
          return <String, Object?>{
            'protocolVersion': 1,
            'status': 'cleared',
            'ownershipId': clearArguments!['ownershipId']!,
          };
        }
        return _capabilities(sensitive: true, nativeOrdinary: true);
      });
      final client = createClient();
      final capabilities = await client.probeCapabilities();
      final result = await client.writeWithPlatformHints(
        text: 'clear-me',
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities: capabilities,
      );
      await client.clearOwned(result.ownership!);

      expect(clearArguments, isNotNull);
      expect(clearArguments!.keys.toSet(), <Object?>{
        'protocolVersion',
        'requestId',
        'ownershipId',
      });
      expect(clearArguments!['requestId'], isA<String>());
    },
  );
}

void _registerTimedOutCapabilityProbeIsBoundedAndStaysOrdinaryOnly() {
  test(
    'timed-out capability probe is bounded and stays ordinary-only',
    () async {
      final never = Completer<Object?>();
      messenger.setMockMethodCallHandler(channel, (_) => never.future);
      final client = createClient();
      final capabilities = await client.probeCapabilities();
      expect(capabilities.platformHintsAvailable, isFalse);
      expect(capabilities.nativeOrdinaryOwnedWriteAvailable, isFalse);
    },
  );
}

Future<void> _pumpEventQueue() async {
  for (var index = 0; index < 5; index += 1) {
    await Future<void>.delayed(Duration.zero);
  }
}

Map<String, Object?> _capabilities({
  required bool sensitive,
  required bool nativeOrdinary,
}) {
  return <String, Object?>{
    'protocolVersion': 1,
    'sensitiveWriteAvailable': sensitive,
    'ordinaryOwnedWriteAvailable': nativeOrdinary,
    'maximumTtlSeconds': 600,
    'maximumUtf8Bytes': 256 * 1024,
  };
}

Map<String, Object?> _writeResult(String status, {String? ownershipId}) {
  return <String, Object?>{
    'protocolVersion': 1,
    'status': status,
    'ownershipId': ownershipId ?? List<String>.filled(43, 'a').join(),
    'cleanupScheduled': true,
  };
}
