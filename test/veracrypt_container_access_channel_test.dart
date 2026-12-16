import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/access/veracrypt_container_access.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/access/veracrypt_container_access_channel.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const channel = MethodChannel('test/veracrypt-container-access');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  _registerIdentityTest(channel, messenger);
  _registerChunkedIoTest(channel, messenger);
  _registerBoundaryTest(channel, messenger);
  _registerProtocolFailureTest(channel, messenger);
}

void _registerIdentityTest(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  test('negotiates and preserves the captured Windows identity', () async {
    final calls = <MethodCall>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      if (call.method == 'negotiate') return _capabilities(chunkBytes: 4);
      if (call.method == 'openExistingWritable') return _opened(length: 8);
      if (call.method == 'identity') return _identity();
      if (call.method == 'length') {
        return <String, Object?>{'protocolVersion': 1, 'length': 8};
      }
      if (call.method == 'close') return _closed();
      throw MissingPluginException();
    });
    final client = MethodChannelVeraCryptContainerAccess(channel: channel);

    final lease = await client.openExistingWritable(r'C:\vault\content.hc');

    expect(lease.absolutePath, r'C:\vault\content.hc');
    expect(
      lease.identity,
      const VeraCryptContainerIdentity(
        volumeSerial: '000000001234abcd',
        fileIndex: '00112233445566778899aabbccddeeff',
      ),
    );
    expect(await lease.length(), 8);
    final state = await lease.captureState();
    expect(state.identity, lease.identity);
    expect(state.length, 8);
    expect(state.modifiedMicrosUtc, 123456789);
    expect(await lease.verifyIdentity(), lease.identity);
    await lease.close();
    await lease.close();
    expect(calls.where((call) => call.method == 'close'), hasLength(1));
    expect(lease.isClosed, isTrue);
  });
}

void _registerChunkedIoTest(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  test(
    'chunks explicit-offset reads and writes without a shared cursor',
    () async {
      final reads = <Map<Object?, Object?>>[];
      final writes = <Map<Object?, Object?>>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        final arguments = call.arguments! as Map<Object?, Object?>;
        if (call.method == 'negotiate') return _capabilities(chunkBytes: 3);
        if (call.method == 'openExistingWritable') return _opened(length: 10);
        if (call.method == 'readAt') {
          reads.add(arguments);
          final offset = arguments['offset']! as int;
          final length = arguments['length']! as int;
          return <String, Object?>{
            'protocolVersion': 1,
            'bytes': Uint8List.fromList(
              List<int>.generate(length, (index) => offset + index),
            ),
          };
        }
        if (call.method == 'writeAt') {
          writes.add(arguments);
          return <String, Object?>{
            'protocolVersion': 1,
            'writtenBytes': (arguments['bytes']! as Uint8List).length,
          };
        }
        if (call.method == 'close') return _closed();
        throw MissingPluginException();
      });
      final lease = await MethodChannelVeraCryptContainerAccess(
        channel: channel,
      ).openExistingWritable(r'C:\vault\content.hc');

      expect(
        await lease.readAt(2, 7),
        Uint8List.fromList(<int>[2, 3, 4, 5, 6, 7, 8]),
      );
      await lease.writeAt(1, Uint8List.fromList(<int>[9, 8, 7, 6, 5, 4, 3]));

      expect(reads.map((call) => call['offset']), <int>[2, 5, 8]);
      expect(reads.map((call) => call['length']), <int>[3, 3, 1]);
      expect(writes.map((call) => call['offset']), <int>[1, 4, 7]);
      expect(writes.map((call) => (call['bytes']! as Uint8List).length), <int>[
        3,
        3,
        1,
      ]);
      await lease.close();
    },
  );
}

void _registerBoundaryTest(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  test('rejects boundary changes before invoking native writes', () async {
    var writeCalls = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'negotiate') return _capabilities(chunkBytes: 4);
      if (call.method == 'openExistingWritable') return _opened(length: 8);
      if (call.method == 'writeAt') writeCalls += 1;
      if (call.method == 'close') return _closed();
      return <String, Object?>{'protocolVersion': 1, 'writtenBytes': 0};
    });
    final lease = await MethodChannelVeraCryptContainerAccess(channel: channel)
        .openExistingWritable(r'C:\vault\content.hc');

    expect(
      () => lease.writeAt(7, Uint8List.fromList(<int>[1, 2])),
      throwsRangeError,
    );
    expect(() => lease.readAt(-1, 1), throwsRangeError);
    expect(writeCalls, 0);
    await lease.close();
    expect(() => lease.readAt(0, 1), throwsStateError);
  });
}

void _registerProtocolFailureTest(
  MethodChannel channel,
  TestDefaultBinaryMessenger messenger,
) {
  test('fails closed on malformed negotiation and native errors', () async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'negotiate') {
        return <String, Object?>{
          'protocolVersion': 3,
          'supported': true,
          'platform': 'windows',
          'maximumChunkBytes': 4,
          'identityKind': 'windows-volume-file-id-128',
        };
      }
      throw PlatformException(code: 'open_failed');
    });
    final client = MethodChannelVeraCryptContainerAccess(channel: channel);

    await expectLater(
      client.openExistingWritable(r'C:\vault\content.hc'),
      throwsA(
        isA<VeraCryptContainerAccessException>().having(
          (error) => error.code,
          'code',
          'protocol_error',
        ),
      ),
    );
  });
}

Map<String, Object?> _capabilities({required int chunkBytes}) =>
    <String, Object?>{
      'protocolVersion': 1,
      'supported': true,
      'platform': 'windows',
      'maximumChunkBytes': chunkBytes,
      'identityKind': 'windows-volume-file-id-128',
    };

Map<String, Object?> _opened({required int length}) => <String, Object?>{
  'protocolVersion': 1,
  'leaseId': '0123456789abcdef0123456789abcdef',
  'length': length,
  'volumeSerial': '000000001234abcd',
  'fileIndex': '00112233445566778899aabbccddeeff',
  'modifiedMicrosUtc': 123456789,
};

Map<String, Object?> _identity() => <String, Object?>{
  'protocolVersion': 1,
  'volumeSerial': '000000001234abcd',
  'fileIndex': '00112233445566778899aabbccddeeff',
  'length': 8,
  'modifiedMicrosUtc': 123456789,
};

Map<String, Object?> _closed() => <String, Object?>{
  'protocolVersion': 1,
  'wasOpen': true,
};
