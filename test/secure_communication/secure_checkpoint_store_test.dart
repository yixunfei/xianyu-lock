import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/persistence/secure_checkpoint_store.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const channel = MethodChannel('test/secure-communication-checkpoint');
final records = <String, Uint8List>{};
var delayCompletedWrite = false;
var failCompletedWrite = false;
var stallReads = false;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    records.clear();
    delayCompletedWrite = false;
    failCompletedWrite = false;
    stallReads = false;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          final arguments = (call.arguments! as Map<Object?, Object?>)
              .cast<String, Object?>();
          final storageKey = arguments['storageKey']! as String;
          if (call.method == 'read') {
            if (stallReads) {
              await Future<void>.delayed(const Duration(seconds: 1));
            }
            final current = records[storageKey];
            return current == null ? null : Uint8List.fromList(current);
          }
          if (call.method != 'compareAndWrite') {
            throw MissingPluginException(call.method);
          }
          final expectedPresent = arguments['expectedPresent']! as bool;
          final expected = arguments['expectedBytes'] as Uint8List?;
          final current = records[storageKey];
          if (expectedPresent != (current != null) ||
              (expectedPresent && !_bytesEqual(expected!, current!))) {
            return 'conflict';
          }
          records[storageKey] = Uint8List.fromList(
            arguments['valueBytes']! as Uint8List,
          );
          if (delayCompletedWrite) {
            await Future<void>.delayed(const Duration(milliseconds: 100));
          }
          if (failCompletedWrite) {
            throw PlatformException(code: 'response_lost');
          }
          return 'written';
        });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  _registerTestsPart1();
  _registerTestsPart2();
}

void _registerTestsPart1() {
  test('stores and replaces only an exact opaque journal', () async {
    final store = _store(channel);
    final committed = _journal(0x11);
    final next = _journal(0x22);

    expect(
      (await store.read()).status,
      SecureCommunicationCheckpointReadStatus.missing,
    );
    expect(
      await store.compareAndWrite(expected: null, replacement: committed),
      SecureCommunicationCheckpointWriteStatus.written,
    );
    expect(
      await store.compareAndWrite(expected: committed, replacement: next),
      SecureCommunicationCheckpointWriteStatus.written,
    );
    final read = await store.read();
    try {
      expect(read.status, SecureCommunicationCheckpointReadStatus.found);
      expect(read.bytes, orderedEquals(next));
      expect(identical(read.bytes, records[_storageKey]), isFalse);
    } finally {
      read.wipe();
    }
  });

  test('reports a stale exact expectation as conflict', () async {
    final store = _store(channel);
    final committed = _journal(0x31);
    final stale = _journal(0x32);
    final next = _journal(0x33);
    records[_storageKey] = Uint8List.fromList(committed);

    expect(
      await store.compareAndWrite(expected: stale, replacement: next),
      SecureCommunicationCheckpointWriteStatus.conflict,
    );
    expect(records[_storageKey], orderedEquals(committed));
  });

  test('fails closed on malformed platform bytes and invalid inputs', () async {
    final store = _store(channel);
    records[_storageKey] = Uint8List(111);
    expect(
      (await store.read()).status,
      SecureCommunicationCheckpointReadStatus.corrupt,
    );
    expect(
      () => store.compareAndWrite(expected: null, replacement: Uint8List(111)),
      throwsArgumentError,
    );
    expect(
      () => SecureCommunicationCheckpointStore(
        storageKeyHex: 'AA',
        channel: channel,
      ),
      throwsArgumentError,
    );
  });

  test('rejects and wipes an oversized typed platform response', () async {
    final oversized = Uint8List(193)..fillRange(0, 193, 0x5a);
    final store = SecureCommunicationCheckpointStore(
      storageKeyHex: _storageKey,
      channel: _DirectReadMethodChannel(oversized),
    );

    expect(
      (await store.read()).status,
      SecureCommunicationCheckpointReadStatus.corrupt,
    );
    expect(oversized, everyElement(0));
  });
}

void _registerTestsPart2() {
  test('reconciles a timed-out CAS that durably completed', () async {
    final store = _store(
      channel,
      callBudget: const Duration(milliseconds: 120),
    );
    final committed = _journal(0x41);
    delayCompletedWrite = true;

    final status = await store.compareAndWrite(
      expected: null,
      replacement: committed,
    );
    final read = await store.read();
    try {
      expect(records[_storageKey], orderedEquals(committed));
      expect(read.bytes, orderedEquals(committed));
      expect(status, SecureCommunicationCheckpointWriteStatus.written);
    } finally {
      read.wipe();
    }
  });

  test('keeps an unobservable timed-out CAS indeterminate', () async {
    final store = _store(
      channel,
      callBudget: const Duration(milliseconds: 120),
    );
    final committed = _journal(0x51);
    delayCompletedWrite = true;
    stallReads = true;

    expect(
      await store.compareAndWrite(expected: null, replacement: committed),
      SecureCommunicationCheckpointWriteStatus.indeterminate,
    );
  });

  test('reconciles a platform error raised after a durable write', () async {
    final store = _store(channel);
    final committed = _journal(0x61);
    failCompletedWrite = true;

    expect(
      await store.compareAndWrite(expected: null, replacement: committed),
      SecureCommunicationCheckpointWriteStatus.written,
    );
    expect(records[_storageKey], orderedEquals(committed));
  });
}

const String _storageKey =
    '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef';

SecureCommunicationCheckpointStore _store(
  MethodChannel channel, {
  Duration callBudget = const Duration(seconds: 1),
}) => SecureCommunicationCheckpointStore(
  storageKeyHex: _storageKey,
  channel: channel,
  callBudget: callBudget,
);

Uint8List _journal(int marker) => Uint8List.fromList(
  List<int>.generate(
    SecureCommunicationCheckpointStore.journalBytes,
    (index) => (marker + index) & 0xff,
    growable: false,
  ),
);

bool _bytesEqual(Uint8List left, Uint8List right) {
  if (left.length != right.length) {
    return false;
  }
  var difference = 0;
  for (var index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}

final class _DirectReadMethodChannel extends MethodChannel {
  _DirectReadMethodChannel(this.value) : super('test/direct-checkpoint-read');

  final Uint8List value;

  @override
  Future<T?> invokeMethod<T>(String method, [dynamic arguments]) async {
    if (method != 'read') {
      throw MissingPluginException(method);
    }
    return value as T;
  }
}
