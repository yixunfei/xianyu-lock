import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _formatTests();
  _admissionTests();
  _streamTests();
}

SecureCommunicationArtifact _artifact({
  String kind = 'message',
  int role = 2,
}) => SecureCommunicationArtifact(
  kind: kind,
  generation: Uint8List.fromList(List.filled(16, 3)),
  senderRole: role,
  slot: 15,
  bytes: Uint8List.fromList([0, 255, 1, 254]),
);

void _formatTests() {
  test(
    'rejects duplicate keys including escaped spellings and valid last value',
    () {
      final source = utf8.decode(_artifact().encode());
      for (final prefix in ['"version":0,', r'"vers\u0069on":1,']) {
        expect(
          () => SecureCommunicationArtifact.decodeText(
            '{$prefix${source.substring(1)}',
          ),
          throwsFormatException,
        );
      }
    },
  );
  test(
    'rejects unknown fields, malformed UTF-8, truncation and trailing data',
    () {
      final source = utf8.decode(_artifact().encode());
      for (final text in [
        '{"extra":1,${source.substring(1)}',
        source.substring(0, source.length - 1),
        '$source{}',
        source.replaceFirst('"message"', r'"\ud800"'),
        source.replaceFirst('"message"', '[]'),
        source.replaceFirst('"version":1', '"version":1.0'),
        source.replaceFirst('"version":1', '"version":true'),
      ]) {
        expect(
          () => SecureCommunicationArtifact.decodeText(text),
          throwsFormatException,
        );
      }
      expect(
        () => SecureCommunicationArtifact.decode(Uint8List.fromList([0xff])),
        throwsFormatException,
      );
    },
  );
  test('only canonical padded Base64url is accepted', () {
    final object =
        jsonDecode(utf8.decode(_artifact().encode())) as Map<String, dynamic>;
    for (final encoded in [
      'AP8B/g==',
      'AP8B_g',
      'AP8B_h==',
      'AP8B_g%3D%3D',
      'AP8B_g==\n',
    ]) {
      object['ciphertext'] = encoded;
      expect(
        () => SecureCommunicationArtifact.decodeText(jsonEncode(object)),
        throwsFormatException,
      );
    }
  });
  test('field order and JSON whitespace do not change exact ciphertext', () {
    final artifact = _artifact();
    final object =
        jsonDecode(utf8.decode(artifact.encode())) as Map<String, dynamic>;
    final reordered = Map.fromEntries(object.entries.toList().reversed);
    final decoded = SecureCommunicationArtifact.decodeText(
      const JsonEncoder.withIndent('  ').convert(reordered),
    );
    expect(decoded.encode(), artifact.encode());
    expect(() => decoded.bytes[0] = 1, throwsUnsupportedError);
    expect(() => decoded.generation[0] = 1, throwsUnsupportedError);
  });
  test('bounded text rejects byte overflow before protocol admission', () {
    expect(
      () => SecureCommunicationArtifact.decodeText(
        ' ' * (SecureCommunicationArtifact.maximumFileBytes + 1),
      ),
      throwsFormatException,
    );
    expect(
      () => SecureCommunicationArtifact.decodeText(
        '\u0800' * (SecureCommunicationArtifact.maximumFileBytes ~/ 2),
      ),
      throwsFormatException,
    );
  });
}

void _admissionTests() {
  test(
    'file, pasted text and typed return run the same admission and receive',
    () async {
      final fixture = _ReceiverFixture();
      final artifact = _artifact();
      await fixture.receiver.acceptBytes(artifact.encode());
      await fixture.receiver.acceptText(utf8.decode(artifact.encode()));
      await fixture.receiver.accept(artifact);
      expect(fixture.probes, 3);
      expect(
        fixture.received.map((a) => a.bytes),
        everyElement(artifact.bytes),
      );
      expect(fixture.received, hasLength(3));
    },
  );
  test(
    'invalid text and wrong target have no admission or mutation side effects',
    () async {
      final fixture = _ReceiverFixture();
      await expectLater(
        fixture.receiver.acceptText('{}'),
        throwsFormatException,
      );
      await expectLater(
        fixture.receiver.accept(_artifact(role: 1)),
        throwsA(CommunicationOperationIssue.sessionMismatch),
      );
      expect(fixture.probes, 0);
      expect(fixture.received, isEmpty);
    },
  );
  test(
    'target is checked again after asynchronous runtime revalidation',
    () async {
      final fixture = _ReceiverFixture();
      fixture.onProbe = () =>
          fixture.generation = Uint8List.fromList(List.filled(16, 9));
      await expectLater(
        fixture.receiver.accept(_artifact()),
        throwsA(CommunicationOperationIssue.sessionMismatch),
      );
      expect(fixture.probes, 1);
      expect(fixture.received, isEmpty);
    },
  );
  test('recovery barrier prevents message and snapshot from bypassing pending command', () async {
    final fixture = _ReceiverFixture()..recovery = true;
    for (final artifact in [
      _artifact(),
      _artifact(kind: 'snapshot', role: 1),
    ]) {
      await expectLater(
        fixture.receiver.accept(artifact),
        throwsA(CommunicationOperationIssue.recoveryRequired),
      );
    }
    expect(fixture.received, isEmpty);
  });
  test('fresh recipient accepts only initiator invitations and no automatic session selection', () {
    const target = CommunicationArtifactTarget(
      role: 1,
      hasSession: false,
      hasPeerInvitation: false,
      recoveryRequired: false,
    );
    target.validate(_artifact(kind: 'invitation', role: 1));
    expect(
      () => target.validate(_artifact(kind: 'invitation')),
      throwsA(CommunicationOperationIssue.sessionMismatch),
    );
    expect(
      () => target.validate(_artifact()),
      throwsA(CommunicationOperationIssue.sessionMismatch),
    );
  });
}

void _streamTests() {
  test(
    'recovery reader enforces its smaller limit before copying a chunk',
    () async {
      await expectLater(
        readCommunicationArtifactStream(
          Stream.fromIterable([
            [1, 2, 3],
            [4, 5, 6],
          ]),
          isCurrent: () => true,
          maximumBytes: 5,
        ),
        throwsFormatException,
      );
      expect(
        await readCommunicationArtifactStream(
          Stream.value([1, 2, 3]),
          isCurrent: () => true,
          maximumBytes: 3,
        ),
        [1, 2, 3],
      );
    },
  );
  test('slow drip is stopped by total budget and cancels the source', () async {
    var cancelled = false;
    final controller = StreamController<List<int>>(
      onCancel: () => cancelled = true,
    );
    final drip = Timer.periodic(
      const Duration(milliseconds: 5),
      (_) => controller.add([32]),
    );
    try {
      await expectLater(
        readCommunicationArtifactStream(
          controller.stream,
          isCurrent: () => true,
          idleTimeout: const Duration(milliseconds: 40),
          totalTimeout: const Duration(milliseconds: 80),
        ),
        throwsA(isA<TimeoutException>()),
      );
      expect(cancelled, isTrue);
    } finally {
      drip.cancel();
      await controller.close();
    }
  }, timeout: const Timeout(Duration(seconds: 5)));
  test(
    'stream overrun, idle timeout and revoked final chunk are bounded',
    () async {
      await expectLater(
        readCommunicationArtifactStream(
          Stream.value(
            Uint8List(SecureCommunicationArtifact.maximumFileBytes + 1),
          ),
          isCurrent: () => true,
        ),
        throwsFormatException,
      );
      final controller = StreamController<List<int>>();
      await expectLater(
        readCommunicationArtifactStream(
          controller.stream,
          isCurrent: () => true,
          idleTimeout: const Duration(milliseconds: 20),
        ),
        throwsA(isA<TimeoutException>()),
      );
      await controller.close();
      await expectLater(
        readCommunicationArtifactStream(
          const Stream.empty(),
          isCurrent: () => false,
        ),
        throwsA(CommunicationOperationIssue.cancelled),
      );
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}

final class _ReceiverFixture {
  Uint8List generation = _artifact().generation;
  bool recovery = false;
  int probes = 0;
  void Function()? onProbe;
  final received = <SecureCommunicationArtifact>[];
  late final receiver = CommunicationArtifactReceiver(
    revalidate: () async {
      probes++;
      onProbe?.call();
    },
    receive: (artifact) async => received.add(artifact),
    target: () => CommunicationArtifactTarget(
      generation: generation,
      role: 1,
      hasSession: true,
      hasPeerInvitation: true,
      recoveryRequired: recovery,
    ),
  );
}
