import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_lan_panel.dart';

import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';

void main() {
  if (Platform.isWindows) _panelTests();
  _endpointOwnershipTests();
  _receptionTests();
  _inputRejectionTests();
}

void _endpointOwnershipTests() {
  test(
    'late endpoint creation after cancellation is closed and never adopted',
    () async {
      final ready = Completer<CommunicationLanEndpoint>();
      final created = Completer<void>();
      final endpoint = _Endpoint();
      final controller = _controller(
        factory: (_) {
          created.complete();
          return ready.future;
        },
      );
      final start = controller.start('127.0.0.1:0');
      final rejected = expectLater(
        start,
        throwsA(CommunicationOperationIssue.cancelled),
      );
      await created.future;
      controller.stop();
      ready.complete(endpoint);
      await rejected;
      expect(controller.open, isFalse);
      expect(endpoint.closed, isTrue);
      controller.dispose();
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );

  test(
    'retry sends exactly the existing ciphertext without a protocol mutation',
    () async {
      final endpoint = _Endpoint();
      var receptions = 0;
      final controller = _controller(
        endpoint: endpoint,
        receive: (_) async {
          receptions++;
        },
      );
      await controller.start('127.0.0.1:0');
      final artifact = _artifact();
      endpoint.failSend = true;
      await expectLater(
        controller.send(artifact, 'peer'),
        throwsA(isA<CommunicationLanException>()),
      );
      endpoint.failSend = false;
      await controller.send(artifact, 'peer');
      expect(endpoint.sent, hasLength(2));
      expect(endpoint.sent[0], artifact.encode());
      expect(endpoint.sent[1], artifact.encode());
      expect(receptions, 0);
      controller.dispose();
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}

void _receptionTests() {
  test(
    'invalid peer status preserves local endpoint and queued message',
    () async {
      final endpoint = _Endpoint()..incoming = _artifact().encode();
      final controller = _controller(endpoint: endpoint);
      await controller.start('127.0.0.1:0');
      expect(
        () => controller.status(peerCode: 'invalid'),
        throwsFormatException,
      );
      expect(controller.status()?.queued, 1);
      expect(endpoint.closed, isFalse);
      await controller.receiveNext();
      expect(endpoint.takes, 1);
      controller.dispose();
    },
  );
  test('receive is explicit and retains the same artifact after a failed native prompt', () async {
    final endpoint = _Endpoint()..incoming = _artifact().encode();
    var fail = true;
    final received = <SecureCommunicationArtifact>[];
    final controller = _controller(
      endpoint: endpoint,
      receive: (value) async {
        received.add(value);
        if (fail) throw CommunicationOperationIssue.cancelled;
      },
    );
    await controller.start('127.0.0.1:0');
    controller.status();
    expect(received, isEmpty);
    await expectLater(
      controller.receiveNext(),
      throwsA(CommunicationOperationIssue.cancelled),
    );
    expect(controller.pending, isTrue);
    expect(endpoint.takes, 1);
    fail = false;
    await controller.receiveNext();
    expect(received[0], same(received[1]));
    expect(controller.pending, isFalse);
    expect(endpoint.takes, 1);
    controller.dispose();
  }, timeout: const Timeout(Duration(seconds: 5)));

  test('revocation before queue consumption and concurrent operations have no side effects', () async {
    final endpoint = _Endpoint()..incoming = _artifact().encode();
    var active = true;
    final wait = Completer<void>();
    var pause = false;
    final controller = _controller(
      endpoint: endpoint,
      isCurrent: () => active,
      revalidate: () async {
        if (pause) await wait.future;
      },
    );
    await controller.start('127.0.0.1:0');
    pause = true;
    final receive = controller.receiveNext();
    final rejected = expectLater(
      receive,
      throwsA(CommunicationOperationIssue.cancelled),
    );
    await expectLater(
      controller.discover(),
      throwsA(isA<CommunicationLanException>()),
    );
    active = false;
    controller.stop();
    wait.complete();
    await rejected;
    expect(endpoint.takes, 0);
    expect(endpoint.closed, isTrue);
    controller.dispose();
  }, timeout: const Timeout(Duration(seconds: 5)));
}

void _inputRejectionTests() {
  test(
    'malformed input and snapshots never reach the communication receiver',
    () async {
      final endpoint = _Endpoint()..incoming = Uint8List.fromList([0xff]);
      var received = 0;
      final controller = _controller(
        endpoint: endpoint,
        receive: (_) async {
          received++;
        },
      );
      await controller.start('127.0.0.1:0');
      await expectLater(controller.receiveNext(), throwsFormatException);
      endpoint.incoming = _artifact(kind: 'snapshot').encode();
      await expectLater(
        controller.receiveNext(),
        throwsA(isA<CommunicationLanException>()),
      );
      await expectLater(
        controller.send(_artifact(kind: 'snapshot'), 'peer'),
        throwsA(isA<CommunicationLanException>()),
      );
      expect(received, 0);
      expect(endpoint.sent, isEmpty);
      expect(controller.pending, isFalse);
      controller.dispose();
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}

CommunicationLanController _controller({
  CommunicationLanFactory? factory,
  _Endpoint? endpoint,
  Future<void> Function(SecureCommunicationArtifact)? receive,
  bool Function()? isCurrent,
  Future<void> Function()? revalidate,
}) => CommunicationLanController(
  factory: factory ?? (_) async => endpoint ?? _Endpoint(),
  revalidate: revalidate ?? () async {},
  receive: receive ?? (_) async {},
  isCurrent: isCurrent ?? () => true,
);

SecureCommunicationArtifact _artifact({String kind = 'message'}) =>
    SecureCommunicationArtifact(
      kind: kind,
      generation: Uint8List.fromList(List.filled(16, 1)),
      senderRole: 1,
      slot: 1,
      bytes: Uint8List.fromList([7, 9, 11]),
    );

class _Endpoint implements CommunicationLanEndpoint {
  bool closed = false;
  bool failSend = false;
  int takes = 0;
  Uint8List? incoming;
  final sent = <Uint8List>[];
  @override
  String get connectionCode => 'test connection code';
  @override
  void close() {
    closed = true;
  }

  @override
  Future<void> discover() async {}
  @override
  Future<void> sendExact(Uint8List ciphertext, String peerCode) async {
    sent.add(Uint8List.fromList(ciphertext));
    if (failSend) throw const CommunicationLanException(12);
  }

  @override
  CommunicationLanStatus status({String? peerCode}) => peerCode == 'invalid'
      ? throw const FormatException()
      : CommunicationLanStatus(
          queued: incoming == null ? 0 : 1,
          remaining: const Duration(seconds: 120),
          discovering: false,
          matchingPeers: 0,
        );
  @override
  Uint8List? take() {
    takes++;
    final value = incoming;
    incoming = null;
    return value;
  }
}

void _panelTests() {
  for (final dispose in [true, false]) {
    testWidgets('polls end when the listener or panel closes ($dispose)', (
      tester,
    ) async {
      final controller = _controller();
      addTearDown(controller.dispose);
      await controller.start('127.0.0.1:0');
      final done = Completer<void>();
      var changes = 0;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: SecureCommunicationLanPanel(
                controller: controller,
                enabled: true,
                outgoing: null,
                run: (action) => done.future,
                onCompleted: (_) {},
                onPeerChanged: (_) {
                  changes++;
                },
              ),
            ),
          ),
        ),
      );
      final check = find.text('Check connection information');
      await tester.ensureVisible(check);
      await tester.tap(check);
      await tester.pump();
      if (dispose) await tester.pumpWidget(const SizedBox());
      done.complete();
      await tester.pump();
      if (dispose) {
        expect(changes, 0);
      } else {
        expect(changes, 1);
        final stop = find.byKey(const ValueKey('communication_lan_stop'));
        await tester.ensureVisible(stop);
        await tester.tap(stop);
        await tester.pump();
        expect(changes, 2);
        await tester.pump(const Duration(seconds: 3));
        expect(changes, 2);
      }
    });
  }
}
