import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_runner.dart';

import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_direct_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_lan_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_rendezvous_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_pairing_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_direct_panel.dart';

void main() {
  testWidgets('failed admission retries the same queued ciphertext once', (
    tester,
  ) async {
    final artifact = SecureCommunicationArtifact(
      kind: 'message',
      generation: Uint8List.fromList(List.filled(16, 1)),
      senderRole: 1,
      slot: 1,
      bytes: Uint8List.fromList([1, 2, 3]),
    );
    final endpoint = _Endpoint()..incoming = artifact.encode();
    var checks = 0;
    final received = <SecureCommunicationArtifact>[];
    await tester.pumpWidget(
      _page(
        (_) async => endpoint,
        [],
        prepareReceive: (_) async {
          if (++checks == 1) throw StateError('not ready');
        },
        onReceive: (value, dispatch) async {
          dispatch();
          received.add(value);
        },
      ),
    );
    await _open(tester);
    for (final label in ['Receive queued ciphertext', 'Retry reception']) {
      await tester.ensureVisible(find.text(label));
      await tester.tap(find.text(label));
      await tester.pumpAndSettle();
    }
    expect(checks, 2);
    expect(endpoint.takes, 1);
    expect(received.single.encode(), artifact.encode());
    await tester.pumpWidget(const SizedBox());
  });
  _dispatchFailureTest();
  _drainAndCloseTests();
  _candidateConfigurationTests();
  _endpointOwnershipTests();
  _rendezvousTests();
  _relaySelectionTests();
  _relayOwnershipTests();
}

void _drainAndCloseTests() {
  testWidgets(
    'expiry preserves active transfer and close requires explicit confirmation',
    (tester) async {
      final endpoint = _Endpoint()..sendBarrier = Completer<void>();
      final installed = <SecureTransportAdapter?>[];
      SecureTransportAdapter? current;
      await tester.pumpWidget(
        _page(
          (_) async => endpoint,
          installed,
          onConfigured: (next) async {
            final previous = current;
            current = next;
            if (previous is SecureTransportClosable) {
              await (previous as SecureTransportClosable).close();
            }
            installed.add(next);
          },
        ),
      );
      await _open(tester);
      final peer = find.widgetWithText(
        TextField,
        'Paste this session peer’s offer',
      );
      await tester.ensureVisible(peer);
      await tester.enterText(peer, 'signed-peer');
      final verify = find.text('Verify peer and test reachability');
      await tester.ensureVisible(verify);
      await tester.tap(verify);
      await tester.pumpAndSettle();
      final adapter = installed.whereType<SecureTransportAdapter>().last;
      final send = adapter.sendExact(
        capsule: OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3])),
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.direct,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(minutes: 5),
        idleTimeout: const Duration(minutes: 4),
      );
      // Observe cancellation immediately to avoid an unhandled asynchronous error.
      final cancelled = expectLater(
        send,
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await tester.pump(const Duration(seconds: 121));
      expect(endpoint.closed, isFalse);
      expect(endpoint.sends, 1);
      final close = find.text('Close endpoint');
      await tester.ensureVisible(close);
      await tester.tap(close);
      await tester.pumpAndSettle();
      expect(find.text('Interrupt the active transfer?'), findsOneWidget);
      final keep = find.widgetWithText(TextButton, 'Keep transferring');
      expect(tester.widget<TextButton>(keep).autofocus, isTrue);
      await tester.tap(keep);
      await tester.pumpAndSettle();
      expect(endpoint.closed, isFalse);
      await tester.tap(close);
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(FilledButton, 'Close endpoint'));
      await tester.pumpAndSettle();
      await cancelled;
      expect(endpoint.closed, isTrue);
      endpoint.sendBarrier!.complete();
      await tester.pumpWidget(const SizedBox());
    },
  );
}

void _relaySelectionTests() {
  for (final timeout in [false, true]) {
    testWidgets('probe failure offers explicit relay (timeout: $timeout)', (
      tester,
    ) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(360, 900);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final endpoint = _Endpoint()
        ..probeError = timeout ? TimeoutException('probe') : StateError('NAT');
      var selections = 0;
      await tester.pumpWidget(
        _page(
          (_) async => endpoint,
          [],
          // The product owner reports and consumes operation errors.
          run: (action) async {
            try {
              await action();
            } on Object {
              // Match the owning page's error-reporting boundary.
            }
          },
          onSelectRelay: () => selections++,
        ),
      );
      await _open(tester);
      await _verify(tester);
      expect(endpoint.closed, isTrue);
      expect(selections, 0);
      expect(find.textContaining('Direct connection failed'), findsOneWidget);
      final select = find.byKey(
        const ValueKey('communication_direct_select_relay'),
      );
      await tester.ensureVisible(select);
      await tester.tap(select);
      await tester.pumpAndSettle();
      expect(selections, 1);
      expect(endpoint.sends, 0);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    }, timeout: const Timeout(Duration(seconds: 15)));
  }

  testWidgets('invalid peer offer does not suggest a transport bypass', (
    tester,
  ) async {
    final endpoint = _Endpoint()..failVerify = true;
    await tester.pumpWidget(
      _page((_) async => endpoint, [], onSelectRelay: () => fail('selected')),
    );
    await _open(tester);
    await _verify(tester);
    expect(endpoint.closed, isTrue);
    expect(
      find.textContaining('Peer offer verification failed'),
      findsOneWidget,
    );
    expect(find.text('Select HTTPS relay'), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });
}

void _relayOwnershipTests() {
  for (final cleanupFails in [false, true]) {
    testWidgets('relay selection waits for current cleanup ($cleanupFails)', (
      tester,
    ) async {
      final cleanup = Completer<void>();
      var current = true;
      final endpoint = _Endpoint()..failProbe = true;
      await tester.pumpWidget(
        _page(
          (_) async => endpoint,
          [],
          isCurrent: () => current,
          onConfigured: (_) => cleanup.future,
          onSelectRelay: () => fail('stale or failed cleanup selected relay'),
        ),
      );
      await _open(tester);
      await _verify(tester);
      expect(find.text('Select HTTPS relay'), findsNothing);
      if (cleanupFails) {
        cleanup.completeError(StateError('cleanup failed'));
      } else {
        current = false;
        cleanup.complete();
      }
      await tester.pumpAndSettle();
      expect(find.text('Select HTTPS relay'), findsNothing);
      if (cleanupFails) {
        expect(
          find.text(
            'Direct closed; reopen communication before configuring a route.',
          ),
          findsOneWidget,
        );
      }
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    });
  }

  testWidgets('revocation before relay click prevents selection', (
    tester,
  ) async {
    var current = true;
    await tester.pumpWidget(
      _page(
        (_) async => _Endpoint()..failProbe = true,
        [],
        isCurrent: () => current,
        onSelectRelay: () => fail('revoked session selected relay'),
      ),
    );
    await _open(tester);
    await _verify(tester);
    final select = find.text('Select HTTPS relay');
    await tester.ensureVisible(select);
    current = false;
    await tester.tap(select);
    await tester.pump();
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox());
  });
}

Future<void> _verify(WidgetTester tester) async {
  final peer = find.widgetWithText(
    TextField,
    'Paste this session peer’s offer',
  );
  await tester.ensureVisible(peer);
  await tester.enterText(peer, 'signed-peer');
  final verify = find.text('Verify peer and test reachability');
  await tester.ensureVisible(verify);
  await tester.tap(verify);
  await tester.pump();
  await tester.pump();
}

void _endpointOwnershipTests() {
  testWidgets('late direct endpoint is closed after background suspension', (
    tester,
  ) async {
    final pending = Completer<CommunicationDirectEndpoint>();
    final endpoint = _Endpoint();
    final installed = <SecureTransportAdapter?>[];
    await tester.pumpWidget(_page((_) => pending.future, installed));
    await _open(tester);
    _sendLifecycle(tester, AppLifecycleState.inactive);
    _sendLifecycle(tester, AppLifecycleState.hidden);
    _sendLifecycle(tester, AppLifecycleState.paused);
    await tester.pump();
    pending.complete(endpoint);
    await tester.pump();
    await tester.pump();
    expect(endpoint.closed, isTrue);
    expect(installed.whereType<SecureTransportAdapter>(), isEmpty);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets(
    'failed reachability probe closes the uninstalled direct adapter',
    (tester) async {
      final endpoint = _Endpoint()..failProbe = true;
      final installed = <SecureTransportAdapter?>[];
      await tester.pumpWidget(_page((_) async => endpoint, installed));
      await _open(tester);
      await tester.pump();
      final peer = find.widgetWithText(
        TextField,
        'Paste this session peer’s offer',
      );
      await tester.ensureVisible(peer);
      await tester.enterText(peer, 'signed-peer');
      final verify = find.text('Verify peer and test reachability');
      await tester.ensureVisible(verify);
      await tester.tap(verify);
      await tester.pump();
      await tester.pump();
      expect(endpoint.closed, isTrue);
      expect(installed.whereType<SecureTransportAdapter>(), isEmpty);
      expect(installed, contains(null));
      await tester.pumpWidget(const SizedBox());
    },
  );
}

void _rendezvousTests() {
  testWidgets('rendezvous publishes and verifies the exact peer offer', (
    tester,
  ) async {
    final port = _RendezvousPort();
    final installed = <SecureTransportAdapter?>[];
    await tester.pumpWidget(
      _page((_) async => _Endpoint(), installed, rendezvousPort: port),
    );
    await _open(tester);
    await tester.ensureVisible(find.text('Create rendezvous room'));
    await tester.tap(find.text('Create rendezvous room'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Publish local offer'));
    await tester.tap(find.text('Publish local offer'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Wait and verify peer offer'));
    await tester.tap(find.text('Wait and verify peer offer'));
    await tester.pumpAndSettle();
    expect(port.published, orderedEquals(utf8.encode('signed-local')));
    await tester.ensureVisible(find.text('Close rendezvous room'));
    await tester.tap(find.text('Close rendezvous room'));
    await tester.pumpAndSettle();
    expect(installed.last, isNotNull);
    expect(installed.whereType<SecureTransportAdapter>(), hasLength(1));
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('rendezvous can be configured with an explicit pinned service', (
    tester,
  ) async {
    final installed = <SecureTransportAdapter?>[];
    await tester.pumpWidget(_page((_) async => _Endpoint(), installed));
    await _open(tester);
    await tester.ensureVisible(find.text('Rendezvous exchange'));
    await tester.tap(find.text('Rendezvous exchange'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Configure rendezvous service'));
    await tester.tap(find.text('Configure rendezvous service'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));
    await tester.enterText(
      find.byKey(const ValueKey('rendezvous_endpoint')),
      'https://rendezvous.example/v1',
    );
    await tester.enterText(
      find.byKey(const ValueKey('rendezvous_certificate')),
      _localhostCertificate,
    );
    await tester.tap(
      find.byKey(const ValueKey('rendezvous_configure_confirm')),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('Create rendezvous room'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });
}

void _sendLifecycle(WidgetTester tester, AppLifecycleState state) {
  tester.binding.handleAppLifecycleStateChanged(state);
}

void _candidateConfigurationTests() {
  testWidgets(
    'candidate controls pass only explicitly selected sources at 360px',
    (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(360, 900);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      CommunicationDirectConfiguration? captured;
      await tester.pumpWidget(
        _page((configuration) async {
          captured = configuration;
          return _Endpoint();
        }, []),
      );
      await tester.tap(find.text('Internet direct (QUIC)'));
      await tester.pumpAndSettle();
      final dropdown = find.byType(
        DropdownButtonFormField<CommunicationDirectAddressMode>,
      );
      await tester.ensureVisible(dropdown);
      await tester.tap(dropdown);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Multiple candidate routes').last);
      await tester.pumpAndSettle();
      await tester.enterText(
        find.widgetWithText(TextField, 'Advertised public IP:port'),
        '8.8.8.8:4433',
      );
      await tester.enterText(
        find.byKey(const ValueKey('direct_stun_candidates')),
        '1.1.1.1:3478\n9.9.9.9:3478',
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Local listen IP:port'),
        '192.168.1.10:4433',
      );
      await tester.ensureVisible(find.text('Open for 2 minutes'));
      await tester.tap(find.text('Open for 2 minutes'));
      await tester.pump();
      expect(captured!.mode, CommunicationDirectAddressMode.candidates);
      expect(captured!.advertisedAddress, '8.8.8.8:4433');
      expect(captured!.explicitStunServers, ['1.1.1.1:3478', '9.9.9.9:3478']);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets('close during candidate probing cannot install a late route', (
    tester,
  ) async {
    final barrier = Completer<void>();
    final endpoint = _Endpoint()..probeBarrier = barrier;
    final installed = <SecureTransportAdapter?>[];
    await tester.pumpWidget(_page((_) async => endpoint, installed));
    await _open(tester);
    final peer = find.widgetWithText(
      TextField,
      'Paste this session peer’s offer',
    );
    await tester.ensureVisible(peer);
    await tester.enterText(peer, 'signed-candidates');
    final verify = find.text('Verify peer and test reachability');
    await tester.ensureVisible(verify);
    await tester.tap(verify);
    await tester.pump();
    await tester.ensureVisible(find.text('Close endpoint'));
    await tester.tap(find.text('Close endpoint'));
    await tester.pump();
    expect(endpoint.closed, isTrue);
    barrier.complete();
    await tester.pump();
    await tester.pump();
    expect(installed.whereType<SecureTransportAdapter>(), isEmpty);
    await tester.pumpWidget(const SizedBox());
  });
}

const _localhostCertificate = '''-----BEGIN CERTIFICATE-----
MIIC2TCCAcGgAwIBAgIIN8TioM3m1jEwDQYJKoZIhvcNAQELBQAwFDESMBAGA1UE
AxMJbG9jYWxob3N0MB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowFDES
MBAGA1UEAxMJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAs6rhmD0GkkMHukfLzyy/6Mj0eEBj/O8f+O8efLXS5MPReo23GNwEGl0X37Be
5MkGccHlcUyFTJ7/0vdP/0AM8laB1Y53WkGmaM5sqB+b914AA95P3/2JVHJkXhX0
Qa4sc0nmzFvfgm/CYTcZ0todtAgAwGEY0J1V3fe9tKrUO0mOjo6ecrWNFc7pG0e7
UYldr4bypjHcWUt81Zt/NHpaHEEpin3uIVdTUjpgRz1kldZsfU3ZaMhTzeeBnEXG
xQ7SvdE9tgvpxqZv7do4qJuQyvozqAJD6QXvoJRHj5Z4qxDwa5uRN8ZBr3BIqsIe
I54NYw8U1ytYaINEzhQScAfDVQIDAQABoy8wLTAaBgNVHREEEzARgglsb2NhbGhv
c3SHBH8AAAEwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEABOKO
orW7ZHCCyZT9DitCxsGpnxXTw/utO21PEDcLRmuNKdmOxGM9e9QhGEFEDc+TrZHh
jsIXbIexlc0AmHD/ZK5TfhEedQDd86N9ryVEuzGx7jepTVagJkle6kP2XxpEXHs8
V2LIHjIZjsYYfhowtkY+pYM3IPzBLA0WWfhfgjZnPs+y10B2JX/rQgMoCL8xfkzi
6msP4OT7RL69eDbFpakHkZ1YKH8xIolA3O0kUOn/h77PYlv+NXu7jIaNpYy166Re
GbDCU6LkYThulRlYqndtxAA+jR0HYKaIvraZeLBIJVIzgm4ZR8AoSFPE9su2lLAP
eE5yD96f0U1VOXjZ7w==
-----END CERTIFICATE-----''';

Widget _page(
  CommunicationDirectFactory factory,
  List<SecureTransportAdapter?> installed, {
  CommunicationRendezvousPort? rendezvousPort,
  VoidCallback? onSelectRelay,
  bool Function()? isCurrent,
  Future<void> Function(Future<void> Function())? run,
  Future<void> Function(SecureTransportAdapter?)? onConfigured,
  Future<void> Function(SecureCommunicationArtifact)? prepareReceive,
  Future<void> Function(SecureCommunicationArtifact, VoidCallback)? onReceive,
}) => MaterialApp(
  home: Scaffold(
    body: SingleChildScrollView(
      child: SecureCommunicationDirectPanel(
        enabled: true,
        isCurrent: isCurrent ?? () => true,
        admission: _Admission(),
        generation: Uint8List.fromList(List.filled(16, 1)),
        run: run ?? (action) => action(),
        onConfigured:
            onConfigured ??
            (adapter) async {
              installed.add(adapter);
            },
        prepareReceive: prepareReceive ?? (_) async {},
        onReceive:
            onReceive ??
            (_, dispatch) async {
              dispatch();
            },
        factory: factory,
        rendezvousPort: rendezvousPort,
        onSelectRelay: onSelectRelay,
      ),
    ),
  ),
);

Future<void> _open(WidgetTester tester) async {
  await tester.tap(find.text('Internet direct (QUIC)'));
  await tester.pumpAndSettle();
  final address = find.widgetWithText(TextField, 'Advertised public IP:port');
  await tester.enterText(address, '8.8.8.8:4433');
  await tester.enterText(
    find.widgetWithText(TextField, 'Local listen IP:port'),
    '192.168.1.10:4433',
  );
  final open = find.text('Open for 2 minutes');
  await tester.ensureVisible(open);
  await tester.tap(open);
  await tester.pump();
}

class _Admission implements SecureCommunicationDurableAdmissionHandle {
  _Admission()
    : _facts = SecureCommunicationDurablePairingFacts.fromNative(
        identityGeneration: 1,
        certificateSerial: 1,
        invitationId: Uint8List.fromList(List.filled(16, 1)),
        invitationDigest: Uint8List.fromList(List.filled(32, 2)),
        admissionId: Uint8List.fromList(List.filled(16, 3)),
        keyPackageReference: Uint8List.fromList(List.filled(32, 4)),
        keyPackageHash: Uint8List.fromList(List.filled(32, 5)),
        rootPublicKey: Uint8List.fromList(List.filled(32, 6)),
        certificateHash: Uint8List.fromList(List.filled(32, 7)),
        mlsLeafSignaturePublicKey: Uint8List.fromList(List.filled(32, 8)),
        bindingDigest: Uint8List.fromList(List.generate(32, (i) => i + 1)),
        suiteId: 3,
        trustMethod: 2,
        handleKind: 2,
        verificationFlags: 63,
      );

  final SecureCommunicationDurablePairingFacts _facts;
  @override
  SecureCommunicationDurablePairingFacts get facts => _facts;
  @override
  void dispose() {}
}

final class _RendezvousPort implements CommunicationRendezvousPort {
  CommunicationRendezvousRoom? room;
  Uint8List? published;

  @override
  Future<CommunicationRendezvousRoom> createRoom({
    required Uint8List bindingDigest,
    Duration lifetime = const Duration(seconds: 120),
  }) async {
    room = CommunicationRendezvousRoom(
      endpoint: Uri.parse('https://rendezvous.example/v1'),
      route: base64Url
          .encode(Uint8List.fromList(List.filled(16, 4)))
          .replaceAll('=', ''),
      creatorToken: base64Url
          .encode(Uint8List.fromList(List.filled(32, 5)))
          .replaceAll('=', ''),
      peerToken: base64Url
          .encode(Uint8List.fromList(List.filled(32, 6)))
          .replaceAll('=', ''),
      bindingDigest: bindingDigest,
      expiresAt: DateTime.now().add(lifetime),
      creator: true,
    );
    return room!;
  }

  @override
  Future<void> publishOffer(
    CommunicationRendezvousRoom room,
    Uint8List signedOffer,
  ) async {
    published = Uint8List.fromList(signedOffer);
  }

  @override
  Future<Uint8List?> readPeerOffer(
    CommunicationRendezvousRoom room, {
    Duration timeout = const Duration(seconds: 15),
    Future<void>? cancellation,
  }) async => Uint8List.fromList(utf8.encode('signed-peer'));

  @override
  Future<Uint8List> waitForPeerOffer(
    CommunicationRendezvousRoom room, {
    Duration timeout = const Duration(seconds: 30),
    Future<void>? cancellation,
  }) async => Uint8List.fromList(utf8.encode('signed-peer'));

  @override
  Future<void> closeRoom(CommunicationRendezvousRoom room) async {}

  @override
  void close() {}

  @override
  void cancelPending() {}
}

class _Endpoint implements CommunicationDirectEndpoint {
  bool closed = false;
  Completer<void>? sendBarrier;
  Completer<void>? probeBarrier;
  bool failProbe = false;
  bool failVerify = false;
  Object? probeError;
  int sends = 0;
  @override
  String get connectionCode => 'signed-local';
  @override
  Future<Uint8List> rendezvousBinding() async =>
      Uint8List.fromList(List<int>.generate(32, (index) => index + 1));
  @override
  Future<CommunicationDirectStatus> status() async =>
      const CommunicationDirectStatus(
        queued: 0,
        remaining: Duration(seconds: 120),
      );
  @override
  Future<void> verifyPeer(String peerCode) async {
    if (failVerify) throw StateError('Invalid signature.');
  }

  @override
  Future<void> probePeer(String peerCode) async {
    await probeBarrier?.future;
    if (probeError != null) throw probeError!;
    if (failProbe) throw StateError('Not reachable.');
  }

  @override
  Future<void> sendExactWithProgress(
    Uint8List bytes,
    String peerCode, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  }) async {
    sends++;
    await sendBarrier?.future;
  }

  @override
  Future<void> cancelSend(
    String peerCode, {
    required String operationId,
  }) async {}
  int takes = 0;
  Uint8List? incoming;
  @override
  Future<Uint8List?> take() async {
    takes++;
    final bytes = incoming;
    incoming = null;
    return bytes;
  }

  @override
  void close() {
    closed = true;
  }
}

void _dispatchFailureTest() {
  testWidgets(
    'failure before dispatch retries but an uncertain dispatch does not replay',
    (tester) async {
      final artifact = SecureCommunicationArtifact(
        kind: 'message',
        generation: Uint8List.fromList(List.filled(16, 1)),
        senderRole: 1,
        slot: 1,
        bytes: Uint8List.fromList([1, 2, 3]),
      );
      final endpoint = _Endpoint()..incoming = artifact.encode();
      var attempts = 0;
      await tester.pumpWidget(
        _page(
          (_) async => endpoint,
          [],
          onReceive: (value, dispatch) async {
            if (++attempts >= 2) dispatch();
            if (attempts == 2) {
              throw const SecureCommunicationDurableJobFailure(
                operation:
                    SecureCommunicationDurableJobOperation.applicationReceive,
                status: SecureCommunicationDurableJobStatus.failed,
                errorCode: 1,
                commitOutcome: SecureCommunicationCommitOutcome.notCommitted,
              );
            }
            throw StateError('failed');
          },
        ),
      );
      await _open(tester);
      for (final label in [
        'Receive queued ciphertext',
        'Retry reception',
        'Retry reception',
        'Receive queued ciphertext',
      ]) {
        await tester.ensureVisible(find.text(label));
        await tester.tap(find.text(label));
        await tester.pumpAndSettle();
      }
      expect(attempts, 3);
      expect(endpoint.takes, 2);
      await tester.pumpWidget(const SizedBox());
    },
  );
}
