import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';

import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_peer.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_session.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_ephemeral_controls.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'software_ephemeral_peer_support.dart';

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  _registerBoundaryTests();
  for (final listen in [false, true]) {
    testWidgets('port 65535 is accepted on ${listen ? 'listen' : 'connect'}', (
      tester,
    ) async {
      final transport = SimulatedTransport();
      final peer = _peer(1, transport);
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: SecureCommunicationEphemeralControls(
                peer: peer,
                admitted: true,
              ),
            ),
          ),
        ),
      );
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_host')),
        'peer.example',
      );
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_port')),
        '65535',
      );
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_connection_token')),
        '11111111111111111111111111111111',
      );
      final button = find.byKey(
        ValueKey(listen ? 'ephemeral_listen' : 'ephemeral_connect'),
      );
      await tester.ensureVisible(button);
      await tester.tap(button);
      await tester.pump();
      expect(transport.requestedPort, 65535);
      if (!listen) expect(transport.requestedHost, 'peer.example');
      peer.dispose();
      await tester.pumpWidget(const SizedBox());
    });
  }
  testWidgets(
    'invalid port is reported without revoking the admitted session',
    (tester) async {
      final transport = SimulatedTransport();
      final peer = _peer(1, transport);
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SecureCommunicationEphemeralControls(
              peer: peer,
              admitted: true,
            ),
          ),
        ),
      );
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_port')),
        'not-a-port',
      );
      await tester.tap(find.byKey(const ValueKey('ephemeral_listen')));
      await tester.pump();
      expect(peer.lifecycle.riskAcknowledged, isTrue);
      expect(peer.started, isFalse);
      peer.dispose();
    },
  );

  testWidgets(
    'connect path validates host and port bounds before opening a session',
    (tester) async {
      final peer = _peer(1, SimulatedTransport());
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SecureCommunicationEphemeralControls(
              peer: peer,
              admitted: true,
            ),
          ),
        ),
      );
      for (final value in ['0', '65536']) {
        await tester.enterText(
          find.byKey(const ValueKey('ephemeral_host')),
          'peer.example',
        );
        await tester.enterText(
          find.byKey(const ValueKey('ephemeral_port')),
          value,
        );
        await tester.tap(find.byKey(const ValueKey('ephemeral_connect')));
        await tester.pump();
        expect(
          find.text('The port or peer address is invalid.'),
          findsOneWidget,
        );
        expect(peer.started, isFalse);
      }
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_host')),
        '   ',
      );
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_port')),
        '65535',
      );
      await tester.tap(find.byKey(const ValueKey('ephemeral_connect')));
      await tester.pump();
      expect(find.text('The port or peer address is invalid.'), findsOneWidget);
      expect(peer.started, isFalse);
      peer.dispose();
    },
  );

  testWidgets(
    'product controls confirm, send and clear edited bodies on revocation',
    (tester) async {
      final transport = SimulatedTransport();
      final a = _peer(1, transport);
      final b = _peer(2, transport);
      unawaited(a.listen(43131));
      unawaited(
        b.connect('local', 43131, token: '11111111111111111111111111111111'),
      );
      transport.establish();
      await _until(
        tester,
        () => a.awaitingConfirmation && b.awaitingConfirmation,
      );
      final code = a.safetyCode;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: SecureCommunicationEphemeralControls(
                peer: a,
                admitted: true,
              ),
            ),
          ),
        ),
      );
      expect(
        find.byKey(const ValueKey('ephemeral_local_code')),
        findsOneWidget,
      );
      expect(
        find.text('Verify both safety codes through a trusted channel'),
        findsOneWidget,
      );
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_peer_code')),
        'invalid-code',
      );
      await tester.tap(find.byKey(const ValueKey('ephemeral_confirm')));
      await tester.pump();
      expect(
        tester
            .widget<TextField>(
              find.byKey(const ValueKey('ephemeral_peer_code')),
            )
            .controller!
            .text,
        'invalid-code',
      );
      expect(a.awaitingConfirmation, isTrue);
      expect(
        find.text(
          'Invalid safety code. Enter the 32 hexadecimal digits shown by the peer.',
        ),
        findsOneWidget,
      );
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_peer_code')),
        b.safetyCode,
      );
      await tester.tap(find.byKey(const ValueKey('ephemeral_confirm')));
      await tester.pump();
      unawaited(b.confirm(code));
      await _until(tester, () => a.active && b.active);
      await tester.pump();
      expect(find.byKey(const ValueKey('ephemeral_peer_code')), findsNothing);
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_message')),
        'UI message',
      );
      await tester.tap(find.byKey(const ValueKey('ephemeral_send')));
      await tester.pump();
      await _until(tester, () => b.messages.contains('UI message'));
      expect(
        tester
            .widget<TextField>(find.byKey(const ValueKey('ephemeral_message')))
            .controller!
            .text,
        isEmpty,
      );
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_message')),
        'discard edited secret',
      );
      a.lifecycle.onViewFocusChanged(false);
      await tester.pump();
      expect(find.text('discard edited secret'), findsNothing);
      expect(find.byKey(const ValueKey('ephemeral_message')), findsNothing);
      expect(a.messages, isEmpty);
      expect(a.lifecycle.riskAcknowledged, isFalse);
      b.close();
      await tester.pumpWidget(const SizedBox.shrink());
    },
    timeout: const Timeout(Duration(seconds: 20)),
  );
}

SoftwareEphemeralPeer _peer(int id, SimulatedTransport transport) {
  final lifecycle = SoftwareEphemeralSessionController()..acknowledgeRisk();
  final peer = SoftwareEphemeralPeer(
    lifecycle: lifecycle,
    factory: SimulatedEndpointFactory(id),
    transport: transport,
    currentSlot: () => 10,
  );
  addTearDown(() {
    peer.dispose();
    lifecycle.dispose();
  });
  return peer;
}

Future<void> _until(WidgetTester tester, bool Function() ready) async {
  for (var step = 0; step < 50; step++) {
    await tester.pump(const Duration(milliseconds: 10));
    if (ready()) return;
  }
  fail('UI product state did not arrive.');
}

void _registerBoundaryTests() {
  for (final listen in [false, true]) {
    for (final port in ['0', '65536', 'abc']) {
      testWidgets('rejects $port before ${listen ? 'listen' : 'connect'}', (
        tester,
      ) async {
        final transport = SimulatedTransport();
        final peer = _peer(1, transport);
        addTearDown(peer.dispose);
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: SingleChildScrollView(
                child: SecureCommunicationEphemeralControls(
                  peer: peer,
                  admitted: true,
                ),
              ),
            ),
          ),
        );
        await tester.enterText(
          find.byKey(const ValueKey('ephemeral_host')),
          'peer.example',
        );
        await tester.enterText(
          find.byKey(const ValueKey('ephemeral_port')),
          port,
        );
        await tester.enterText(
          find.byKey(const ValueKey('ephemeral_connection_token')),
          '11111111111111111111111111111111',
        );
        final button = find.byKey(
          ValueKey(listen ? 'ephemeral_listen' : 'ephemeral_connect'),
        );
        await tester.ensureVisible(button);
        await tester.tap(button);
        await tester.pump();
        expect(transport.requestedPort, isNull);
        expect(peer.started, isFalse);
        expect(peer.lifecycle.riskAcknowledged, isTrue);
      });
    }
  }
  for (final host in ['', '   ']) {
    testWidgets('rejects empty or whitespace host independently: "$host"', (
      tester,
    ) async {
      final transport = SimulatedTransport();
      final peer = _peer(1, transport);
      addTearDown(peer.dispose);
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: SecureCommunicationEphemeralControls(
                peer: peer,
                admitted: true,
              ),
            ),
          ),
        ),
      );
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_host')),
        host,
      );
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_port')),
        '43131',
      );
      await tester.enterText(
        find.byKey(const ValueKey('ephemeral_connection_token')),
        '11111111111111111111111111111111',
      );
      final button = find.byKey(const ValueKey('ephemeral_connect'));
      await tester.ensureVisible(button);
      await tester.tap(button);
      await tester.pump();
      expect(transport.requestedHost, isNull);
      expect(find.text('The port or peer address is invalid.'), findsOneWidget);
    });
  }
}
