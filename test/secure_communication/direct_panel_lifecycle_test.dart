import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_runner.dart';

import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show LogicalKeyboardKey, SystemChannels;
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';

import '../support/secure_input_runtime_test_support.dart';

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
  for (final discard in [false, true]) {
    testWidgets(
      'close asks before losing queued ciphertext, discard=$discard',
      (tester) async {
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
        Future<void> tap(String label) async {
          await tester.ensureVisible(find.text(label));
          await tester.tap(find.text(label));
          await tester.pumpAndSettle();
        }

        await tap('Receive queued ciphertext');
        await tap('Close endpoint');
        expect(find.byType(AlertDialog), findsOneWidget);
        expect(endpoint.closed, isFalse);
        await tap(discard ? 'Discard permanently' : 'Keep');
        if (discard) {
          expect(endpoint.closed, isTrue);
          expect(received, isEmpty);
          expect(find.text('Retry reception'), findsNothing);
          await tester.pumpWidget(const SizedBox());
          return;
        }
        expect(endpoint.closed, isFalse);
        await tap('Retry reception');
        expect(checks, 2);
        expect(endpoint.takes, 1);
        expect(received.single.encode(), artifact.encode());
        await tester.pumpWidget(const SizedBox());
      },
    );
  }
  _registerDirectExpiryAndReopenTests();
  _dispatchFailureTest();
  _takeHandoffTests();
  _openingAdmissionTests();
  _focusReopenTests();
  _verificationExpiryTests();
  _copyControlsTest();
  _singleAdapterTest();
  _drainAndCloseTests();
  _candidateConfigurationTests();
  _endpointOwnershipTests();
  _rendezvousTests();
  _relaySelectionTests();
  _relayOwnershipTests();
}

void _takeHandoffTests() {
  final artifact = SecureCommunicationArtifact(
    kind: 'message',
    generation: Uint8List.fromList(List.filled(16, 1)),
    senderRole: 1,
    slot: 1,
    bytes: Uint8List.fromList([1, 2, 3]),
  );
  _registerCloseAfterHandoff(artifact);
  _pendingVerificationTests(artifact);
  _dispatchHandoffTest(artifact);

  Future<void> beginTake(WidgetTester tester, _Endpoint endpoint) async {
    await _open(tester);
    final receive = find.text('Receive queued ciphertext');
    final close = find.widgetWithText(OutlinedButton, 'Close endpoint');
    await tester.ensureVisible(receive);
    final closeBeforeRebuild = tester.widget<OutlinedButton>(close).onPressed!;
    await tester.tap(receive);
    expect(endpoint.takes, 1);
    expect(endpoint.incoming, isNull);
    closeBeforeRebuild();
    await tester.pump();
    expect(endpoint.closed, isFalse);
    expect(tester.widget<OutlinedButton>(close).onPressed, isNull);
    expect(find.byType(AlertDialog), findsNothing);
  }

  for (final hasItem in [false, true]) {
    testWidgets('manual close waits for take, queued=$hasItem', (tester) async {
      final barrier = Completer<void>();
      final endpoint = _Endpoint()
        ..takeBarrier = barrier
        ..incoming = hasItem ? artifact.encode() : null;
      final received = <SecureCommunicationArtifact>[];
      await tester.pumpWidget(
        _page(
          (_) async => endpoint,
          [],
          onReceive: (value, dispatch) async {
            dispatch();
            received.add(value);
          },
        ),
      );
      await beginTake(tester, endpoint);
      barrier.complete();
      await tester.pumpAndSettle();
      expect(endpoint.closed, isFalse);
      expect(received, hasLength(hasItem ? 1 : 0));
      if (hasItem) expect(received.single.encode(), artifact.encode());
      await tester.ensureVisible(find.text('Close endpoint'));
      await tester.tap(find.text('Close endpoint'));
      await tester.pumpAndSettle();
      expect(endpoint.closed, isTrue);
      expect(find.byType(AlertDialog), findsNothing);
      await tester.pumpWidget(const SizedBox());
    });
  }

  for (final loseFocus in [false, true]) {
    testWidgets('revocation closes during take, loss of focus=$loseFocus', (
      tester,
    ) async {
      final barrier = Completer<void>();
      final endpoint = _Endpoint()
        ..takeBarrier = barrier
        ..incoming = artifact.encode();
      var prepared = 0;
      Widget page() => _page(
        (_) async => endpoint,
        [],
        prepareReceive: (_) async {
          prepared++;
        },
      );
      await tester.pumpWidget(page());
      await beginTake(tester, endpoint);
      if (loseFocus) {
        _sendLifecycle(tester, AppLifecycleState.inactive);
        await tester.pump();
        _sendLifecycle(tester, AppLifecycleState.resumed);
      } else {
        // A new admission replaces the session before the old take completes.
        await tester.pumpWidget(page());
      }
      expect(endpoint.closed, isTrue);
      barrier.complete();
      await tester.pumpAndSettle();
      expect(prepared, 0);
      expect(find.text('Retry reception'), findsNothing);
      expect(find.byType(AlertDialog), findsNothing);
      await tester.pumpWidget(const SizedBox());
    });
  }
}

void _registerCloseAfterHandoff(SecureCommunicationArtifact artifact) {
  for (final revoked in [false, true]) {
    testWidgets(
      'discard confirmation expires with the pending item, revoked=$revoked',
      (tester) async {
        final admission = Completer<void>();
        final endpoint = _Endpoint()..incoming = artifact.encode();
        final bindings = <SecureTransportAdapter?>[];
        var received = 0;
        Widget page() => _page(
          (_) async => endpoint,
          bindings,
          prepareReceive: (_) => admission.future,
          onReceive: (_, dispatch) async {
            dispatch();
            received++;
          },
        );

        await tester.pumpWidget(page());
        await _open(tester);
        for (final label in ['Receive queued ciphertext', 'Close endpoint']) {
          await tester.ensureVisible(find.text(label));
          await tester.tap(find.text(label));
          await tester.pump();
        }
        await tester.pump(const Duration(milliseconds: 300));
        expect(find.byType(AlertDialog), findsOneWidget);
        expect(endpoint.closed, isFalse);
        if (revoked) {
          await tester.pumpWidget(page());
          expect(endpoint.closed, isTrue);
        }
        admission.complete();
        await tester.pumpAndSettle();
        expect(received, revoked ? 0 : 1);
        final changes = bindings.length;
        await tester.tap(find.text('Discard permanently'));
        await tester.pumpAndSettle();
        expect(bindings, hasLength(changes));
        expect(endpoint.closed, revoked);
        expect(endpoint.takes, 1);
        await tester.pumpWidget(const SizedBox());
      },
    );
  }
}

Future<void> _tapAction(
  WidgetTester tester,
  String label, {
  bool settle = true,
}) async {
  final action = find.text(label);
  await tester.ensureVisible(action);
  await tester.tap(action);
  if (settle) {
    await tester.pumpAndSettle();
  } else {
    await tester.pump();
  }
}

void _pendingVerificationTests(SecureCommunicationArtifact artifact) {
  testWidgets(
    'empty offer preserves the endpoint and a pending item blocks verification',
    (tester) async {
      final endpoint = _Endpoint()
        ..incoming = artifact.encode()
        ..failVerify = true;
      var attempts = 0;
      var deliveries = 0;
      await tester.pumpWidget(
        _page(
          (_) async => endpoint,
          [],
          rendezvousPort: _RendezvousPort(),
          prepareReceive: (_) async {
            if (++attempts == 1) throw StateError('not ready');
          },
          onReceive: (value, dispatch) async {
            dispatch();
            deliveries++;
            expect(value.encode(), artifact.encode());
          },
        ),
      );
      await _open(tester);
      const verify = 'Verify peer and test reachability';
      await _tapAction(tester, verify);
      expect(endpoint.closed, isFalse);
      expect(endpoint.verifications, 0);
      await _tapAction(tester, 'Create rendezvous room');
      final peer = find.widgetWithText(
        TextField,
        'Paste this session peer’s offer',
      );
      await tester.ensureVisible(peer);
      await tester.enterText(peer, 'unverified');
      final previous = tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, verify))
          .onPressed!;
      await _tapAction(tester, 'Receive queued ciphertext');
      expect(find.text('Retry reception'), findsOneWidget);
      expect(
        tester
            .widget<FilledButton>(find.widgetWithText(FilledButton, verify))
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<OutlinedButton>(
              find.widgetWithText(OutlinedButton, 'Wait and verify peer offer'),
            )
            .onPressed,
        isNull,
      );
      previous();
      await tester.pumpAndSettle();
      expect(endpoint.closed, isFalse);
      expect(endpoint.verifications, 0);
      await _tapAction(tester, 'Retry reception');
      expect(deliveries, 1);
      expect(endpoint.takes, 1);
      expect(find.text('Retry reception'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    },
  );
}

void _dispatchHandoffTest(SecureCommunicationArtifact artifact) {
  testWidgets(
    'manual close waits for dispatch and preserves a not-committed item',
    (tester) async {
      final done = Completer<void>();
      final endpoint = _Endpoint()..incoming = artifact.encode();
      var dispatches = 0;
      await tester.pumpWidget(
        _page(
          (_) async => endpoint,
          [],
          onReceive: (value, dispatch) async {
            dispatch();
            if (++dispatches == 1) {
              await done.future;
              throw const SecureCommunicationDurableJobFailure(
                operation:
                    SecureCommunicationDurableJobOperation.applicationReceive,
                status: SecureCommunicationDurableJobStatus.failed,
                errorCode: 1,
                commitOutcome: SecureCommunicationCommitOutcome.notCommitted,
              );
            }
            expect(value.encode(), artifact.encode());
          },
        ),
      );
      await _open(tester);
      final close = find.widgetWithText(OutlinedButton, 'Close endpoint');
      final before = tester.widget<OutlinedButton>(close).onPressed!;
      await _tapAction(tester, 'Receive queued ciphertext', settle: false);
      expect(dispatches, 1);
      expect(tester.widget<OutlinedButton>(close).onPressed, isNull);
      before();
      await tester.pump();
      expect(endpoint.closed, isFalse);
      done.complete();
      await tester.pumpAndSettle();
      expect(find.text('Retry reception'), findsOneWidget);
      await _tapAction(tester, 'Close endpoint');
      await _tapAction(tester, 'Keep');
      await _tapAction(tester, 'Retry reception');
      expect(endpoint.takes, 1);
      expect(dispatches, 2);
      expect(find.text('Retry reception'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    },
  );
}

void _openingAdmissionTests() {
  for (final phase in ['immediate', 'after rebuild', 'revoked']) {
    testWidgets(
      'opening follows session admission instead of button state: $phase',
      (tester) async {
        final gate = Completer<void>();
        final admission = _Admission();
        var busy = false;
        var current = true;
        var success = false;
        var opens = 0;
        Object? failure;
        await tester.pumpWidget(
          StatefulBuilder(
            builder: (context, update) => _page(
              (_) async {
                opens++;
                return _Endpoint();
              },
              [],
              enabled: !busy,
              admission: admission,
              isCurrent: () => current,
              run: (action) async {
                update(() => busy = true);
                if (phase != 'immediate') await gate.future;
                try {
                  await action();
                  success = true;
                } on Object catch (error) {
                  failure = error;
                } finally {
                  update(() => busy = false);
                }
              },
            ),
          ),
        );
        await _open(tester);
        if (phase != 'immediate') {
          expect(
            tester
                .widget<SecureCommunicationDirectPanel>(
                  find.byType(SecureCommunicationDirectPanel),
                )
                .enabled,
            isFalse,
          );
          current = phase != 'revoked';
          gate.complete();
        }
        await tester.pumpAndSettle();
        expect(success, current);
        expect(
          failure,
          current ? isNull : equals(CommunicationOperationIssue.cancelled),
        );
        expect(opens, current ? 1 : 0);
        expect(
          find.text('Receive queued ciphertext'),
          current ? findsOneWidget : findsNothing,
        );
        await tester.pumpWidget(const SizedBox());
      },
    );
  }
}

// Match the durable panel: it observes lifecycle changes before its child.
class _LifecycleHost with WidgetsBindingObserver {
  _LifecycleHost(this.controlled);
  final bool controlled;
  bool active = true;
  late final channel = SecureCommunicationChannelSession(
    isCurrent: () => active,
    revalidate: () async {},
    receive: (_) async {},
  );
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    active = state == AppLifecycleState.resumed;
    if (!active && !controlled) unawaited(channel.suspend());
  }
}

void _focusReopenTests() {
  for (final controlled in [false, true]) {
    for (final bound in [false, true]) {
      testWidgets(
        'focus restores direct controls, controlled=$controlled bound=$bound',
        (tester) async {
          final host = _LifecycleHost(controlled);
          tester.binding.addObserver(host);
          addTearDown(() {
            tester.binding.removeObserver(host);
            host.channel.dispose();
          });
          final admission = _Admission();
          final endpoints = <_Endpoint>[];
          Widget page() => _page(
            (_) async {
              final next = _Endpoint();
              endpoints.add(next);
              return next;
            },
            [],
            admission: admission,
            enabled: host.active,
            isCurrent: () => host.active,
            onConfigured: host.channel.bindDirectTransport,
          );
          await tester.pumpWidget(page());
          if (bound) {
            await _open(tester);
            await _verify(tester);
            await tester.pumpAndSettle();
            expect(host.channel.direct, isNotNull);
          }
          _sendLifecycle(tester, AppLifecycleState.inactive);
          if (bound) expect(endpoints.single.closed, isTrue);
          await tester.pumpWidget(page());
          await tester.pumpAndSettle();
          _sendLifecycle(tester, AppLifecycleState.resumed);
          await tester.pumpWidget(page());
          await tester.pumpAndSettle();
          expect(host.channel.requiresReopen, isFalse);
          expect(host.channel.direct, isNull);
          if (bound) {
            await _tapAction(tester, 'Open for 2 minutes');
          } else {
            await _open(tester);
          }
          await tester.pumpAndSettle();
          expect(endpoints, hasLength(bound ? 2 : 1));
          expect(endpoints.last.closed, isFalse);
          await _verify(tester);
          await tester.pumpAndSettle();
          expect((await host.channel.direct!.capability()).usable, isTrue);
          await tester.pumpWidget(const SizedBox());
        },
      );
    }
  }
}

void _verificationExpiryTests() {
  for (final stage in ['verify', 'probe', 'bind', 'native expiry', 'close']) {
    testWidgets('finish direct verification at the endpoint boundary: $stage', (
      tester,
    ) async {
      final pending = Completer<void>();
      final endpoint = _Endpoint();
      final installed = <SecureTransportAdapter>[];
      if (stage == 'verify' || stage == 'close') {
        endpoint.verifyBarrier = pending;
      }
      if (stage == 'probe') endpoint.probeBarrier = pending;
      if (stage == 'native expiry') endpoint.remaining = Duration.zero;
      await tester.pumpWidget(
        _page(
          (_) async => endpoint,
          [],
          onConfigured: (value) async {
            if (value != null) {
              installed.add(value);
              if (stage == 'bind') await pending.future;
            }
          },
        ),
      );
      await _open(tester);
      await tester.pump(const Duration(seconds: 119));
      await _verify(tester);
      if (stage == 'close') {
        await _tapAction(tester, 'Close endpoint', settle: false);
      } else if (stage != 'native expiry') {
        await tester.pump(const Duration(seconds: 1));
      }
      pending.complete();
      await tester.pumpAndSettle();
      expect(installed, hasLength(stage == 'bind' ? 1 : 0));
      expect(find.textContaining('QUIC is reachable'), findsNothing);
      if (stage == 'close') {
        expect(endpoint.closed, isTrue);
        expect(find.text('Receive queued ciphertext'), findsNothing);
      } else {
        expect(endpoint.closed, isFalse);
        expect(
          find.textContaining('New connections are closed'),
          findsOneWidget,
        );
        if (stage == 'verify') expect(endpoint.probes, 0);
        await _tapAction(tester, 'Receive queued ciphertext');
        expect(endpoint.takes, 1);
        expect(find.text('No ciphertext is queued.'), findsOneWidget);
        await _tapAction(tester, 'Close endpoint');
      }
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(FilledButton, 'Open for 2 minutes'),
            )
            .onPressed,
        isNotNull,
      );
      await tester.pumpWidget(const SizedBox());
    });
  }
}

void _singleAdapterTest() {
  testWidgets('room verification cannot replace a manually installed adapter', (
    tester,
  ) async {
    final endpoint = _Endpoint();
    final channels = SecureCommunicationChannelSession(
      isCurrent: () => true,
      revalidate: () async {},
      receive: (_) async {},
    );
    addTearDown(channels.dispose);
    await tester.pumpWidget(
      _page(
        (_) async => endpoint,
        [],
        rendezvousPort: _RendezvousPort(),
        onConfigured: channels.bindDirectTransport,
      ),
    );
    await _open(tester);
    await _tapAction(tester, 'Create rendezvous room');
    await _tapAction(tester, 'Publish local offer');
    final wait = find.widgetWithText(
      OutlinedButton,
      'Wait and verify peer offer',
    );
    final stale = tester.widget<OutlinedButton>(wait).onPressed!;
    await _verify(tester);
    await tester.pumpAndSettle();
    final first = channels.direct;
    expect(first, isNotNull);
    expect(tester.widget<OutlinedButton>(wait).onPressed, isNull);
    stale();
    await tester.pumpAndSettle();
    expect(channels.direct, same(first));
    expect(endpoint.verifications, 1);
    expect(endpoint.closed, isFalse);
    expect((await channels.direct!.capability()).usable, isTrue);
    await tester.pumpWidget(const SizedBox());
  });
}

void _copyControlsTest() {
  testWidgets(
    'offer and room text are view-only and copy requires a live grant',
    (tester) async {
      installSecureInputModeForTesting(SecureInputMode.platformNative);
      addTearDown(resetSecureInputRuntimeForTesting);
      var writes = 0;
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') writes++;
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );
      final port = _RendezvousPort();
      await tester.pumpWidget(
        _page((_) async => _Endpoint(), [], rendezvousPort: port),
      );
      await _open(tester);
      Future<void> viewOnly(String text) async {
        // The address field was focused by enterText. Its own Ctrl+C would
        // exercise a different control than the displayed offer.
        FocusManager.instance.primaryFocus?.unfocus();
        await tester.pumpAndSettle();
        final value = find.text(text);
        expect(tester.widget<Text>(value).data, text);
        expect(SelectionContainer.maybeOf(tester.element(value)), isNull);
        await tester.ensureVisible(value);
        await tester.longPress(value);
        await tester.pumpAndSettle();
        expect(find.text('Copy'), findsNothing);
        await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
        await tester.sendKeyEvent(LogicalKeyboardKey.keyA);
        await tester.sendKeyEvent(LogicalKeyboardKey.keyC);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
        await tester.pumpAndSettle();
        expect(writes, 0);
      }

      final dialog = find.byKey(const ValueKey('crypto_clipboard_risk_dialog'));
      Future<void> checkConsent(String label) async {
        await _tapAction(tester, label);
        expect(dialog, findsOneWidget);
        await tester.tap(
          find.byKey(const ValueKey('crypto_clipboard_risk_cancel')),
        );
        await tester.pumpAndSettle();
        expect(writes, 0);
      }

      await _tapAction(tester, 'Local short-lived offer');
      await viewOnly('signed-local');
      await checkConsent('Copy offer');
      await tester.pump(const Duration(seconds: 31));
      await _tapAction(tester, 'Create rendezvous room');
      final credentials = CommunicationRendezvousPeerCredentials.fromRoom(
        port.room!,
      ).encode();
      await viewOnly(credentials);
      const label = 'Copy peer credentials';
      final button = find.ancestor(
        of: find.text(label),
        matching: find.bySubtype<TextButton>(),
      );
      final stale = tester.widget<TextButton>(button).onPressed!;
      await checkConsent(label);
      await tester.pump(const Duration(seconds: 91));
      expect(find.text('signed-local'), findsNothing);
      expect(tester.widget<TextButton>(button).onPressed, isNull);
      await viewOnly(credentials);
      stale();
      await tester.pumpAndSettle();
      expect(dialog, findsNothing);
      await tester.pump(const Duration(seconds: 35));
      expect(find.text(credentials), findsNothing);
      expect(button, findsNothing);
      stale();
      await tester.pumpAndSettle();
      expect(dialog, findsNothing);
      expect(writes, 0);
      await tester.pumpWidget(const SizedBox());
    },
  );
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
  bool enabled = true,
  _Admission? admission,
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
        enabled: enabled,
        isCurrent: isCurrent ?? () => true,
        admission: admission ?? _Admission(),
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
  Completer<void>? verifyBarrier;
  Completer<void>? probeBarrier;
  Duration remaining = const Duration(seconds: 120);
  int verifications = 0;
  int probes = 0;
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
  Future<CommunicationDirectStatus> status() async {
    if (closed) throw StateError('Endpoint closed.');
    return CommunicationDirectStatus(queued: 0, remaining: remaining);
  }

  @override
  Future<void> verifyPeer(String peerCode) async {
    verifications++;
    if (verifyBarrier != null) await verifyBarrier!.future;
    if (failVerify) throw StateError('Invalid signature.');
  }

  @override
  Future<void> probePeer(String peerCode) async {
    probes++;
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
  Completer<void>? takeBarrier;
  Uint8List? incoming;
  @override
  Future<Uint8List?> take() async {
    if (closed) throw StateError('Endpoint closed.');
    takes++;
    final bytes = incoming;
    incoming = null;
    if (takeBarrier != null) await takeBarrier!.future;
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

void _registerDirectExpiryAndReopenTests() {
  testWidgets('second close supersedes a reopen awaiting earlier cleanup', (
    tester,
  ) async {
    final barrier = Completer<void>();
    var calls = 0;
    var closed = 0;
    await tester.pumpWidget(
      _page(
        (_) async {
          calls++;
          return _Endpoint();
        },
        [],
        onConfigured: (value) async {
          if (value == null && ++closed == 1) await barrier.future;
        },
      ),
    );
    await _open(tester);
    for (final label in [
      'Close endpoint',
      'Open for 2 minutes',
      'Close endpoint',
    ]) {
      await tester.ensureVisible(find.text(label));
      await tester.tap(find.text(label));
      await tester.pump();
    }
    barrier.complete();
    await tester.pumpAndSettle();
    expect(closed, 2);
    expect(calls, 1);
    await tester.pumpWidget(const SizedBox());
  });
  testWidgets(
    'room expiry removes credentials even after endpoint countdown stops',
    (tester) async {
      final port = _RendezvousPort();
      await tester.pumpWidget(
        _page((_) async => _Endpoint(), [], rendezvousPort: port),
      );
      await _open(tester);
      await tester.pump(const Duration(seconds: 31));
      await tester.ensureVisible(find.text('Create rendezvous room'));
      await tester.tap(find.text('Create rendezvous room'));
      await tester.pumpAndSettle();
      final credentials = CommunicationRendezvousPeerCredentials.fromRoom(
        port.room!,
      ).encode();
      expect(find.text(credentials), findsOneWidget);
      await tester.pump(const Duration(seconds: 91));
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(
                FilledButton,
                'Verify peer and test reachability',
              ),
            )
            .onPressed,
        isNull,
      );
      await tester.pump(const Duration(seconds: 35));
      expect(find.text(credentials), findsNothing);
      await tester.pumpWidget(const SizedBox());
    },
  );
}
