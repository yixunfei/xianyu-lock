import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_lan_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_lan.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_lan_sender.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_quic_abi.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_lan_multicast.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  for (final failLease in [true, false]) {
    test(
      'discovery retries after ${failLease ? 'multicast' : 'native'} failure',
      () async {
        var attempts = 0, releases = 0, starts = 0, closes = 0;
        const channel = MethodChannel('lan_discovery_test');
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, (call) async {
              if (call.method == 'releaseMulticast') {
                releases++;
                return null;
              }
              attempts++;
              if (failLease && attempts == 1) {
                throw PlatformException(code: 'lease');
              }
              return {'protocolVersion': 1, 'lease': attempts};
            });
        addTearDown(
          () => TestDefaultBinaryMessengerBinding
              .instance
              .defaultBinaryMessenger
              .setMockMethodCallHandler(channel, null),
        );
        final gate = Completer<void>();
        final endpoint = createCommunicationLanEndpointForTesting(
          acquireMulticast: () =>
              CommunicationLanMulticastLease.acquire(channel: channel),
          invoke: (spec) {
            if (spec.operation == 6) closes++;
            return _result();
          },
          invokeAsync: (spec) async {
            starts++;
            if (!failLease && starts == 1) {
              throw const CommunicationLanException(12);
            }
            await gate.future;
            return _result();
          },
        );
        await expectLater(
          endpoint.discover(),
          throwsA(isA<CommunicationLanException>()),
        );
        expect(closes, 0);
        expect(releases, failLease ? 0 : 1);
        final retry = endpoint.discover();
        expect(endpoint.discover(), same(retry));
        gate.complete();
        await retry;
        expect(attempts, 2);
        await endpoint.discover();
        expect(attempts, 2);
        endpoint.close();
        await Future<void>.delayed(Duration.zero);
        expect(releases, failLease ? 1 : 2);
        expect(closes, 1);
        await expectLater(
          endpoint.discover(),
          throwsA(isA<CommunicationLanException>()),
        );
      },
      timeout: const Timeout(Duration(seconds: 5)),
    );
  }
}

NativeQuicResult _result() => (
  handle: 1,
  bytes: Uint8List(0),
  queued: 0,
  seconds: 120,
  discovering: true,
  matching: 0,
  send: const NativeLanSendSnapshot(
    id: 0,
    status: 1,
    phase: 1,
    transferred: 0,
    error: 0,
  ),
);
