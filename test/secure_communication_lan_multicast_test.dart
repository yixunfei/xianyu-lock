import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_lan_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_lan_multicast.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('test/communication-lan-multicast');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test(
    'native acquisition owns one lease and releases only that lease once',
    () async {
      final methods = <String>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        methods.add(call.method);
        if (call.method == 'acquireMulticast') {
          expect(call.arguments, {'protocolVersion': 1});
          return {'protocolVersion': 1, 'lease': 19};
        }
        expect(call.arguments, {'protocolVersion': 1, 'lease': 19});
        return null;
      });
      final lease = await CommunicationLanMulticastLease.acquire(
        channel: channel,
      );
      await lease.release();
      await lease.release();
      expect(methods, ['acquireMulticast', 'releaseMulticast']);
    },
  );

  test('missing permission and invalid native replies fail closed', () async {
    for (final reply in [
      null,
      {'protocolVersion': 1, 'lease': 0},
      {'protocolVersion': 2, 'lease': 2},
    ]) {
      messenger.setMockMethodCallHandler(channel, (_) async => reply);
      await expectLater(
        CommunicationLanMulticastLease.acquire(channel: channel),
        throwsA(isA<CommunicationLanException>()),
      );
    }
    messenger.setMockMethodCallHandler(
      channel,
      (_) async => throw PlatformException(code: 'lan_multicast_unavailable'),
    );
    await expectLater(
      CommunicationLanMulticastLease.acquire(channel: channel),
      throwsA(isA<CommunicationLanException>()),
    );
  });
}
