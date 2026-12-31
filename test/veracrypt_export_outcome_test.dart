import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/creation/veracrypt_container_export_platform.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('veracrypt_export_outcome_test');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final platform = VeraCryptContainerExportPlatform(channel: channel);
  Future<bool> export() =>
      platform.exportContainer(sourcePath: 'test.hc', fileName: 'test.hc');
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('provider cancellation targets only its own staging source', () async {
    final calls = <MethodCall>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return null;
    });
    await platform.cancelExport('session_A/test.hc');
    expect(calls.single.method, 'cancelExport');
    expect((calls.single.arguments as Map)['sourcePath'], 'session_A/test.hc');
  });

  test('only an explicit cancellation is returned as false', () async {
    messenger.setMockMethodCallHandler(
      channel,
      (_) async => {'exported': false},
    );
    expect(await export(), isFalse);
    messenger.setMockMethodCallHandler(
      channel,
      (_) async => {'exported': true},
    );
    expect(await export(), isTrue);
  });

  test('partial export failure preserves platform error details', () async {
    messenger.setMockMethodCallHandler(channel, (_) async {
      throw PlatformException(
        code: 'export_indeterminate',
        details: 'retained',
      );
    });
    await expectLater(
      export(),
      throwsA(
        isA<PlatformException>()
            .having((e) => e.code, 'code', 'export_indeterminate')
            .having((e) => e.details, 'details', 'retained'),
      ),
    );
  });

  test('missing outcome is an error rather than cancellation', () async {
    messenger.setMockMethodCallHandler(channel, (_) async => null);
    await expectLater(
      export(),
      throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'export_invalid_response',
        ),
      ),
    );
  });
}
