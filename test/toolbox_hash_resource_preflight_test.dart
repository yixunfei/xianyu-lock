@Tags(<String>['slow'])
library;

import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_hash_stream_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

class _RecordingHashStreamService extends ToolboxCryptoHashStreamService {
  int hashBytesInvocations = 0;
  Uint8List? receivedBytes;

  @override
  Future<ToolboxCryptoStreamHashResult> hashBytes({
    required Uint8List bytes,
    required ToolboxCryptoStreamHashAlgorithm algorithm,
    ToolboxCryptoHashCancellationToken? cancellationToken,
    int maxBytes = ToolboxCryptoHashStreamService.maxWebBytesFallback,
    Duration maxDuration = ToolboxCryptoHashStreamService.defaultMaxDuration,
  }) async {
    hashBytesInvocations += 1;
    receivedBytes = bytes;
    return ToolboxCryptoStreamHashResult(
      algorithm: algorithm,
      hex: '0000000000000000000000000000000000000000000000000000000000000000',
      base64: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      bytesRead: bytes.length,
    );
  }
}

void main() {
  test('testing limits can shrink but never expand production budgets', () {
    expect(
      () => buildHashCheckToolPageForTesting(
        textUtf8Limit: hashCheckMaxTextUtf8Bytes + 1,
      ),
      throwsArgumentError,
    );
    expect(
      () => buildHashCheckToolPageForTesting(
        expectedDigestUtf8Limit: hashCheckMaxExpectedDigestUtf8Bytes + 1,
      ),
      throwsArgumentError,
    );
  });

  test('digest comparison rejects an oversized expected field', () {
    const result = ToolboxCryptoHashResult(
      algorithm: ToolboxCryptoHashAlgorithm.sha256,
      hex: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      base64: 'ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YSABWto=',
    );
    final oversized = List<String>.filled(
      hashCheckMaxExpectedDigestUtf8Bytes + 1,
      '0',
      growable: false,
    ).join();

    expect(
      toolboxCryptoHashDigestMatchesForTesting(
        expected: oversized,
        result: result,
      ),
      isFalse,
    );
  });

  testWidgets('UTF-8 overflow is rejected before the hash service', (
    tester,
  ) async {
    final service = _RecordingHashStreamService();
    await _pumpHashPage(tester, service: service, textUtf8Limit: 4);

    final input = find.byKey(const ValueKey<String>('hash_check_text_field'));
    await tester.enterText(input, 'ééé'); // 3 code units, 6 UTF-8 bytes.
    await _tapCalculate(tester);

    expect(service.hashBytesInvocations, 0);
    expect(service.receivedBytes, isNull);
    expect(tester.widget<TextField>(input).controller!.text, 'ééé');
    expect(tester.takeException(), isNull);
  });

  testWidgets('oversized expected digest blocks hashing without truncation', (
    tester,
  ) async {
    final service = _RecordingHashStreamService();
    await _pumpHashPage(
      tester,
      service: service,
      textUtf8Limit: 8,
      expectedDigestUtf8Limit: 8,
    );

    final input = find.byKey(const ValueKey<String>('hash_check_text_field'));
    final expected = find.byKey(
      const ValueKey<String>('hash_check_expected_field'),
    );
    await tester.enterText(input, 'abc');
    await tester.enterText(expected, '123456789');
    await _tapCalculate(tester);

    expect(service.hashBytesInvocations, 0);
    expect(service.receivedBytes, isNull);
    expect(tester.widget<TextField>(input).controller!.text, 'abc');
    expect(tester.widget<TextField>(expected).controller!.text, '123456789');
    expect(tester.takeException(), isNull);
  });

  testWidgets('exact-boundary bytes reach service and are wiped afterwards', (
    tester,
  ) async {
    final service = _RecordingHashStreamService();
    await _pumpHashPage(tester, service: service, textUtf8Limit: 4);

    final input = find.byKey(const ValueKey<String>('hash_check_text_field'));
    await tester.enterText(input, 'éé'); // Exactly 4 UTF-8 bytes.
    await _tapCalculate(tester);

    expect(service.hashBytesInvocations, 1);
    expect(service.receivedBytes, isNotNull);
    expect(service.receivedBytes, everyElement(0));
    expect(tester.widget<TextField>(input).controller!.text, 'éé');
    expect(tester.takeException(), isNull);
  });
}

Future<void> _pumpHashPage(
  WidgetTester tester, {
  required _RecordingHashStreamService service,
  required int textUtf8Limit,
  int expectedDigestUtf8Limit = hashCheckMaxExpectedDigestUtf8Bytes,
}) async {
  tester.view.physicalSize = const Size(375, 812);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    MaterialApp(
      home: buildHashCheckToolPageForTesting(
        service: service,
        textUtf8Limit: textUtf8Limit,
        expectedDigestUtf8Limit: expectedDigestUtf8Limit,
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _tapCalculate(WidgetTester tester) async {
  final calculate = find.byKey(
    const ValueKey<String>('hash_check_calculate_button'),
  );
  FocusManager.instance.primaryFocus?.unfocus();
  await tester.pump();
  await tester.ensureVisible(calculate);
  await tester.pumpAndSettle();
  await tester.tap(calculate);
  await tester.pumpAndSettle();
}
