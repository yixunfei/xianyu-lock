import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_receive_controls.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('receive exposes only direct ciphertext import paths', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        locale: const Locale('en'),
        home: Scaffold(
          body: SecureCommunicationReceiveControls(
            enabled: true,
            file: _noop,
            paste: _noop,
          ),
        ),
      ),
    );

    for (final action in ['import', 'paste']) {
      expect(find.byKey(ValueKey('secure_durable_$action')), findsOneWidget);
    }
    expect(
      find.byKey(const ValueKey('secure_durable_receive_text')),
      findsNothing,
    );
    expect(
      find.byKey(const ValueKey('secure_durable_receive_media')),
      findsNothing,
    );
    expect(tester.takeException(), isNull);
  }, timeout: const Timeout(Duration(seconds: 30)));
}

void _noop() {}
