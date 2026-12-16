import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/ephemeral_message_window.dart';

void main() {
  testWidgets(
    'display replaces old plaintext and expires without new traffic',
    (tester) async {
      var expired = 0;
      final window = EphemeralMessageWindow(() => expired++);
      final source = Uint8List.fromList('first'.codeUnits);
      window.replace(source);
      source.fillRange(0, source.length, 0);
      expect(window.messages, ['first']);
      await tester.pump(const Duration(seconds: 20));
      window.replace(Uint8List.fromList('second'.codeUnits));
      expect(window.messages, ['second']);
      await tester.pump(const Duration(seconds: 29));
      expect(window.messages, ['second']);
      await tester.pump(const Duration(seconds: 1));
      expect(window.messages, isEmpty);
      expect(expired, 1);
      window.replace(Uint8List.fromList('third'.codeUnits));
      window.clear();
      await tester.pump(const Duration(seconds: 30));
      expect(window.messages, isEmpty);
      expect(expired, 1);
    },
  );
}
