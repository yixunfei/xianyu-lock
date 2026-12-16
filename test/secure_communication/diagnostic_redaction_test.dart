import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_diagnostics.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('diagnostic export reconstructs allowlisted scalars and drops all payload strings', () {
    final bytes = Uint8List.fromList(
      utf8.encode(
        '${jsonEncode({'time': '2026-09-07T08:00:00Z', 'event': 'operationFailed', 'code': 17, 'bits': 'secret', 'elapsedMs': 5100, 'active': false, 'controlled': 'secret', 'ciphertext': 'secret', 'identity': 'secret', 'path': r'C:\Users\secret'})}\n{"event":"secret"}\ntruncated',
      ),
    );
    final decoded = utf8.decode(SecureCommunicationDiagnostics.sanitize(bytes));
    expect(decoded, isNot(contains('secret')));
    final result = jsonDecode(decoded) as Map<String, dynamic>;
    expect(result['events'], [
      {
        'time': '2026-09-07T08:00:00.000Z',
        'event': 'operationFailed',
        'code': 17,
        'elapsedMs': 5100,
        'active': false,
      },
    ]);
  });
  test('diagnostic export enforces byte and event bounds', () {
    expect(
      () => SecureCommunicationDiagnostics.sanitize(Uint8List(128 * 1024 + 1)),
      throwsFormatException,
    );
    final line = jsonEncode({
      'time': '2026-09-07T08:00:00Z',
      'event': 'operationStarted',
    });
    final result = jsonDecode(
      utf8.decode(
        SecureCommunicationDiagnostics.sanitize(
          Uint8List.fromList(utf8.encode('$line\n' * 300)),
        ),
      ),
    ) as Map<String, dynamic>;
    expect(result['events'], hasLength(256));
  });
}
