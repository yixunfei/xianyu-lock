import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('product mailbox composition cannot inject an ambient HTTP client', () {
    final occurrences = <String>[];
    final token = RegExp(r'BlindMailboxDeploymentVerifier\.withClient\s*\(');

    for (final entity in Directory('lib/src').listSync(recursive: true)) {
      if (entity is! File || !entity.path.endsWith('.dart')) {
        continue;
      }
      final source = entity.readAsStringSync();
      for (final match in token.allMatches(source)) {
        final line =
            '\n'.allMatches(source.substring(0, match.start)).length + 1;
        occurrences.add('${entity.path}:$line');
      }
    }

    expect(
      occurrences,
      hasLength(1),
      reason:
          'Production code must construct the deployment verifier with '
          'pinned trust anchors. withClient is only its test-visible '
          'declaration, never a product call site: $occurrences',
    );
    expect(
      occurrences.single.replaceAll('\\', '/'),
      startsWith(
        'lib/src/features/secure_communication/infrastructure/transport/'
        'secure_transport_mailbox.dart:',
      ),
    );
  });
}
