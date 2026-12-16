import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  test(
    'production code routes full-buffer wiping through the shared primitive',
    () {
      final sourceRoot = Directory('lib/src');
      final sharedPrimitive = path.join(
        sourceRoot.path,
        'core',
        'security',
        'sensitive_bytes.dart',
      );
      final directFullWipe = RegExp(
        r'\.fillRange\(\s*0\s*,\s*[A-Za-z0-9_?.!]+\.length\s*,\s*0\s*\)',
        multiLine: true,
      );
      final offenders = <String>[];

      for (final entity in sourceRoot.listSync(recursive: true)) {
        if (entity is! File ||
            !entity.path.endsWith('.dart') ||
            path.equals(entity.path, sharedPrimitive)) {
          continue;
        }
        final source = entity.readAsStringSync();
        for (final match in directFullWipe.allMatches(source)) {
          final line =
              '\n'.allMatches(source.substring(0, match.start)).length + 1;
          offenders.add('${entity.path}:$line');
        }
      }

      expect(
        offenders,
        isEmpty,
        reason:
            'Use wipeSensitiveBytes/wipeSensitiveListBestEffort so Dart heap '
            'clearing stays centralized and observable.',
      );
    },
  );
}
