import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import '../../scripts/architecture/architecture_checker.dart';
import '../../scripts/architecture/dart_structure_scanner.dart';

void main() {
  group('DartStructureScanner', () {
    test('finds type and named callable block spans', _findsDeclarations);
    test('handles mixin classes and generic callables', _handlesModernSyntax);
    test(
      'reads imports, conditional imports, and part directives',
      _readsDirectives,
    );
  });

  test('architecture checker applies all structural gates', _checksAllGates);
}

void _handlesModernSyntax() {
  const source = '''
mixin class MixedIn {
  T identity<T>(T value) {
    return value;
  }
}

void Function() callbackFactory() {
  return () {};
}
''';
  final keys = DartStructureScanner(source)
      .scan()
      .declarations
      .map((declaration) => declaration.baselineKey);

  expect(keys, [
    'type:MixedIn',
    'method:MixedIn.identity',
    'function:callbackFactory',
  ]);
}

void _findsDeclarations() {
  const source = '''
class Example {
  void shortMethod() {
    final value = <String, Object>{'brace': '{}'};
    if (value.isNotEmpty) {
      return;
    }
  }
}

Future<void> topLevel() async {
  // A comment containing { braces } is ignored.
  final callback = () {
    return 1;
  };
  callback();
}
''';
  final declarations = DartStructureScanner(source).scan().declarations;

  expect(declarations.map((declaration) => declaration.baselineKey), [
    'type:Example',
    'method:Example.shortMethod',
    'function:topLevel',
  ]);
  expect(declarations.first.lineCount, 8);
  expect(declarations.last.lineCount, 7);
}

void _readsDirectives() {
  const source = '''
import 'default.dart' if (dart.library.io) 'io.dart';
export 'public.dart';
part 'piece.dart';
''';
  const partSource = "part of 'owner.dart';";

  final library = DartStructureScanner(source).scan();
  final part = DartStructureScanner(partSource).scan();

  expect(library.dependencies.map((dependency) => dependency.uri), [
    'default.dart',
    'io.dart',
    'public.dart',
  ]);
  expect(library.partUris, ['piece.dart']);
  expect(part.partOfUri, 'owner.dart');
}

Future<void> _checksAllGates() async {
  final root = await Directory.systemTemp.createTemp('cvt_architecture_test_');
  addTearDown(() => root.delete(recursive: true));
  _writeConfig(root);
  _writeFile(
    root,
    'lib/src/features/demo/domain/model.dart',
    "import '../infrastructure/adapter.dart';\n"
        'class LargeType {\n'
        '  void largeMethod() {\n'
        '    final a = 1;\n'
        '    final b = 2;\n'
        '    print(a + b);\n'
        '  }\n'
        '}\n',
  );
  _writeFile(
    root,
    'lib/src/features/demo/infrastructure/adapter.dart',
    'class Adapter {}\n',
  );
  _writeFile(root, 'lib/owner.dart', "part 'piece.dart';\n");
  _writeFile(root, 'lib/former_part.dart', 'class FormerPart {}\n');
  _writeFile(root, 'lib/small.dart', 'class Small {}\n');
  _writeFile(root, 'lib/cycle_a.dart', "import 'cycle_b.dart';\n");
  _writeFile(root, 'lib/cycle_b.dart', "import 'cycle_a.dart';\n");
  _writeFile(
    root,
    'lib/piece.dart',
    List.filled(6, "part of 'owner.dart';\n").join(),
  );
  _writeFile(
    root,
    'native/large.ps1',
    List.filled(6, 'Write-Output 1\n').join(),
  );
  _writeFile(root, 'native/data.json', List.filled(100, '{}\n').join());

  final report = ArchitectureChecker(root).run();
  final violations = report.violations.join('\n');

  expect(violations, contains('type LargeType has 7 lines; limit is 5'));
  expect(violations, contains('method LargeType.largeMethod has 5 lines'));
  expect(violations, contains('domain must not depend on infrastructure'));
  expect(violations, contains('owner.dart part library has 7 aggregate lines'));
  expect(violations, contains('native/large.ps1 has 6 lines'));
  expect(violations, contains('Remove stale part-file baseline entry'));
  expect(
    violations,
    contains('Import cycle: lib/cycle_a.dart -> lib/cycle_b.dart'),
  );
  expect(violations, contains('small.dart is now 1 lines'));
  expect(violations, isNot(contains('data.json')));
}

void _writeConfig(Directory root) {
  final config = <String, Object?>{
    'package_name': 'fixture',
    'dart_scan_roots': ['lib'],
    'default_max_lines': 5,
    'exceptional_max_lines': 10,
    'default_max_class_lines': 5,
    'default_max_callable_lines': 3,
    'default_max_part_library_lines': 5,
    'legacy_oversized_files': <String, int>{},
    'approved_exceptional_files': <String, int>{'lib/small.dart': 6},
    'legacy_oversized_declarations': <String, Object?>{},
    'legacy_part_files': ['lib/former_part.dart', 'lib/piece.dart'],
    'legacy_oversized_part_libraries': <String, int>{},
    'legacy_dependency_violations': <String, Object?>{},
    'forbidden_domain_package_prefixes': ['package:flutter/'],
    'non_dart_source': <String, Object?>{
      'scan_roots': ['native'],
      'extensions': ['.ps1'],
      'excluded_path_segments': <String>[],
      'excluded_file_names': <String>[],
      'default_max_lines': 5,
      'exceptional_max_lines': 10,
      'legacy_oversized_files': <String, int>{},
      'approved_exceptional_files': <String, int>{},
    },
  };
  _writeFile(root, 'scripts/architecture_limits.json', jsonEncode(config));
}

void _writeFile(Directory root, String relativePath, String contents) {
  final file = File('${root.path}${Platform.pathSeparator}$relativePath');
  file.parent.createSync(recursive: true);
  file.writeAsStringSync(contents);
}
