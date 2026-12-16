import 'dart:convert';
import 'dart:io';

import 'dart_structure_scanner.dart';

const _configPath = 'scripts/architecture_limits.json';

final class ArchitectureChecker {
  ArchitectureChecker(this.root) : config = ArchitectureConfig.load(root);

  final Directory root;
  final ArchitectureConfig config;

  ArchitectureReport run() {
    final state = _CheckState();
    final dartFiles = _scanDartFiles(state);
    _checkImportCycles(dartFiles, state);
    _checkPartLibraries(dartFiles, state);
    _scanNonDartSources(state);
    _checkStaleBaselines(state);
    return ArchitectureReport(
      violations: state.violations..sort(),
      warnings: state.warnings..sort(),
      dartFileCount: state.dartFileCount,
      nonDartFileCount: state.nonDartFileCount,
      declarationCount: state.declarationCount,
      partLibraryCount: state.partLibraryCount,
      oversizedDeclarationBaselineCount: config
          .legacyOversizedDeclarations
          .values
          .fold(0, (total, limits) => total + limits.length),
    );
  }

  Map<String, _DartFileRecord> _scanDartFiles(_CheckState state) {
    final files = <File>[];
    for (final scanRoot in config.dartScanRoots) {
      files.addAll(_sourceFilesUnder(scanRoot, const {'.dart'}));
    }
    files.sort((left, right) => left.path.compareTo(right.path));

    final records = <String, _DartFileRecord>{};
    for (final file in files) {
      final path = _relativePath(root.path, file.path);
      final source = file.readAsStringSync();
      final record = _DartFileRecord(
        path: path,
        lineCount: _lineCount(source),
        structure: DartStructureScanner(source).scan(),
      );
      records[path] = record;
      state.dartFileCount += 1;
      state.seenDartPaths.add(path);
      _checkDartFileSize(record, state);
      _checkPartBoundary(record, state);
      _checkDeclarations(record, state);
      _checkFeatureDependencies(record, state);
    }
    return records;
  }

  void _checkDartFileSize(_DartFileRecord file, _CheckState state) {
    _checkRatchetedSize(
      path: file.path,
      actual: file.lineCount,
      defaultLimit: config.defaultMaxLines,
      exceptionalLimit: config.exceptionalMaxLines,
      legacyLimits: config.legacyOversizedFiles,
      approvedLimits: config.approvedExceptionalFiles,
      legacyLabel: 'oversized-file',
      state: state,
    );
  }

  void _checkPartBoundary(_DartFileRecord file, _CheckState state) {
    if (!file.path.startsWith('lib/')) {
      return;
    }
    if (file.structure.partOfUri == null) {
      return;
    }
    if (config.legacyPartFiles.contains(file.path)) {
      state.seenPartFiles.add(file.path);
    } else {
      state.violations.add('${file.path} adds a new part-of library boundary.');
    }
  }

  void _checkDeclarations(_DartFileRecord file, _CheckState state) {
    final configured =
        config.legacyOversizedDeclarations[file.path] ?? const {};
    for (final declaration in file.structure.declarations) {
      state.declarationCount += 1;
      final defaultLimit = declaration.kind == DeclarationKind.type
          ? config.defaultMaxClassLines
          : config.defaultMaxCallableLines;
      final legacyLimit = configured[declaration.baselineKey];
      final location = '${file.path}:${declaration.startLine}';
      if (legacyLimit == null) {
        if (declaration.lineCount > defaultLimit) {
          state.violations.add(
            '$location ${declaration.label} has ${declaration.lineCount} lines; '
            'limit is $defaultLimit.',
          );
        }
        continue;
      }

      state.seenDeclarationBaselines.add(
        _declarationBaselineId(file.path, declaration.baselineKey),
      );
      if (legacyLimit <= defaultLimit) {
        state.violations.add(
          '${file.path} baseline ${declaration.baselineKey} has invalid limit '
          '$legacyLimit; it must exceed $defaultLimit.',
        );
      } else if (declaration.lineCount > legacyLimit) {
        state.violations.add(
          '$location ${declaration.label} grew from its ratchet limit '
          '$legacyLimit to ${declaration.lineCount} lines.',
        );
      } else if (declaration.lineCount <= defaultLimit) {
        state.violations.add(
          '$location ${declaration.label} is now ${declaration.lineCount} '
          'lines; remove its obsolete declaration baseline.',
        );
      } else if (declaration.lineCount < legacyLimit) {
        state.warnings.add(
          '$location ${declaration.label} shrank to ${declaration.lineCount} '
          'lines; lower its ratchet from $legacyLimit.',
        );
      }
    }
  }

  void _checkFeatureDependencies(_DartFileRecord file, _CheckState state) {
    final sourceLayer = _FeatureLayer.tryParse(file.path);
    if (sourceLayer == null) {
      return;
    }
    final configured = config.legacyDependencyViolations[file.path] ?? const {};
    for (final directive in file.structure.dependencies) {
      final reason = _forbiddenDependencyReason(
        source: sourceLayer,
        sourcePath: file.path,
        uri: directive.uri,
        config: config,
      );
      if (reason == null) {
        continue;
      }
      if (configured[directive.uri] == null) {
        state.violations.add(
          '${file.path}:${directive.line} imports ${directive.uri}: $reason',
        );
        continue;
      }
      state.seenDependencyBaselines.add(
        _dependencyBaselineId(file.path, directive.uri),
      );
    }
  }

  void _checkPartLibraries(
    Map<String, _DartFileRecord> files,
    _CheckState state,
  ) {
    for (final rootFile in files.values) {
      if (rootFile.structure.partUris.isEmpty) {
        continue;
      }
      state.partLibraryCount += 1;
      var aggregateLines = rootFile.lineCount;
      for (final uri in rootFile.structure.partUris) {
        final partPath = _resolveProjectUri(
          rootFile.path,
          uri,
          config.packageName,
        );
        final part = partPath == null ? null : files[partPath];
        if (part == null) {
          state.violations.add(
            '${rootFile.path} references missing or external part $uri.',
          );
          continue;
        }
        aggregateLines += part.lineCount;
      }
      _checkPartLibrarySize(rootFile.path, aggregateLines, state);
    }
  }

  void _checkImportCycles(
    Map<String, _DartFileRecord> files,
    _CheckState state,
  ) {
    final graph = <String, Set<String>>{
      for (final path in files.keys) path: <String>{},
    };
    for (final file in files.values) {
      for (final dependency in file.structure.dependencies) {
        final target = _resolveProjectUri(
          file.path,
          dependency.uri,
          config.packageName,
        );
        if (target != null && files.containsKey(target)) {
          graph[file.path]!.add(target);
        }
      }
    }
    for (final component in _stronglyConnectedComponents(graph)) {
      if (component.length > 1 ||
          graph[component.single]!.contains(component.single)) {
        final paths = component.toList()..sort();
        state.violations.add('Import cycle: ${paths.join(' -> ')}');
      }
    }
  }

  void _checkPartLibrarySize(
    String path,
    int aggregateLines,
    _CheckState state,
  ) {
    final legacyLimit = config.legacyOversizedPartLibraries[path];
    if (legacyLimit == null) {
      if (aggregateLines > config.defaultMaxPartLibraryLines) {
        state.violations.add(
          '$path part library has $aggregateLines aggregate lines; limit is '
          '${config.defaultMaxPartLibraryLines}.',
        );
      }
      return;
    }
    state.seenPartLibraryBaselines.add(path);
    if (legacyLimit <= config.defaultMaxPartLibraryLines) {
      state.violations.add(
        '$path has invalid part-library baseline $legacyLimit; it must exceed '
        '${config.defaultMaxPartLibraryLines}.',
      );
    } else if (aggregateLines > legacyLimit) {
      state.violations.add(
        '$path part library grew from its aggregate ratchet $legacyLimit to '
        '$aggregateLines lines.',
      );
    } else if (aggregateLines <= config.defaultMaxPartLibraryLines) {
      state.violations.add(
        '$path part library is now $aggregateLines lines; remove its obsolete '
        'aggregate baseline.',
      );
    } else if (aggregateLines < legacyLimit) {
      state.warnings.add(
        '$path part library shrank to $aggregateLines lines; lower its '
        'aggregate ratchet from $legacyLimit.',
      );
    }
  }

  void _scanNonDartSources(_CheckState state) {
    final settings = config.nonDartSource;
    final files = <File>[];
    for (final scanRoot in settings.scanRoots) {
      files.addAll(_sourceFilesUnder(scanRoot, settings.extensions));
    }
    files.sort((left, right) => left.path.compareTo(right.path));

    for (final file in files) {
      final path = _relativePath(root.path, file.path);
      if (settings.isExcluded(path)) {
        continue;
      }
      state.nonDartFileCount += 1;
      state.seenNonDartPaths.add(path);
      _checkRatchetedSize(
        path: path,
        actual: _lineCount(file.readAsStringSync()),
        defaultLimit: settings.defaultMaxLines,
        exceptionalLimit: settings.exceptionalMaxLines,
        legacyLimits: settings.legacyOversizedFiles,
        approvedLimits: settings.approvedExceptionalFiles,
        legacyLabel: 'non-Dart oversized-file',
        state: state,
      );
    }
  }

  Iterable<File> _sourceFilesUnder(String scanRoot, Set<String> extensions) {
    final directory = Directory(_join(root.path, scanRoot));
    if (!directory.existsSync()) {
      return const [];
    }
    return directory
        .listSync(recursive: true, followLinks: false)
        .whereType<File>()
        .where((file) => extensions.contains(_extension(file.path)));
  }

  void _checkStaleBaselines(_CheckState state) {
    _checkStalePaths(
      config.legacyOversizedFiles.keys,
      state.seenDartPaths,
      'oversized-file',
      state,
    );
    _checkStalePaths(
      config.approvedExceptionalFiles.keys,
      state.seenDartPaths,
      'approved exception',
      state,
    );
    _checkStalePaths(
      config.legacyPartFiles,
      state.seenPartFiles,
      'part-file',
      state,
    );
    _checkNestedBaselines(
      config.legacyOversizedDeclarations,
      state.seenDeclarationBaselines,
      _declarationBaselineId,
      'declaration',
      state,
    );
    _checkStalePaths(
      config.legacyOversizedPartLibraries.keys,
      state.seenPartLibraryBaselines,
      'part-library',
      state,
    );
    _checkNestedBaselines(
      config.legacyDependencyViolations,
      state.seenDependencyBaselines,
      _dependencyBaselineId,
      'dependency',
      state,
    );
    _checkStalePaths(
      config.nonDartSource.legacyOversizedFiles.keys,
      state.seenNonDartPaths,
      'non-Dart oversized-file',
      state,
    );
    _checkStalePaths(
      config.nonDartSource.approvedExceptionalFiles.keys,
      state.seenNonDartPaths,
      'non-Dart approved exception',
      state,
    );
  }
}

final class ArchitectureReport {
  const ArchitectureReport({
    required this.violations,
    required this.warnings,
    required this.dartFileCount,
    required this.nonDartFileCount,
    required this.declarationCount,
    required this.partLibraryCount,
    required this.oversizedDeclarationBaselineCount,
  });

  final List<String> violations;
  final List<String> warnings;
  final int dartFileCount;
  final int nonDartFileCount;
  final int declarationCount;
  final int partLibraryCount;
  final int oversizedDeclarationBaselineCount;

  void writeTo({required IOSink stdout, required IOSink stderr}) {
    for (final warning in warnings) {
      stderr.writeln('ARCHITECTURE WARNING: $warning');
    }
    if (violations.isNotEmpty) {
      for (final violation in violations) {
        stderr.writeln('ARCHITECTURE VIOLATION: $violation');
      }
      stderr.writeln(
        'Architecture check failed with ${violations.length} violation(s).',
      );
      return;
    }
    stdout.writeln(
      'Architecture check passed for $dartFileCount Dart files, '
      '$nonDartFileCount non-Dart source files, $declarationCount '
      'declarations, and $partLibraryCount part libraries; '
      '$oversizedDeclarationBaselineCount oversized declarations are '
      'ratcheted.',
    );
  }
}

final class ArchitectureConfig {
  const ArchitectureConfig({
    required this.packageName,
    required this.dartScanRoots,
    required this.defaultMaxLines,
    required this.exceptionalMaxLines,
    required this.defaultMaxClassLines,
    required this.defaultMaxCallableLines,
    required this.defaultMaxPartLibraryLines,
    required this.legacyOversizedFiles,
    required this.approvedExceptionalFiles,
    required this.legacyOversizedDeclarations,
    required this.legacyPartFiles,
    required this.legacyOversizedPartLibraries,
    required this.legacyDependencyViolations,
    required this.forbiddenDomainPackagePrefixes,
    required this.nonDartSource,
  });

  factory ArchitectureConfig.load(Directory root) {
    final file = File(_join(root.path, _configPath));
    if (!file.existsSync()) {
      throw StateError('Missing architecture config: $_configPath');
    }
    final decoded = jsonDecode(file.readAsStringSync());
    if (decoded is! Map<String, Object?>) {
      throw const FormatException('Architecture config must be a JSON object.');
    }
    final config = ArchitectureConfig(
      packageName: _readString(decoded, 'package_name'),
      dartScanRoots: _readPaths(decoded, 'dart_scan_roots'),
      defaultMaxLines: _readPositiveInt(decoded, 'default_max_lines'),
      exceptionalMaxLines: _readPositiveInt(decoded, 'exceptional_max_lines'),
      defaultMaxClassLines: _readPositiveInt(
        decoded,
        'default_max_class_lines',
      ),
      defaultMaxCallableLines: _readPositiveInt(
        decoded,
        'default_max_callable_lines',
      ),
      defaultMaxPartLibraryLines: _readPositiveInt(
        decoded,
        'default_max_part_library_lines',
      ),
      legacyOversizedFiles: _readLimits(decoded, 'legacy_oversized_files'),
      approvedExceptionalFiles: _readLimits(
        decoded,
        'approved_exceptional_files',
      ),
      legacyOversizedDeclarations: _readNestedLimits(
        decoded,
        'legacy_oversized_declarations',
      ),
      legacyPartFiles: _readPaths(decoded, 'legacy_part_files'),
      legacyOversizedPartLibraries: _readLimits(
        decoded,
        'legacy_oversized_part_libraries',
      ),
      legacyDependencyViolations: _readNestedStrings(
        decoded,
        'legacy_dependency_violations',
      ),
      forbiddenDomainPackagePrefixes: _readPaths(
        decoded,
        'forbidden_domain_package_prefixes',
        normalize: false,
      ),
      nonDartSource: NonDartSourceConfig.fromJson(
        _readObject(decoded, 'non_dart_source'),
      ),
    );
    config._validate();
    return config;
  }

  final String packageName;
  final Set<String> dartScanRoots;
  final int defaultMaxLines;
  final int exceptionalMaxLines;
  final int defaultMaxClassLines;
  final int defaultMaxCallableLines;
  final int defaultMaxPartLibraryLines;
  final Map<String, int> legacyOversizedFiles;
  final Map<String, int> approvedExceptionalFiles;
  final Map<String, Map<String, int>> legacyOversizedDeclarations;
  final Set<String> legacyPartFiles;
  final Map<String, int> legacyOversizedPartLibraries;
  final Map<String, Map<String, String>> legacyDependencyViolations;
  final Set<String> forbiddenDomainPackagePrefixes;
  final NonDartSourceConfig nonDartSource;

  void _validate() {
    if (exceptionalMaxLines < defaultMaxLines) {
      throw const FormatException(
        'exceptional_max_lines must be at least default_max_lines.',
      );
    }
    if (defaultMaxPartLibraryLines < defaultMaxLines) {
      throw const FormatException(
        'default_max_part_library_lines must be at least default_max_lines.',
      );
    }
    nonDartSource.validate();
  }
}

final class NonDartSourceConfig {
  const NonDartSourceConfig({
    required this.scanRoots,
    required this.extensions,
    required this.excludedPathSegments,
    required this.excludedFileNames,
    required this.defaultMaxLines,
    required this.exceptionalMaxLines,
    required this.legacyOversizedFiles,
    required this.approvedExceptionalFiles,
  });

  factory NonDartSourceConfig.fromJson(Map<String, Object?> json) {
    return NonDartSourceConfig(
      scanRoots: _readPaths(json, 'scan_roots'),
      extensions: _readPaths(
        json,
        'extensions',
        normalize: false,
      ).map((extension) => extension.toLowerCase()).toSet(),
      excludedPathSegments: _readPaths(
        json,
        'excluded_path_segments',
        normalize: false,
      ),
      excludedFileNames: _readPaths(
        json,
        'excluded_file_names',
        normalize: false,
      ),
      defaultMaxLines: _readPositiveInt(json, 'default_max_lines'),
      exceptionalMaxLines: _readPositiveInt(json, 'exceptional_max_lines'),
      legacyOversizedFiles: _readLimits(json, 'legacy_oversized_files'),
      approvedExceptionalFiles: _readLimits(json, 'approved_exceptional_files'),
    );
  }

  final Set<String> scanRoots;
  final Set<String> extensions;
  final Set<String> excludedPathSegments;
  final Set<String> excludedFileNames;
  final int defaultMaxLines;
  final int exceptionalMaxLines;
  final Map<String, int> legacyOversizedFiles;
  final Map<String, int> approvedExceptionalFiles;

  bool isExcluded(String path) {
    final segments = path.split('/');
    return segments.any(excludedPathSegments.contains) ||
        excludedFileNames.contains(segments.last);
  }

  void validate() {
    if (exceptionalMaxLines < defaultMaxLines) {
      throw const FormatException(
        'non_dart_source.exceptional_max_lines must be at least its default.',
      );
    }
    for (final extension in extensions) {
      if (!extension.startsWith('.')) {
        throw FormatException(
          'non_dart_source extension must start with a dot: $extension',
        );
      }
    }
  }
}

final class _DartFileRecord {
  const _DartFileRecord({
    required this.path,
    required this.lineCount,
    required this.structure,
  });

  final String path;
  final int lineCount;
  final DartStructure structure;
}

final class _CheckState {
  final violations = <String>[];
  final warnings = <String>[];
  final seenDartPaths = <String>{};
  final seenNonDartPaths = <String>{};
  final seenDeclarationBaselines = <String>{};
  final seenPartFiles = <String>{};
  final seenPartLibraryBaselines = <String>{};
  final seenDependencyBaselines = <String>{};
  var dartFileCount = 0;
  var nonDartFileCount = 0;
  var declarationCount = 0;
  var partLibraryCount = 0;
}

List<Set<String>> _stronglyConnectedComponents(Map<String, Set<String>> graph) {
  var nextIndex = 0;
  final indices = <String, int>{};
  final lowLinks = <String, int>{};
  final stack = <String>[];
  final onStack = <String>{};
  final components = <Set<String>>[];

  void visit(String node) {
    indices[node] = nextIndex;
    lowLinks[node] = nextIndex;
    nextIndex += 1;
    stack.add(node);
    onStack.add(node);

    for (final target in graph[node] ?? const <String>{}) {
      if (!indices.containsKey(target)) {
        visit(target);
        if (lowLinks[target]! < lowLinks[node]!) {
          lowLinks[node] = lowLinks[target]!;
        }
      } else if (onStack.contains(target)) {
        if (indices[target]! < lowLinks[node]!) {
          lowLinks[node] = indices[target]!;
        }
      }
    }
    if (lowLinks[node] != indices[node]) {
      return;
    }

    final component = <String>{};
    while (stack.isNotEmpty) {
      final member = stack.removeLast();
      onStack.remove(member);
      component.add(member);
      if (member == node) {
        break;
      }
    }
    components.add(component);
  }

  final nodes = graph.keys.toList()..sort();
  for (final node in nodes) {
    if (!indices.containsKey(node)) {
      visit(node);
    }
  }
  return components;
}

final class _FeatureLayer {
  const _FeatureLayer(this.feature, this.layer);

  static final _pattern = RegExp(
    r'^lib/src/features/([^/]+)/(domain|application|infrastructure|presentation)/',
  );

  static _FeatureLayer? tryParse(String path) {
    final match = _pattern.firstMatch(path);
    if (match == null) {
      return null;
    }
    return _FeatureLayer(match.group(1)!, match.group(2)!);
  }

  final String feature;
  final String layer;
}

void _checkRatchetedSize({
  required String path,
  required int actual,
  required int defaultLimit,
  required int exceptionalLimit,
  required Map<String, int> legacyLimits,
  required Map<String, int> approvedLimits,
  required String legacyLabel,
  required _CheckState state,
}) {
  final legacyLimit = legacyLimits[path];
  if (legacyLimit != null) {
    if (actual > legacyLimit) {
      state.violations.add(
        '$path grew from its $legacyLabel ratchet $legacyLimit to $actual lines.',
      );
    } else if (actual <= defaultLimit) {
      state.violations.add(
        '$path is now $actual lines; remove its obsolete $legacyLabel baseline.',
      );
    } else if (actual < legacyLimit) {
      state.warnings.add(
        '$path shrank to $actual lines; lower its ratchet from $legacyLimit.',
      );
    }
    return;
  }
  final approvedLimit = approvedLimits[path];
  if (approvedLimit != null) {
    if (approvedLimit <= defaultLimit || approvedLimit > exceptionalLimit) {
      state.violations.add(
        '$path has invalid approved limit $approvedLimit; expected '
        '${defaultLimit + 1}-$exceptionalLimit.',
      );
    } else if (actual <= defaultLimit) {
      state.violations.add(
        '$path is now $actual lines; remove its obsolete approved exception.',
      );
    } else if (actual > approvedLimit) {
      state.violations.add(
        '$path has $actual lines; approved limit is $approvedLimit.',
      );
    }
    return;
  }
  if (actual > defaultLimit) {
    state.violations.add(
      '$path has $actual lines; new source files must stay at or below '
      '$defaultLimit.',
    );
  }
}

void _checkStalePaths(
  Iterable<String> configured,
  Set<String> seen,
  String label,
  _CheckState state,
) {
  for (final path in configured) {
    if (!seen.contains(path)) {
      state.violations.add('Remove stale $label baseline entry: $path');
    }
  }
}

void _checkNestedBaselines<T>(
  Map<String, Map<String, T>> configured,
  Set<String> seen,
  String Function(String, String) idBuilder,
  String label,
  _CheckState state,
) {
  for (final outerEntry in configured.entries) {
    for (final key in outerEntry.value.keys) {
      final id = idBuilder(outerEntry.key, key);
      if (!seen.contains(id)) {
        state.violations.add('Remove stale $label baseline entry: $id');
      }
    }
  }
}

String _declarationBaselineId(String path, String key) => '$path::$key';

String _dependencyBaselineId(String path, String uri) => '$path::$uri';

String? _forbiddenDependencyReason({
  required _FeatureLayer source,
  required String sourcePath,
  required String uri,
  required ArchitectureConfig config,
}) {
  if ((source.layer == 'domain' || source.layer == 'application') &&
      _isPlatformDependency(uri, config.forbiddenDomainPackagePrefixes)) {
    return '${source.layer} must be platform and Flutter independent';
  }
  final targetPath = _resolveProjectUri(sourcePath, uri, config.packageName);
  if (targetPath == null) {
    return null;
  }
  if (_importsForbiddenLegacyLayer(source.layer, targetPath)) {
    return '${source.layer} must not depend on legacy app/service/UI layers';
  }
  final target = _FeatureLayer.tryParse(targetPath);
  if (target == null) {
    return null;
  }
  final forbidden = switch (source.layer) {
    'domain' => {'application', 'infrastructure', 'presentation'},
    'application' => {'infrastructure', 'presentation'},
    'infrastructure' => {'presentation'},
    'presentation' => {'infrastructure'},
    _ => const <String>{},
  };
  if (forbidden.contains(target.layer)) {
    return '${source.layer} must not depend on ${target.layer}';
  }
  if (source.feature != target.feature &&
      (target.layer == 'infrastructure' || target.layer == 'presentation')) {
    return 'features must not depend on another feature private outer layer';
  }
  return null;
}

bool _isPlatformDependency(String uri, Set<String> packagePrefixes) {
  const forbiddenDartLibraries = {
    'dart:ffi',
    'dart:io',
    'dart:isolate',
    'dart:ui',
  };
  return forbiddenDartLibraries.contains(uri) ||
      packagePrefixes.any(uri.startsWith);
}

bool _importsForbiddenLegacyLayer(String sourceLayer, String targetPath) {
  if (targetPath.startsWith('lib/src/app/') ||
      targetPath.startsWith('lib/src/ui/')) {
    return true;
  }
  return targetPath.startsWith('lib/src/services/') &&
      sourceLayer != 'infrastructure';
}

String? _resolveProjectUri(String sourcePath, String uri, String packageName) {
  if (uri.startsWith('dart:')) {
    return null;
  }
  final packagePrefix = 'package:$packageName/';
  if (uri.startsWith('package:')) {
    if (!uri.startsWith(packagePrefix)) {
      return null;
    }
    return _normalizePath('lib/${uri.substring(packagePrefix.length)}');
  }
  final sourceDirectory = sourcePath.contains('/')
      ? sourcePath.substring(0, sourcePath.lastIndexOf('/'))
      : '';
  return _normalizePath('$sourceDirectory/$uri');
}

String _normalizePath(String path) {
  final result = <String>[];
  for (final segment in path.replaceAll('\\', '/').split('/')) {
    if (segment.isEmpty || segment == '.') {
      continue;
    }
    if (segment == '..') {
      if (result.isEmpty) {
        return '';
      }
      result.removeLast();
    } else {
      result.add(segment);
    }
  }
  return result.join('/');
}

String _extension(String path) {
  final name = path.replaceAll('\\', '/').split('/').last;
  final dot = name.lastIndexOf('.');
  return dot < 0 ? '' : name.substring(dot).toLowerCase();
}

int _lineCount(String source) {
  if (source.isEmpty) {
    return 0;
  }
  return const LineSplitter().convert(source).length;
}

String _relativePath(String rootPath, String filePath) {
  final normalizedRoot = Directory(rootPath).absolute.path
      .replaceAll('\\', '/');
  final normalizedFile = File(filePath).absolute.path.replaceAll('\\', '/');
  final prefix = normalizedRoot.endsWith('/')
      ? normalizedRoot
      : '$normalizedRoot/';
  if (!normalizedFile.startsWith(prefix)) {
    throw StateError('Path escaped project root: $filePath');
  }
  return normalizedFile.substring(prefix.length);
}

String _join(String left, String right) {
  final separator = Platform.pathSeparator;
  return left.endsWith(separator) ? '$left$right' : '$left$separator$right';
}

Map<String, Object?> _readObject(Map<String, Object?> map, String key) {
  final value = map[key];
  if (value is! Map<String, Object?>) {
    throw FormatException('$key must be an object.');
  }
  return value;
}

String _readString(Map<String, Object?> map, String key) {
  final value = map[key];
  if (value is! String || value.isEmpty) {
    throw FormatException('$key must be a non-empty string.');
  }
  return value;
}

int _readPositiveInt(Map<String, Object?> map, String key) {
  final value = map[key];
  if (value is! int || value <= 0) {
    throw FormatException('$key must be a positive integer.');
  }
  return value;
}

Map<String, int> _readLimits(Map<String, Object?> map, String key) {
  final value = _readObject(map, key);
  return value.map((path, limit) {
    if (limit is! int || limit <= 0) {
      throw FormatException('$key.$path must be a positive integer.');
    }
    return MapEntry(path.replaceAll('\\', '/'), limit);
  });
}

Map<String, Map<String, int>> _readNestedLimits(
  Map<String, Object?> map,
  String key,
) {
  final value = _readObject(map, key);
  return value.map((path, rawLimits) {
    if (rawLimits is! Map<String, Object?>) {
      throw FormatException('$key.$path must be an object.');
    }
    return MapEntry(
      path.replaceAll('\\', '/'),
      rawLimits.map((name, limit) {
        if (limit is! int || limit <= 0) {
          throw FormatException('$key.$path.$name must be a positive integer.');
        }
        return MapEntry(name, limit);
      }),
    );
  });
}

Map<String, Map<String, String>> _readNestedStrings(
  Map<String, Object?> map,
  String key,
) {
  final value = _readObject(map, key);
  return value.map((path, rawValues) {
    if (rawValues is! Map<String, Object?>) {
      throw FormatException('$key.$path must be an object.');
    }
    return MapEntry(
      path.replaceAll('\\', '/'),
      rawValues.map((name, reason) {
        if (reason is! String || reason.isEmpty) {
          throw FormatException('$key.$path.$name must be a non-empty string.');
        }
        return MapEntry(name, reason);
      }),
    );
  });
}

Set<String> _readPaths(
  Map<String, Object?> map,
  String key, {
  bool normalize = true,
}) {
  final value = map[key];
  if (value is! List<Object?> || value.any((element) => element is! String)) {
    throw FormatException('$key must be a string array.');
  }
  return value.cast<String>().map((path) {
    return normalize ? path.replaceAll('\\', '/') : path;
  }).toSet();
}
