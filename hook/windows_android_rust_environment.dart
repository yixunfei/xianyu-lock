import 'dart:convert';
import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';
import 'package:path/path.dart' as path;

const _requiredPerlModules = <String>[
  'Locale::Maketext::Simple',
  'ExtUtils::MakeMaker',
  'Pod::Usage',
];

/// Supplies Unix-Make-safe Android compiler names when the hook itself runs
/// on Windows. The native toolchain package otherwise passes absolute Windows
/// paths that OpenSSL persists in a Makefile, where backslashes are escapes.
Future<Map<String, String>> windowsAndroidRustEnvironment(
  BuildInput input,
) async {
  if (!Platform.isWindows || !input.config.buildCodeAssets) {
    return const <String, String>{};
  }

  final code = input.config.code;
  final environment = <String, String>{
    if (Platform.environment['PERL'] case final String perl
        when perl.isNotEmpty)
      'PERL': perl,
  };
  if (code.targetOS == OS.windows) {
    // OpenSSL's MSVC build needs a Perl that uses native Windows paths.
    await _requireCompletePerl(environment, windowsTarget: true);
    return environment;
  }
  _addWindowsPerlEnvironment(environment, input.packageRoot);

  if (code.targetOS != OS.android) {
    await _requireCompletePerl(environment);
    return environment;
  }
  final compiler = code.cCompiler;
  if (compiler == null) {
    throw StateError(
      'Android Rust build requires the Flutter-provided NDK compiler.',
    );
  }

  final compilerPath = path.fromUri(compiler.compiler);
  final llvmBinDirectory = path.windows.dirname(compilerPath);
  final ndkRoot = _findNdkRoot(llvmBinDirectory);
  final hostTag = path.windows.basename(path.windows.dirname(llvmBinDirectory));
  final makeBinDirectory = path.windows.join(
    ndkRoot,
    'prebuilt',
    hostTag,
    'bin',
  );
  _requireNdkTools(llvmBinDirectory, makeBinDirectory);
  final inheritedPath = Platform.environment['PATH'] ?? '';
  final shellBinDirectory = findWindowsUnixShellDirectory(inheritedPath);
  // Use Perl directly: a native wrapper between MSYS sh and Perl changes the
  // quoting of OpenSSL's assembly-generator arguments.
  final shellPerl = path.windows.join(shellBinDirectory, 'perl.exe');
  if (!Platform.environment.containsKey('PERL') &&
      File(shellPerl).existsSync()) {
    environment['PERL'] = shellPerl.replaceAll('\\', '/');
  }

  environment.addAll(
    buildWindowsAndroidCargoEnvironment(
      targetArchitecture: code.targetArchitecture,
      llvmBinDirectory: llvmBinDirectory,
      makeBinDirectory: makeBinDirectory,
      shellBinDirectory: shellBinDirectory,
      inheritedPath: inheritedPath,
      inheritedMakeFlags: Platform.environment['MAKEFLAGS'] ?? '',
    ),
  );
  await _requireCompletePerl(environment);
  return environment;
}

/// Builds the target-specific environment separately so all supported Android
/// ABI mappings can be verified without invoking Cargo.
Map<String, String> buildWindowsAndroidCargoEnvironment({
  required Architecture targetArchitecture,
  required String llvmBinDirectory,
  required String makeBinDirectory,
  required String shellBinDirectory,
  required String inheritedPath,
  String inheritedMakeFlags = '',
}) {
  final suffix = switch (targetArchitecture) {
    Architecture.arm64 => 'aarch64_linux_android',
    Architecture.arm => 'armv7_linux_androideabi',
    Architecture.x64 => 'x86_64_linux_android',
    _ => throw UnsupportedError(
      'Unsupported Android Rust architecture: $targetArchitecture',
    ),
  };
  final searchPath = <String>[
    llvmBinDirectory,
    makeBinDirectory,
    shellBinDirectory,
    if (inheritedPath.isNotEmpty) inheritedPath,
  ].join(';');

  // Bare executable names are intentional: openssl-src writes these values
  // into a Unix Makefile. Their validated directories lead PATH above.
  return <String, String>{
    'PATH': searchPath,
    // OpenSSL sets SHELL in its Makefile. A command-line variable propagated
    // through MAKEFLAGS also reaches recursive make and overrides that value.
    'MAKEFLAGS': [
      if (inheritedMakeFlags.isNotEmpty) inheritedMakeFlags,
      'SHELL=sh.exe',
    ].join(' '),
    'AR_$suffix': 'llvm-ar.exe',
    'CC_$suffix': 'clang.exe',
    'CXX_$suffix': 'clang++.exe',
    'RANLIB_$suffix': 'llvm-ranlib.exe',
  };
}

/// Git for Windows normally exposes only cmd/ on PATH, not usr/bin/.
String findWindowsUnixShellDirectory(
  String searchPath, {
  bool Function(String)? fileExists,
}) {
  final exists = fileExists ?? (candidate) => File(candidate).existsSync();
  for (final entry in searchPath.split(';')) {
    final directory = entry.trim().replaceAll('"', '');
    if (directory.isEmpty) continue;
    if (exists(path.windows.join(directory, 'sh.exe'))) return directory;
    if (!exists(path.windows.join(directory, 'git.exe'))) continue;
    for (final relative in ['../usr/bin', '../../usr/bin']) {
      final candidate = path.windows.normalize(
        path.windows.join(directory, relative),
      );
      if (exists(path.windows.join(candidate, 'sh.exe'))) return candidate;
    }
  }
  throw StateError(
    'Android OpenSSL build requires a Unix shell. Install Git for Windows '
    'and add its cmd directory to PATH, or add an MSYS2 usr/bin directory.',
  );
}

String _findNdkRoot(String llvmBinDirectory) {
  var candidate = path.windows.normalize(llvmBinDirectory);
  for (var depth = 0; depth < 8; depth++) {
    if (File(path.windows.join(candidate, 'source.properties')).existsSync()) {
      return candidate;
    }
    final parent = path.windows.dirname(candidate);
    if (parent == candidate) {
      break;
    }
    candidate = parent;
  }
  throw StateError(
    'Cannot locate the Android NDK root from Flutter compiler path '
    '$llvmBinDirectory.',
  );
}

void _addWindowsPerlEnvironment(
  Map<String, String> environment,
  Uri packageRoot,
) {
  final inheritedModules = Platform.environment['PERL5LIB'];
  if (inheritedModules != null && inheritedModules.isNotEmpty) {
    environment['PERL5LIB'] = inheritedModules;
  }
  final bundledModules = path.fromUri(packageRoot.resolve('.r/perl-compat/'));
  final bundledSimple = File(
    path.join(bundledModules, 'Locale', 'Maketext', 'Simple.pm'),
  );
  if (bundledSimple.existsSync()) {
    final current = environment['PERL5LIB'];
    environment['PERL5LIB'] = current == null || current.isEmpty
        ? bundledModules
        : '$bundledModules${Platform.isWindows ? ';' : ':'}$current';
  }
  if (!environment.containsKey('PERL')) {
    final toolPerl = path.fromUri(packageRoot.resolve('.r/toolbin/perl.exe'));
    // OpenSSL writes PERL into a Unix Makefile; backslashes are shell escapes.
    if (File(toolPerl).existsSync()) {
      environment['PERL'] = toolPerl.replaceAll('\\', '/');
    }
  }
}

void _requireNdkTools(String llvmBinDirectory, String makeBinDirectory) {
  final required = <String>[
    path.windows.join(llvmBinDirectory, 'clang.exe'),
    path.windows.join(llvmBinDirectory, 'clang++.exe'),
    path.windows.join(llvmBinDirectory, 'llvm-ar.exe'),
    path.windows.join(llvmBinDirectory, 'llvm-ranlib.exe'),
    path.windows.join(makeBinDirectory, 'make.exe'),
  ];
  final missing = required.where((candidate) => !File(candidate).existsSync());
  if (missing.isNotEmpty) {
    throw StateError(
      'Android Rust build requires NDK clang, LLVM binutils, and make. '
      'Missing: ${missing.join(', ')}',
    );
  }
}

Future<void> _requireCompletePerl(
  Map<String, String> environment, {
  bool windowsTarget = false,
}) async {
  ProcessResult result;
  final perl = environment['PERL'] ?? 'perl';
  try {
    result = await Process.run(perl, <String>[
      for (final module in _requiredPerlModules) '-M$module',
      '-MFile::Spec::Functions',
      '-MJSON::PP',
      '-e',
      r'print JSON::PP::encode_json({executable => $^X, os => $^O, '
          r'version => "$^V", perl5lib => $ENV{PERL5LIB} // q{}}); '
          'exit(0)',
    ], environment: environment);
  } on ProcessException {
    throw StateError(
      'Rust OpenSSL build requires Perl on PATH with modules: '
      '${_requiredPerlModules.join(', ')}.',
    );
  }
  if (result.exitCode != 0) {
    throw StateError(
      'Rust OpenSSL build found an incomplete Perl installation. '
      'Required modules: ${_requiredPerlModules.join(', ')}. '
      'Perl exit ${result.exitCode}: ${result.stderr.toString().trim()}',
    );
  }
  final resolved = jsonDecode(result.stdout.toString());
  if (resolved is! Map<String, dynamic> ||
      resolved['perl5lib'] is! String ||
      resolved['executable'] is! String) {
    throw StateError('Perl preflight returned an invalid tool environment.');
  }
  if (windowsTarget) {
    if (resolved['os'] != 'MSWin32') {
      throw StateError(
        'Windows OpenSSL builds require a native Windows Perl. '
        'Set PERL or PATH to a Win32 Perl installation.',
      );
    }
    environment['PERL'] = resolved['executable'] as String;
  }
  final resolvedModules = resolved['perl5lib'] as String;
  if (resolvedModules.isNotEmpty) {
    environment['PERL5LIB'] = resolvedModules;
    environment['MSYS2_ENV_CONV_EXCL'] = <String>[
      if (Platform.environment['MSYS2_ENV_CONV_EXCL']
          case final String excluded)
        excluded,
      'PERL5LIB',
    ].join(';');
  }
}
