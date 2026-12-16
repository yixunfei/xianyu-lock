import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';
import 'package:native_toolchain_rust/native_toolchain_rust.dart';

import 'windows_android_rust_environment.dart';

const _secureCommunicationFeatures = <String>[
  'secure-communication-durable-provider',
  'secure-communication-openmls-provider',
];

void main(List<String> args) async {
  await build(args, (input, output) async {
    final rustInput = _rustBuildInput(input);
    final cargoEnvironment = <String, String>{
      ...await windowsAndroidRustEnvironment(rustInput),
      // Rust and the native dependencies must link against the same iOS
      // runtime as the Flutter asset, including its stack probe symbols.
      if (rustInput.config.buildCodeAssets &&
          rustInput.config.code.targetOS == OS.iOS)
        'IPHONEOS_DEPLOYMENT_TARGET':
            '${rustInput.config.code.iOS.targetVersion}.0',
    };
    try {
      await RustBuilder(
        assetName: 'src/services/crypto_native/crypto_native_bindings.dart',
        features: _secureCommunicationFeatures,
        extraCargoEnvironmentVariables: cargoEnvironment,
      ).run(input: rustInput, output: output);
    } on RustBuildException catch (error) {
      // Xcode discards indented Cargo notes from the build summary. Keep
      // linker diagnostics without echoing build commands or environment.
      if (Platform.isMacOS) {
        for (final raw in error.toString().split('\n')) {
          final line = raw.trim().replaceFirst(RegExp(r'^= note: '), '');
          if (line.startsWith('ld: ') ||
              line.startsWith('Undefined symbols for architecture') ||
              line.endsWith('referenced from:')) {
            stderr.writeln('error: $line');
          }
        }
      }
      rethrow;
    }
  });
}

/// The standard hooks output root is long enough to break OpenSSL's vendored
/// build on Windows before Cargo emits the native asset. Keep the same public
/// hook configuration while placing only generated Rust artifacts under a
/// short, package-local build path. Other hosts retain the SDK path.
BuildInput _rustBuildInput(BuildInput input) {
  if (!Platform.isWindows) {
    return input;
  }
  final json = Map<String, Object?>.from(input.json);
  json['out_dir_shared'] = Directory.fromUri(input.packageRoot.resolve('.r/'))
      .path;
  return BuildInput(json);
}
