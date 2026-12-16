import 'dart:io';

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
    final cargoEnvironment = await windowsAndroidRustEnvironment(rustInput);
    await RustBuilder(
      assetName: 'src/services/crypto_native/crypto_native_bindings.dart',
      features: _secureCommunicationFeatures,
      extraCargoEnvironmentVariables: cargoEnvironment,
    ).run(input: rustInput, output: output);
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
  json['out_dir_shared'] = Directory.fromUri(
    input.packageRoot.resolve('.r/'),
  ).path;
  return BuildInput(json);
}
