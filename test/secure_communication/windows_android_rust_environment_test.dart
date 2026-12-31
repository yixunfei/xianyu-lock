import 'package:code_assets/code_assets.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../hook/windows_android_rust_environment.dart';

void main() {
  const llvmBin =
      r'fixture\sdk\ndk\toolchains\llvm\prebuilt\windows-x86_64\bin';
  const makeBin = r'fixture\sdk\ndk\prebuilt\windows-x86_64\bin';
  const shellBin = r'fixture\Program Files\Git\usr\bin';
  const inheritedPath = r'fixture\Windows\System32';

  test('uses Makefile-safe tool names for every shipped Android ABI', () {
    final cases = <Architecture, String>{
      Architecture.arm64: 'aarch64_linux_android',
      Architecture.arm: 'armv7_linux_androideabi',
      Architecture.x64: 'x86_64_linux_android',
    };

    for (final entry in cases.entries) {
      final environment = buildWindowsAndroidCargoEnvironment(
        targetArchitecture: entry.key,
        llvmBinDirectory: llvmBin,
        makeBinDirectory: makeBin,
        shellBinDirectory: shellBin,
        inheritedPath: inheritedPath,
        inheritedMakeFlags: '-j2',
      );

      expect(environment['CC_${entry.value}'], 'clang.exe');
      expect(environment['CXX_${entry.value}'], 'clang++.exe');
      expect(environment['AR_${entry.value}'], 'llvm-ar.exe');
      expect(environment['RANLIB_${entry.value}'], 'llvm-ranlib.exe');
      expect(environment['PATH'], '$llvmBin;$makeBin;$shellBin;$inheritedPath');
      expect(environment['MAKEFLAGS'], '-j2 SHELL=sh.exe');
    }
  });

  test('rejects an Android architecture without a Rust product target', () {
    expect(
      () => buildWindowsAndroidCargoEnvironment(
        targetArchitecture: Architecture.ia32,
        llvmBinDirectory: llvmBin,
        makeBinDirectory: makeBin,
        shellBinDirectory: shellBin,
        inheritedPath: inheritedPath,
      ),
      throwsUnsupportedError,
    );
  });

  test('finds Git shell outside PATH, including paths with spaces', () {
    const gitCmd = r'fixture\Program Files\Git\cmd';
    final files = {
      r'fixture\Program Files\Git\cmd\git.exe',
      '$shellBin\\sh.exe',
    };
    expect(
      findWindowsUnixShellDirectory(
        '$inheritedPath;"$gitCmd"',
        fileExists: files.contains,
      ),
      shellBin,
    );
  });

  test('accepts a Unix shell directly on PATH', () {
    expect(
      findWindowsUnixShellDirectory(
        '$shellBin;$inheritedPath',
        fileExists: (file) => file == '$shellBin\\sh.exe',
      ),
      shellBin,
    );
  });

  test('fails early when the Unix shell is unavailable', () {
    expect(
      () => findWindowsUnixShellDirectory(
        inheritedPath,
        fileExists: (_) => false,
      ),
      throwsStateError,
    );
  });
}
