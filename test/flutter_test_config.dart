import 'dart:async';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/core/io/selected_file_recovery.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart' show tearDownAll;

/// Flutter tests share one native library across concurrently running suites.
///
/// The Windows test runner cannot guarantee that every large secure region can
/// be locked under its job limits. Tests therefore model the user's explicit,
/// process-local choice to continue with degraded protection. Do not revoke
/// this flag from an individual suite: doing so races other suites in the same
/// process. The operating system clears it when the test process exits.
Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  // Do not cache a Future created in a widget test's short-lived fake clock.
  Directory? recoveryRoot;
  SelectedFileRecovery.supportForTesting = () async => recoveryRoot ??=
      Directory.systemTemp.createTempSync('cvt-test-recovery-');
  tearDownAll(() async {
    final root = recoveryRoot;
    if (root != null) await root.delete(recursive: true);
  });
  await testMain();
}
