import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';

/// Flutter tests share one native library across concurrently running suites.
///
/// The Windows test runner cannot guarantee that every large secure region can
/// be locked under its job limits. Tests therefore model the user's explicit,
/// process-local choice to continue with degraded protection. Do not revoke
/// this flag from an individual suite: doing so races other suites in the same
/// process. The operating system clears it when the test process exits.
Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  await testMain();
}
