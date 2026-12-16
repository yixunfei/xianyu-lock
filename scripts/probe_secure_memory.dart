import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';

void main() {
  if (!Platform.isWindows) {
    stderr.writeln('This diagnostic currently targets the Windows lock path.');
    exitCode = 2;
    return;
  }
  if (!CryptoNative.isSupported) {
    stderr.writeln('The native crypto runtime is unavailable.');
    exitCode = 2;
    return;
  }

  const probes = <({String label, int bytes})>[
    (label: 'credential-region', bytes: 16 * 1024),
    (label: 'argon2-standard', bytes: 64 * 1024 * 1024),
    (label: 'argon2-maximum', bytes: 256 * 1024 * 1024),
  ];
  var failed = false;
  for (final probe in probes) {
    try {
      final result = CryptoNative.probeSecureMemoryDetailed(probe.bytes);
      stdout.writeln(
        '${probe.label}: protection=${result.protection.name} '
        'reason=${result.failureReason.name} osError=${result.osErrorCode} '
        'requested=${result.requestedBytes} '
        'workingSetMin=${result.workingSetMinimumBytes} '
        'workingSetMax=${result.workingSetMaximumBytes} '
        'attemptedMin=${result.attemptedMinimumBytes}',
      );
      failed |= result.protection != CryptoNativeMemoryProtection.locked;
    } on Object catch (error) {
      failed = true;
      stderr.writeln('${probe.label}: probe failed: $error');
    }
  }
  if (failed) {
    exitCode = 1;
  }
}
