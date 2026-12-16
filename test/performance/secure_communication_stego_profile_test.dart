// Run separately: flutter test --dart-define=SC_PROFILE_MIB=512 <this file>.
// RSS is process-wide; sampled peak and timer gaps are diagnostics, not quotas.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/stego/secure_communication_stego_adapter.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';

import '../support/native_credential_test_support.dart';
import '../toolbox_steganography_service/support.dart';

void main() {
  const mib = int.fromEnvironment('SC_PROFILE_MIB');
  test(
    'large PCM carrier exact capsule round trip',
    () async {
      final carrier = _carrier(mib * 1024 * 1024);
      final service = ToolboxSteganographyService();
      final credential = createNativeTestCredential(
        'communication-profile-only',
      );
      final locator = service.deriveWriteLocator(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        credential: credential,
        locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        locatorStrength: ToolboxSteganographyLocatorStrength.standard,
        carrierProtectionMode:
            ToolboxSteganographyCarrierProtectionMode.guarded,
      );
      final capability =
          SecureCommunicationStegoLocatorCapability.fromPreparedLocator(
            locator: locator,
          );
      final adapter = SecureCommunicationStegoAdapter(
        steganographyService: service,
        allowCarrierOverwrite: true,
        capacityModeConfirmed: true,
        operationTimeout: const Duration(minutes: 3),
      );
      final capsule = OpaqueDeliveryCapsule(
        Uint8List.fromList(List.generate(180, (i) => i ^ 0x5a)),
      );
      final beforeRss = ProcessInfo.currentRss;
      var peakRss = beforeRss;
      final clock = Stopwatch()..start();
      var lastTick = 0;
      var maxGap = 0;
      final sampler = Timer.periodic(const Duration(milliseconds: 10), (_) {
        final now = clock.elapsedMilliseconds;
        final gap = now - lastTick;
        if (gap > maxGap) maxGap = gap;
        lastTick = now;
        final rss = ProcessInfo.currentRss;
        if (rss > peakRss) peakRss = rss;
      });
      try {
        final output = await adapter.embed(
          capsule: capsule,
          locatorHandle: capability.handle,
          carrierSource: carrier,
        ) as Uint8List;
        final embedMs = clock.elapsedMilliseconds;
        final recovered = await adapter.reveal(
          carrierSource: output,
          locatorHandle: capability.handle,
          maximumAttempts: 1,
          timeout: const Duration(minutes: 3),
        );
        expect(recovered.bytes, orderedEquals(capsule.bytes));
        expect(output.length, carrier.length);
        // Worker wiping must never modify caller-owned source storage.
        expect(carrier.sublist(0, 4), ascii.encode('RIFF'));
        expect(carrier.last, isNot(0));
        // ignore: avoid_print -- machine-readable opt-in profiling output.
        print(
          'SC_PROFILE ${jsonEncode({"carrierBytes": carrier.length, "embedMs": embedMs, "revealMs": clock.elapsedMilliseconds - embedMs, "baselineRss": beforeRss, "sampledPeakRss": peakRss, "processMaxRss": ProcessInfo.maxRss, "maxTimerGapMs": maxGap})}',
        );
      } finally {
        sampler.cancel();
        capability.dispose();
        locator.wipe();
        credential.dispose();
      }
    },
    skip: mib == 0 ? 'Opt-in large-carrier profile' : false,
    timeout: const Timeout(Duration(minutes: 8)),
  );
}

Uint8List _carrier(int length) {
  final bytes = Uint8List(length);
  final pattern = steganographyTestMakeWavCarrier(samples: 32768);
  bytes.setRange(0, 44, pattern);
  final header = ByteData.sublistView(bytes);
  header.setUint32(4, length - 8, Endian.little);
  header.setUint32(40, length - 44, Endian.little);
  for (var offset = 44; offset < length; offset += pattern.length - 44) {
    final remaining = length - offset;
    final count = remaining < pattern.length - 44
        ? remaining
        : pattern.length - 44;
    bytes.setRange(offset, offset + count, pattern, 44);
  }
  return bytes;
}
