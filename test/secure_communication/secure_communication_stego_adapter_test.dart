import 'dart:typed_data';
import 'dart:isolate';

import 'package:flutter_test/flutter_test.dart';

import 'package:cipher_vault_toolbox/src/core/security/opaque_crypto_key.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/secure_artifact_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/stego/secure_communication_stego_adapter.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';

import '../support/native_credential_test_support.dart';
import '../toolbox_steganography_service/support.dart';

void main() {
  _registerTestsPart1();
  _registerTestsPart2();
  _registerTestsPart3();
}

void _registerTestsPart1() {
  test('opaque capsule framing round-trips exact bytes', () {
    final capsule = OpaqueDeliveryCapsule(
      Uint8List.fromList(List<int>.generate(257, (index) => index & 0xff)),
    );
    final block = SecureCommunicationStegoCapsuleCodec.encode(capsule);
    final decoded = SecureCommunicationStegoCapsuleCodec.decode(block);

    expect(decoded.bytes, orderedEquals(capsule.bytes));
    expect(block.length, greaterThan(capsule.bytes.length));
  });

  test('opaque capsule framing rejects digest and length mutation', () {
    final block = SecureCommunicationStegoCapsuleCodec.encode(
      OpaqueDeliveryCapsule(Uint8List.fromList(<int>[1, 2, 3, 4])),
    );
    final tamperedDigest = Uint8List.fromList(block);
    // The capsule digest starts after the outer block header and the inner
    // wrapper's magic/version/flags/length fields.
    tamperedDigest[10 + 10] ^= 0x01;
    expect(
      () => SecureCommunicationStegoCapsuleCodec.decode(tamperedDigest),
      throwsA(
        isA<SecureCommunicationStegoException>().having(
          (error) => error.failure,
          'failure',
          SecureCommunicationStegoFailure.capsuleFramingFailed,
        ),
      ),
    );

    final malformed = Uint8List.fromList(block);
    // Outer block header is 10 bytes; the inner length is at body offset 6.
    malformed[10 + 6] = 0;
    malformed[10 + 7] = 0;
    malformed[10 + 8] = 0;
    malformed[10 + 9] = 0;
    expect(
      () => SecureCommunicationStegoCapsuleCodec.decode(malformed),
      throwsA(isA<SecureCommunicationStegoException>()),
    );
  });

  test('adapter rejects an untyped locator before carrier access', () async {
    final adapter = SecureCommunicationStegoAdapter();
    await expectLater(
      adapter.embed(
        capsule: OpaqueDeliveryCapsule(Uint8List.fromList(<int>[1])),
        locatorHandle: P2pStegoLocatorHandle(
          nativeHandle: Object(),
          binding: Uint8List.fromList(List<int>.filled(32, 1)),
        ),
        carrierSource: Uint8List.fromList(<int>[1]),
      ),
      throwsA(
        isA<SecureCommunicationStegoException>().having(
          (error) => error.failure,
          'failure',
          SecureCommunicationStegoFailure.invalidLocator,
        ),
      ),
    );
  });
}

void _registerTestsPart2() {
  test('locator capability disposal invalidates stale handles', () async {
    final key = _FakeKeyHandle();
    final locator = ToolboxSteganographyPreparedLocator.internal(
      mediaKind: ToolboxSteganographyMediaKind.image,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      coverSalt: Uint8List.fromList(List<int>.filled(16, 2)),
      derivationSalt: Uint8List.fromList(List<int>.filled(16, 3)),
      locatorKey: key,
      keyProtection: CryptoNativeMemoryProtection.unlockedNoDump,
      workspaceProtection: CryptoNativeMemoryProtection.unlockedNoDump,
      hiddenLayer: false,
      revealDeadlineEpochMicros: null,
      revealScanBytesConsumed: 0,
      revealPositionProbesConsumed: 0,
      revealCandidateRegionsConsumed: 0,
      bindingSha256: Uint8List.fromList(List<int>.filled(32, 9)),
    );
    final capability =
        SecureCommunicationStegoLocatorCapability.fromPreparedLocator(
          locator: locator,
        );
    final handle = capability.handle;
    capability.dispose();
    expect(capability.isDisposed, isTrue);
    expect(key.disposed, isTrue);
    final adapter = SecureCommunicationStegoAdapter();
    expect(await adapter.verifyWrittenCarrier(handle), isFalse);
  });
}

void _registerTestsPart3() {
  test(
    'adapter embeds and reveals a real PNG carrier with an exact locator',
    () async {
      final events = ReceivePort();
      final isolates = <String?>[];
      events.listen((value) => isolates.add(value as String?));
      addTearDown(events.close);
      final service = ToolboxSteganographyService(
        onSensitiveBytesWiped: _reportWipe(events.sendPort),
      );
      final credential = createNativeTestCredential('p2p-stego-png');
      ToolboxSteganographyPreparedLocator? writeLocator;
      SecureCommunicationStegoLocatorCapability? capability;
      Uint8List? output;
      try {
        writeLocator = service.deriveWriteLocator(
          mediaKind: ToolboxSteganographyMediaKind.image,
          credential: credential,
          locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
          locatorStrength: ToolboxSteganographyLocatorStrength.standard,
          carrierProtectionMode:
              ToolboxSteganographyCarrierProtectionMode.guarded,
        );
        capability =
            SecureCommunicationStegoLocatorCapability.fromPreparedLocator(
              locator: writeLocator,
            );
        final capsule = OpaqueDeliveryCapsule(
          Uint8List.fromList(List<int>.generate(180, (index) => index ^ 0x5a)),
        );
        final adapter = SecureCommunicationStegoAdapter(
          steganographyService: service,
          operationTimeout: const Duration(seconds: 10),
          capacityModeConfirmed: true,
          allowCarrierOverwrite: true,
        );

        final embedding = adapter.embed(
          capsule: capsule,
          locatorHandle: capability.handle,
          carrierSource: SecureCommunicationStegoCarrierSource(
            steganographyTestMakePngCarrier(width: 128, height: 128),
            mediaKind: ToolboxSteganographyMediaKind.image,
          ),
        );
        // The parent may revoke its capability while the worker holds a lease.
        capability.dispose();
        output = Uint8List.fromList(await embedding as Uint8List);
        await Future<void>.delayed(Duration.zero);
        expect(isolates, isNotEmpty);
        expect(isolates, everyElement(Isolate.current.debugName));

        final plan = service.inspectRevealLocator(
          mediaKind: ToolboxSteganographyMediaKind.image,
          carrierBytes: output,
        );
        final readLocator = service.deriveRevealLocator(
          plan: plan,
          credential: credential,
          hiddenLayer: false,
        );
        final readCapability =
            SecureCommunicationStegoLocatorCapability.fromPreparedLocator(
              locator: readLocator,
            );
        try {
          final revealed = await adapter.reveal(
            carrierSource: output,
            locatorHandle: readCapability.handle,
            maximumAttempts: 1,
            timeout: const Duration(seconds: 10),
          );
          expect(revealed.bytes, orderedEquals(capsule.bytes));
          readCapability.dispose();
          readLocator.wipe();
        } finally {
          if (!readCapability.isDisposed) {
            readCapability.dispose();
          }
          // `readLocator` may already have been wiped above; wiping twice is
          // intentionally idempotent for this test-owned handle.
          readLocator.wipe();
          plan.wipe();
        }
        capability.dispose();
        writeLocator.wipe();
      } finally {
        if (capability != null && !capability.isDisposed) {
          capability.dispose();
        }
        writeLocator?.wipe();
        output?.fillRange(0, output.length, 0);
        credential.dispose();
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void Function(String, Uint8List) _reportWipe(SendPort port) =>
    (_, _) => port.send(Isolate.current.debugName);

final class _FakeKeyHandle implements CryptoNativeKeyHandle {
  var disposed = false;

  @override
  int get handleForNativePlatformUse => disposed ? 0 : 1;

  @override
  int get length => 32;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.unlockedNoDump;

  @override
  CryptoNativeKeyHandle duplicate() {
    if (disposed) {
      throw StateError('disposed');
    }
    return _FakeKeyHandle();
  }

  @override
  void dispose() {
    disposed = true;
  }
}
