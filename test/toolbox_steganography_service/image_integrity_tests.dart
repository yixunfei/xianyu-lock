import '../toolbox_steganography_test_dependencies.dart';
import 'support.dart';

void registerSteganographyImageIntegrityTests(
  ToolboxSteganographyService service,
) {
  _registerRequiresExplicitCarrierWriteConfirmationBeforeEmbedding(service);
  _registerRejectsWrongPassphrase(service);
  _registerRejectsLocatorHeaderTamperingAsAuthenticationFailure(service);
  _registerDefaultDeniableImageCarriersCanBeOverwrittenByAnotherKey(service);
  _registerCase5(service);
  _registerGuardedOccupancyMarkerIsVisibleButNotTrusted(service);
  _registerForgedGuardedMarkerDoesNotBlockCleanCarrierWrites(service);
}

void _registerRequiresExplicitCarrierWriteConfirmationBeforeEmbedding(
  ToolboxSteganographyService service,
) {
  test('requires explicit carrier write confirmation before embedding', () {
    expect(
      () => service.embedText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: steganographyTestMakePngCarrier(),
        text: 'unconfirmed payload',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential('moon-key-secure'),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.message,
          'message',
          'Carrier overwrite must be explicitly confirmed.',
        ),
      ),
    );
  });
}

void _registerRejectsWrongPassphrase(ToolboxSteganographyService service) {
  test('rejects wrong passphrase', () {
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      text: 'audio secret',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('right-secure'),
      sourceExtension: 'png',
      allowCarrierOverwrite: true,
    );

    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential('wrong-secure'),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );
  });
}

void _registerRejectsLocatorHeaderTamperingAsAuthenticationFailure(
  ToolboxSteganographyService service,
) {
  test('rejects locator-header tampering as authentication failure', () {
    final tamperService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
    );
    final embedded = tamperService.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      text: 'authenticated locator header',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('locator-header-key'),
      allowCarrierOverwrite: true,
    );
    final tampered = steganographyTestWithLocatorHeaderByteXor(
      embedded.bytes,
      byteOffset: 22,
    );

    expect(
      () => tamperService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: tampered,
        credential: createAutoDisposedNativeTestCredential(
          'locator-header-key',
        ),
        allowHighCostLocator: true,
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );
  });
}

void _registerDefaultDeniableImageCarriersCanBeOverwrittenByAnotherKey(
  ToolboxSteganographyService service,
) {
  test('default deniable image carriers can be overwritten by another key', () {
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      text: 'existing payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('first-key-secure'),
      allowCarrierOverwrite: true,
    );

    expect(
      steganographyTestReadPolicyLsbBytes(embedded.bytes, 6),
      isNot(
        steganographyTestGuardedLocatorMarker(
          ToolboxSteganographyMediaKind.image,
        ),
      ),
    );

    final replacement = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      text: 'replacement payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('attacker-key'),
      allowCarrierOverwrite: true,
    );

    expect(
      service
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.image,
            carrierBytes: replacement.bytes,
            credential: createAutoDisposedNativeTestCredential('attacker-key'),
          )
          .text,
      'replacement payload',
    );
    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: replacement.bytes,
        credential: createAutoDisposedNativeTestCredential('first-key-secure'),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );
  });
}

void _registerCase5(ToolboxSteganographyService service) {
  test(
    // [C-01] Oracle removed: the service no longer decrypts to detect an
    // existing payload. The test now verifies that embed always succeeds
    // regardless of an existing payload with the same credential — the UI
    // is responsible for showing an "overwrite?" prompt based on header
    // magic detection rather than decryption.
    'does not act as oracle for payload existence when same credential is used',
    () {
      final embedded = service.embedText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: steganographyTestMakePngCarrier(),
        text: 'existing payload',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential('same-key-secure'),
        allowCarrierOverwrite: true,
      );

      // Embedding with the same credential should NOT throw — the service
      // no longer performs decryption-based existence detection.
      final overwritten = service.embedText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
        text: 'replacement payload',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential('same-key-secure'),
        allowCarrierOverwrite: true,
      );
      expect(
        service
            .revealText(
              mediaKind: ToolboxSteganographyMediaKind.image,
              carrierBytes: overwritten.bytes,
              credential: createAutoDisposedNativeTestCredential(
                'same-key-secure',
              ),
            )
            .text,
        'replacement payload',
      );
    },
  );
}

void _registerGuardedOccupancyMarkerIsVisibleButNotTrusted(
  ToolboxSteganographyService service,
) {
  test('guarded occupancy marker is visible but not trusted', () {
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      text: 'guarded payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('guard-key-secure'),
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
      allowCarrierOverwrite: true,
    );

    final publicInspection = service.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    expect(
      publicInspection.headerConfidence,
      ToolboxSteganographyHeaderConfidence.guarded,
    );
    publicInspection.wipe();

    final replacement = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      text: 'blind replacement',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('other-key-secure'),
      allowCarrierOverwrite: true,
    );
    expect(
      service
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.image,
            carrierBytes: replacement.bytes,
            credential: createAutoDisposedNativeTestCredential(
              'other-key-secure',
            ),
          )
          .text,
      'blind replacement',
    );
    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: replacement.bytes,
        credential: createAutoDisposedNativeTestCredential('guard-key-secure'),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );
  });
}

void _registerForgedGuardedMarkerDoesNotBlockCleanCarrierWrites(
  ToolboxSteganographyService service,
) {
  test('forged guarded marker does not block clean carrier writes', () {
    final forged = steganographyTestMakeForgedGuardedPngCarrier();
    expect(
      steganographyTestReadPolicyLsbBytes(forged, 6),
      steganographyTestGuardedLocatorMarker(
        ToolboxSteganographyMediaKind.image,
      ),
    );

    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: forged,
      text: 'fresh payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('fresh-key-secure'),
      allowCarrierOverwrite: true,
    );

    expect(
      service
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.image,
            carrierBytes: embedded.bytes,
            credential: createAutoDisposedNativeTestCredential(
              'fresh-key-secure',
            ),
          )
          .text,
      'fresh payload',
    );
  });
}
