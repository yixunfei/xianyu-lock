import 'dependencies.dart';
import 'support.dart';
import '../support/steganography_g711_wav_test_support.dart';
import '../support/steganography_wav_container_test_support.dart';
import '../toolbox_steganography_hardening/support.dart';
import '../toolbox_steganography_service/support.dart';

void registerSteganographyMediaTextPickerTests() {
  _registerStegoAdoptsAnInactiveMediaPickerOnlyAfterResumeAndRefocus();
  _registerVideoCarrierPickerRejectsHEICHEIFAndRetainsF4V();
  _registerTextStegoSaveUsesTheEmbedResultOutputExtension();
  _registerPickerNormalizesOrientedJpegBeforeCapacity();
  _registerPickerUsesActualImagePixelReservation();
  _registerFileStegoPreservesCarrierWhenTheSecretFilePickerLosesFocus();
  _registerFileStegoPreservesSecretFileWhenTheCarrierPickerLosesFocus();
  _registerWavPreviewUsesContentFactsAndClearsOnSourceReplacement();
}

void _registerPickerUsesActualImagePixelReservation() {
  testWidgets('image preflight uses the carrier dimensions for admission', (
    tester,
  ) async {
    final carrier = steganographyHardeningTestMakeOrientedJpeg();
    await steganographyPickerTestPumpPage(
      tester,
      admissionController: ToolboxSecurityWorkAdmissionController(
        // The old global 24 MP reservation could never fit this budget. The
        // header-derived reservation for this 160x96 carrier does.
        totalTransientBudgetBytes: 64 * 1024 * 1024,
        memoryHardLaneCount: 1,
        totalCpuSlots: 1,
      ),
      picker: () async => <PlatformFile>[
        PlatformFile(
          name: 'small-oriented.jpg',
          size: carrier.length,
          bytes: carrier,
        ),
      ],
    );

    steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
    await steganographyPickerTestPumpUntil(
      tester,
      () => find.textContaining('small-oriented.jpg').evaluate().isNotEmpty,
    );
    await tester.enterText(
      find.byKey(const ValueKey<String>('life_stego_secret_field')),
      'dimension-derived admission payload',
    );
    steganographyPickerTestInvokeButton(tester, 'life_stego_run_button')();
    await steganographyPickerTestPumpUntil(
      tester,
      () => find
          .byKey(const ValueKey<String>('life_stego_overwrite_confirm_action'))
          .evaluate()
          .isNotEmpty,
    );

    expect(tester.takeException(), isNull);
  });
}

void _registerPickerNormalizesOrientedJpegBeforeCapacity() {
  testWidgets('picker normalizes oriented JPEG before capacity preflight', (
    tester,
  ) async {
    final carrier = steganographyHardeningTestMakeOrientedJpeg();
    await steganographyPickerTestPumpPage(
      tester,
      picker: () async => <PlatformFile>[
        PlatformFile(
          name: 'rotated-mobile-photo.jpg',
          size: carrier.length,
          bytes: carrier,
        ),
      ],
    );

    steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
    await steganographyPickerTestPumpUntil(
      tester,
      () =>
          find.textContaining('rotated-mobile-photo.jpg').evaluate().isNotEmpty,
    );
    await tester.enterText(
      find.byKey(const ValueKey<String>('life_stego_secret_field')),
      'normalized orientation payload',
    );
    steganographyPickerTestInvokeButton(tester, 'life_stego_run_button')();
    await steganographyPickerTestPumpUntil(
      tester,
      () => find
          .byKey(const ValueKey<String>('life_stego_overwrite_confirm_action'))
          .evaluate()
          .isNotEmpty,
    );

    expect(carrier, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerWavPreviewUsesContentFactsAndClearsOnSourceReplacement() {
  testWidgets(
    'WAV preview uses content facts and clears on source replacement',
    (tester) async {
      final compressed = steganographyTestMakeG711Wav(
        codec: SteganographyTestG711Codec.aLaw,
        sampleFrames: 60000,
        extensible: true,
      );
      final replacement = steganographyTestMakePcmWav(
        bitsPerSample: 24,
        sampleFrames: 60000,
        extensible: true,
      );
      var pickerCalls = 0;
      await steganographyPickerTestPumpPage(
        tester,
        initialMediaKind: ToolboxSteganographyMediaKind.audio,
        picker: () async {
          pickerCalls += 1;
          final bytes = pickerCalls == 1 ? compressed : replacement;
          return <PlatformFile>[
            PlatformFile(
              name: pickerCalls == 1
                  ? 'misleading-extension.mp3'
                  : 'replacement.wav',
              size: bytes.length,
              bytes: bytes,
            ),
          ];
        },
      );

      steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
      await steganographyPickerTestPumpUntil(
        tester,
        () => find
            .textContaining('misleading-extension.mp3')
            .evaluate()
            .isNotEmpty,
      );
      await tester.enterText(
        find.byKey(const ValueKey<String>('life_stego_secret_field')),
        'content-derived WAV preview',
      );
      steganographyPickerTestInvokeButton(tester, 'life_stego_run_button')();
      await steganographyPickerTestPumpUntil(
        tester,
        () => find
            .byKey(const ValueKey<String>('steganography_wav_lossy_notice'))
            .evaluate()
            .isNotEmpty,
      );
      expect(
        find.byKey(const ValueKey<String>('steganography_wav_source_codec')),
        findsOneWidget,
      );

      final overwriteDialog = find.byKey(
        const ValueKey<String>('life_stego_overwrite_confirm_dialog'),
      );
      await tester.tap(
        find.descendant(of: overwriteDialog, matching: find.byType(TextButton)),
      );
      await tester.pumpAndSettle();
      steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
      await steganographyPickerTestPumpUntil(
        tester,
        () => find.textContaining('replacement.wav').evaluate().isNotEmpty,
      );

      expect(
        find.byKey(const ValueKey<String>('steganography_wav_source_codec')),
        findsNothing,
      );
      expect(
        find.byKey(const ValueKey<String>('steganography_wav_lossy_notice')),
        findsNothing,
      );
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerStegoAdoptsAnInactiveMediaPickerOnlyAfterResumeAndRefocus() {
  testWidgets(
    'Stego adopts an inactive media picker only after resume and refocus',
    (tester) async {
      final picker = Completer<List<PlatformFile>?>();
      final providerBytes = steganographyPickerTestSamplePng(
        width: 32,
        height: 32,
      );
      await steganographyPickerTestPumpPage(
        tester,
        picker: () => picker.future,
      );

      steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      steganographyPickerTestSetViewFocus(tester, focused: false);
      await tester.pump();
      picker.complete(<PlatformFile>[
        PlatformFile(
          name: 'resumed-carrier.png',
          path: r'L:\private\resumed-carrier.png',
          size: providerBytes.length,
          bytes: providerBytes,
        ),
      ]);
      await tester.pump();

      expect(providerBytes.any((byte) => byte != 0), isTrue);
      expect(find.textContaining('resumed-carrier.png'), findsNothing);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      steganographyPickerTestSetViewFocus(tester, focused: true);
      await steganographyPickerTestPumpUntil(
        tester,
        () => find.textContaining('resumed-carrier.png').evaluate().isNotEmpty,
      );

      expect(providerBytes, everyElement(0));
      expect(find.textContaining(r'L:\private'), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerVideoCarrierPickerRejectsHEICHEIFAndRetainsF4V() {
  testWidgets('video carrier picker rejects HEIC/HEIF and retains F4V', (
    tester,
  ) async {
    final heicBytes = Uint8List.fromList(<int>[1, 2, 3, 4]);
    final heifBytes = Uint8List.fromList(<int>[5, 6, 7, 8]);
    final f4vBytes = steganographyTestMakeMp4Carrier(
      majorBrand: 'F4V ',
      handlerTypes: const <String>['vide'],
    );
    var pickerCalls = 0;
    await steganographyPickerTestPumpPage(
      tester,
      initialMediaKind: ToolboxSteganographyMediaKind.video,
      picker: () async {
        pickerCalls += 1;
        return <PlatformFile>[
          switch (pickerCalls) {
            1 => PlatformFile(
              name: 'image-item.HEIC',
              size: heicBytes.length,
              bytes: heicBytes,
            ),
            2 => PlatformFile(
              name: 'image-item.HeIf',
              size: heifBytes.length,
              bytes: heifBytes,
            ),
            _ => PlatformFile(
              name: 'legacy-video.f4v',
              size: f4vBytes.length,
              bytes: f4vBytes,
            ),
          },
        ];
      },
    );

    steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
    await steganographyPickerTestPumpUntil(
      tester,
      () => heicBytes.every((byte) => byte == 0),
    );
    expect(find.textContaining('image-item.HEIC'), findsNothing);

    steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
    await steganographyPickerTestPumpUntil(
      tester,
      () => heifBytes.every((byte) => byte == 0),
    );
    expect(find.textContaining('image-item.HeIf'), findsNothing);

    steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
    await steganographyPickerTestPumpUntil(
      tester,
      () => find.textContaining('legacy-video.f4v').evaluate().isNotEmpty,
    );
    expect(f4vBytes, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerTextStegoSaveUsesTheEmbedResultOutputExtension() {
  testWidgets('text Stego save uses the embed result output extension', (
    tester,
  ) async {
    final carrierBytes = steganographyPickerTestSamplePng(
      width: 128,
      height: 128,
    );
    String? savedFileName;
    String? savedExtension;
    int? savedByteLength;
    await steganographyPickerTestPumpPage(
      tester,
      picker: () async => <PlatformFile>[
        PlatformFile(
          name: 'misleading-carrier.jpg',
          size: carrierBytes.length,
          bytes: carrierBytes,
        ),
      ],
      savePicker:
          ({
            required dialogTitle,
            required fileName,
            required extension,
            required bytes,
          }) async {
            savedFileName = fileName;
            savedExtension = extension;
            savedByteLength = bytes?.length;
            return r'L:\exports\misleading-carrier_stego.png';
          },
      platformWritesSaveBytes: true,
    );

    steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
    await steganographyPickerTestPumpUntil(
      tester,
      () => find.textContaining('misleading-carrier.jpg').evaluate().isNotEmpty,
    );
    await tester.enterText(
      find.byKey(const ValueKey<String>('life_stego_secret_field')),
      'canonical output extension payload',
    );
    expect(
      find.byKey(const ValueKey<String>('life_stego_passphrase_field')),
      findsNothing,
    );
    expect(
      find.byKey(const ValueKey<String>('life_stego_native_credential_prompt')),
      findsOneWidget,
    );

    steganographyPickerTestInvokeButton(tester, 'life_stego_run_button')();
    await steganographyPickerTestPumpUntil(
      tester,
      () => find
          .byKey(const ValueKey<String>('life_stego_overwrite_confirm_action'))
          .evaluate()
          .isNotEmpty,
    );
    steganographyPickerTestInvokeButton(
      tester,
      'life_stego_overwrite_confirm_action',
    )();
    await steganographyPickerTestPumpUntil(
      tester,
      () => savedExtension != null,
    );

    expect(savedExtension, 'png');
    expect(savedFileName, 'misleading-carrier_stego.png');
    expect(savedByteLength, greaterThan(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerFileStegoPreservesCarrierWhenTheSecretFilePickerLosesFocus() {
  testWidgets(
    'file Stego preserves carrier when the secret file picker loses focus',
    (tester) async {
      final carrierPicker = Completer<List<PlatformFile>?>();
      final secretPicker = Completer<List<PlatformFile>?>();
      final carrierBytes = steganographyPickerTestSamplePng(
        width: 32,
        height: 32,
      );
      final secretBytes = Uint8List.fromList(<int>[1, 2, 3, 4]);
      var pickerCalls = 0;
      await steganographyPickerTestPumpPage(
        tester,
        initialFileWorkspace: true,
        picker: () {
          pickerCalls += 1;
          return pickerCalls == 1 ? carrierPicker.future : secretPicker.future;
        },
      );

      await steganographyPickerTestCompletePickerAcrossSystemBoundary(
        tester,
        buttonKey: 'life_crypto_pick_carrier_button',
        picker: carrierPicker,
        file: PlatformFile(
          name: 'ordered-carrier.png',
          size: carrierBytes.length,
          bytes: carrierBytes,
        ),
      );
      await steganographyPickerTestCompletePickerAcrossSystemBoundary(
        tester,
        buttonKey: 'life_crypto_pick_file_button',
        picker: secretPicker,
        file: PlatformFile(
          name: 'ordered-secret.bin',
          size: secretBytes.length,
          bytes: secretBytes,
        ),
      );

      expect(find.textContaining('ordered-carrier.png'), findsWidgets);
      expect(find.textContaining('ordered-secret.bin'), findsOneWidget);
      expect(carrierBytes, everyElement(0));
      expect(secretBytes, everyElement(0));
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerFileStegoPreservesSecretFileWhenTheCarrierPickerLosesFocus() {
  testWidgets(
    'file Stego preserves secret file when the carrier picker loses focus',
    (tester) async {
      final secretPicker = Completer<List<PlatformFile>?>();
      final carrierPicker = Completer<List<PlatformFile>?>();
      final secretBytes = Uint8List.fromList(<int>[5, 6, 7, 8]);
      final carrierBytes = steganographyPickerTestSamplePng(
        width: 32,
        height: 32,
      );
      var pickerCalls = 0;
      await steganographyPickerTestPumpPage(
        tester,
        initialFileWorkspace: true,
        picker: () {
          pickerCalls += 1;
          return pickerCalls == 1 ? secretPicker.future : carrierPicker.future;
        },
      );

      await steganographyPickerTestCompletePickerAcrossSystemBoundary(
        tester,
        buttonKey: 'life_crypto_pick_file_button',
        picker: secretPicker,
        file: PlatformFile(
          name: 'first-secret.bin',
          size: secretBytes.length,
          bytes: secretBytes,
        ),
      );
      await steganographyPickerTestCompletePickerAcrossSystemBoundary(
        tester,
        buttonKey: 'life_crypto_pick_carrier_button',
        picker: carrierPicker,
        file: PlatformFile(
          name: 'second-carrier.png',
          size: carrierBytes.length,
          bytes: carrierBytes,
        ),
      );

      expect(find.textContaining('first-secret.bin'), findsOneWidget);
      expect(find.textContaining('second-carrier.png'), findsWidgets);
      expect(secretBytes, everyElement(0));
      expect(carrierBytes, everyElement(0));
      expect(tester.takeException(), isNull);
    },
  );
}
